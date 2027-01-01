"""Local admin authentication: salted passwords, revocable sessions, TOTP."""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import re
from contextlib import contextmanager
import secrets
import struct
from threading import BoundedSemaphore
import time
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field as BodyField
from sqlalchemy import Column, Integer, delete, text
from sqlmodel import Field, SQLModel, Session

from core.admin_security_events import AdminSecurityEvent, record_admin_event
from core.db import engine
from core.local_admin_db import ensure_private_sqlite_file
from core.config_store import ConfigItem, _get_env_fallback_value

router = APIRouter(prefix="/auth", tags=["auth"])

_bearer = HTTPBearer(auto_error=False)
_MAX_TOTP_ATTEMPTS = 5
_TOTP_HISTORY_STEPS = 20
_TOTP_USE_STATE = 'auth_totp_use_state'
_SESSION_TTL = 7 * 86400

# The local admin UI normally has one active sign-in. Bound expensive password
# derivations (including legacy migration) without queuing busy worker threads.
# This is a per-process concurrency bound, not a persistent account lockout or
# a per-minute attempt limit; separate server processes have separate slots.
_login_slots = BoundedSemaphore(2)


@contextmanager
def _login_slot():
    if not _login_slots.acquire(blocking=False):
        raise HTTPException(
            status_code=429,
            detail="管理员登录正在处理，请稍后重试",
            headers={"Retry-After": "1"},
        )
    try:
        yield
    finally:
        _login_slots.release()


# Credential changes do expensive password checks too. Keep a separate
# single-operation capacity for local admin changes: a blocked login must
# not consume this slot, and credential changes must not fill login slots.
# As with login, this is a per-process concurrency guard, not a rate limit.
_credential_change_slots = BoundedSemaphore(1)


@contextmanager
def _credential_change_slot():
    if not _credential_change_slots.acquire(blocking=False):
        raise HTTPException(
            status_code=429,
            detail="管理员安全设置正在处理，请稍后重试",
            headers={"Retry-After": "1"},
        )
    try:
        yield
    finally:
        _credential_change_slots.release()


# Store only token digests; legacy JWTs have no matching session and are rejected.
class AdminSession(SQLModel, table=True):
    __tablename__ = "admin_sessions"
    digest: str = Field(primary_key=True)
    purpose: str
    expires_at: float = Field(index=True)
    generation: str
    upgraded_hash: str = ""
    failed_totp_attempts: int = Field(default=0, sa_column=Column(Integer, nullable=False, server_default=text("0")))
    last_seen_at: float | None = None


@contextmanager
def _write_auth():
    with Session(engine) as db:
        # The application's SQLite store needs a write lock before reading the
        # authentication state, so concurrent bootstrap/migration/rotation
        # cannot overwrite each other or consume the same challenge twice.
        db.exec(text("BEGIN IMMEDIATE"))
        yield db
        db.commit()


def migrate_admin_sessions() -> None:
    """Add admin-only columns to upgraded SQLite databases without rewriting existing rows."""
    with _write_auth() as db:
        columns = {row["name"] for row in db.exec(text("PRAGMA table_info(admin_sessions)")).mappings()}
        if "failed_totp_attempts" not in columns:
            db.exec(text("ALTER TABLE admin_sessions ADD COLUMN failed_totp_attempts INTEGER NOT NULL DEFAULT 0"))
        if "last_seen_at" not in columns:
            db.exec(text("ALTER TABLE admin_sessions ADD COLUMN last_seen_at FLOAT"))


def _config(db: Session, key: str) -> str:
    item = db.get(ConfigItem, key)
    if item is not None:
        return item.value
    return _get_env_fallback_value(key)


def _set_config(db: Session, key: str, value: str) -> None:
    item = db.get(ConfigItem, key)
    if item is None:
        db.add(ConfigItem(key=key, value=value))
    else:
        item.value = value
    db.flush()


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _generation(db: Session) -> str:
    password_hash = _config(db, "auth_password_hash")
    factor = _config(db, "auth_totp_secret")
    if not isinstance(password_hash, str) or not isinstance(factor, str):
        # Legacy SQLite storage may contain a BLOB in a text column.
        raise HTTPException(status_code=401, detail="会话无效或已过期，请重新登录")
    return _digest(password_hash + "\0" + factor)


def admin_idle_timeout() -> int:
    """Optional maximum idle duration, in seconds; zero preserves existing behavior."""
    configured = os.getenv("APP_ADMIN_IDLE_SECONDS", "0").strip()
    if not re.fullmatch(r"[0-9]{1,5}", configured):
        raise ValueError("APP_ADMIN_IDLE_SECONDS must be 0 or an integer between 120 and 86400.")
    seconds = int(configured)
    if seconds != 0 and not 120 <= seconds <= 86400:
        raise ValueError("APP_ADMIN_IDLE_SECONDS must be 0 or an integer between 120 and 86400.")
    return seconds


def _last_session_activity(row: AdminSession) -> float:
    # When enabling the feature on an existing installation, use the issue
    # time for untracked sessions rather than silently giving a new idle window.
    return row.last_seen_at if row.last_seen_at is not None else row.expires_at - _SESSION_TTL


def _issue(db: Session, purpose: str = "session", upgraded_hash: str = "") -> str:
    now = time.time()
    db.exec(delete(AdminSession).where(AdminSession.expires_at <= now))
    token = secrets.token_urlsafe(32)
    db.add(AdminSession(
        digest=_digest(token), purpose=purpose, generation=_generation(db),
        expires_at=now + (300 if purpose == "totp" else _SESSION_TTL),
        last_seen_at=now if purpose == "session" and admin_idle_timeout() else None,
        upgraded_hash=upgraded_hash,
    ))
    return token


def _lookup(db: Session, token: str, purpose: str = "session", *, now: float | None = None) -> AdminSession:
    if now is None:
        now = time.time()
    error = HTTPException(status_code=401, detail="会话无效或已过期，请重新登录")
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", token) or not _config(db, "auth_password_hash"):
        raise error
    row = db.get(AdminSession, _digest(token))
    if row is None or row.purpose != purpose or row.expires_at <= now:
        raise error
    if not hmac.compare_digest(row.generation, _generation(db)):
        raise error
    idle = admin_idle_timeout() if purpose == "session" else 0
    if idle and _last_session_activity(row) + idle <= now:
        raise error
    return row


def verify_token(token: str) -> None:
    idle = admin_idle_timeout()
    refresh_after = min(60, idle // 4)
    now = time.time()
    with Session(engine) as db:
        row = _lookup(db, token, now=now)
        if not idle or now - _last_session_activity(row) < refresh_after:
            return
    with _write_auth() as db:
        # Re-read under SQLite's write lock so an overlapping logout, expiry
        # or another activity update cannot be overwritten or resurrected.
        now = time.time()
        row = _lookup(db, token, now=now)
        if now - _last_session_activity(row) >= refresh_after:
            row.last_seen_at = now


def _bearer_token(credentials: Optional[HTTPAuthorizationCredentials]) -> str:
    if credentials is None:
        raise HTTPException(status_code=401, detail="未认证")
    return credentials.credentials


def require_auth(credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer)) -> None:
    verify_token(_bearer_token(credentials))


_PUBLIC_AUTH_ROUTES = {
    ("GET", "/api/auth/status"),
    ("POST", "/api/auth/login"),
    ("POST", "/api/auth/verify-totp"),
}


async def protect_admin_api(request: Request, call_next):
    path = request.url.path.rstrip("/")
    if path != "/api" and not path.startswith("/api/"):
        return await call_next(request)
    if (request.method, path) not in _PUBLIC_AUTH_ROUTES:
        try:
            scheme, _, token = request.headers.get("Authorization", "").partition(" ")
            if scheme.lower() != "bearer":
                raise HTTPException(status_code=401, detail="未认证，请先登录")
            # SQLite operations should not block the asynchronous ASGI loop.
            from starlette.concurrency import run_in_threadpool
            await run_in_threadpool(verify_token, token)
        except HTTPException as exc:
            return JSONResponse(
                {"detail": exc.detail}, status_code=exc.status_code, headers={"Cache-Control": "no-store"},
            )
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    return response


async def safe_admin_validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
    # Keep field/type hints without returning submitted passwords or tokens.
    errors = [{"loc": error["loc"], "type": error["type"], "msg": error["msg"]} for error in exc.errors()]
    return JSONResponse({"detail": errors}, status_code=422)


_PBKDF2_ROUNDS = 600_000


def _hash_pw(password: str) -> str:
    salt = secrets.token_hex(16)
    value = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), _PBKDF2_ROUNDS)
    return f"pbkdf2_sha256${_PBKDF2_ROUNDS}${salt}${value.hex()}"


_LEGACY_HASH = re.compile(r"[0-9a-f]{64}")
_PBKDF2_HASH = re.compile(rf"pbkdf2_sha256\${_PBKDF2_ROUNDS}\$([0-9a-f]{{32}})\$([0-9a-f]{{64}})")


def _password_is_uninitialized(stored: object) -> bool:
    # Only the text absence marker means bootstrap. SQLite can retain a
    # malformed value, including an empty BLOB, in the installed database.
    return isinstance(stored, str) and stored == ""


def password_hash_scheme(stored: object) -> str:
    """Classify the verifier without returning it."""
    if not isinstance(stored, str):
        return "unsupported"
    if _password_is_uninitialized(stored):
        return "not_configured"
    if _LEGACY_HASH.fullmatch(stored):
        return "legacy_sha256"
    if _PBKDF2_HASH.fullmatch(stored):
        return "pbkdf2_sha256"
    return "unsupported"


def _check_password(password: str, stored: object) -> bool:
    if not isinstance(stored, str):
        return False
    if _LEGACY_HASH.fullmatch(stored):
        return hmac.compare_digest(_digest(password), stored)
    match = _PBKDF2_HASH.fullmatch(stored)
    if match is None:
        return False
    salt, expected = match.groups()
    value = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), _PBKDF2_ROUNDS)
    return hmac.compare_digest(value.hex(), expected)


def _validate_new_password(password: str) -> None:
    if len(password) < 12 or len(password) > 1024:
        raise ValueError("管理员密码长度必须为 12 至 1024 字符")


def initialize_admin(password: str) -> None:
    """Only exposed through the local CLI; never reset an existing admin."""
    _validate_new_password(password)
    digest = _hash_pw(password)
    ensure_private_sqlite_file(engine)
    ConfigItem.__table__.create(engine, checkfirst=True)
    AdminSession.__table__.create(engine, checkfirst=True)
    migrate_admin_sessions()
    AdminSecurityEvent.__table__.create(engine, checkfirst=True)
    with _write_auth() as db:
        if not _password_is_uninitialized(_config(db, "auth_password_hash")):
            raise ValueError("管理员已初始化，不会覆盖现有密码")
        _set_config(db, "auth_password_hash", digest)
        record_admin_event(db, "admin_initialized")


# ── TOTP (RFC 6238, stdlib only) ───────────────────────────────────────────────

def generate_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode()


def totp_uri(secret: str, issuer: str = "AccountManager") -> str:
    from urllib.parse import quote
    return f"otpauth://totp/{quote(issuer)}?secret={secret}&issuer={quote(issuer)}"


def _totp_at(secret: str, counter: int) -> str:
    key = base64.b32decode(secret.upper())
    msg = struct.pack(">Q", counter)
    h = hmac.new(key, msg, hashlib.sha1).digest()
    offset = h[-1] & 0x0F
    code = struct.unpack(">I", h[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code % 1_000_000).zfill(6)


def admin_totp_configuration(secret: object) -> str:
    """Report compatibility with the existing decoder without returning a seed."""
    if not isinstance(secret, str):
        return "invalid_configuration"
    if not secret:
        return "not_configured"
    try:
        return "configured" if base64.b32decode(secret.upper()) else "invalid_configuration"
    except (binascii.Error, ValueError):
        return "invalid_configuration"


def _unusable_totp_configuration() -> HTTPException:
    return HTTPException(status_code=503, detail="管理员双因素配置无效，请在服务主机运行安全自检")


def _matching_totp_steps(secret: str, code: str) -> set[int]:
    counter = int(time.time()) // 30
    user_code = str(code).strip()
    if not re.fullmatch(r"[0-9]{6}", user_code):
        return set()
    return {
        step for step in range(max(0, counter - 1), counter + 2)
        if hmac.compare_digest(_totp_at(secret, step), user_code)
    }


def _consume_totp_code(db: Session, secret: str, code: str) -> bool:
    """Check and record one use inside the caller's serialized auth transaction."""
    if admin_totp_configuration(secret) != "configured":
        raise _unusable_totp_configuration()
    matching = _matching_totp_steps(secret, code)
    if not matching:
        return False
    fingerprint = _digest(secret.upper())
    previous = db.get(ConfigItem, _TOTP_USE_STATE)
    used: set[int] = set()
    if previous is not None:
        try:
            state = json.loads(previous.value)
            steps = state["steps"]
            if (
                not isinstance(state["factor"], str)
                or not isinstance(steps, list)
                or len(steps) > _TOTP_HISTORY_STEPS + 1
                or any(type(step) is not int or step < 0 for step in steps)
            ):
                raise ValueError("invalid TOTP step state")
            if hmac.compare_digest(state["factor"], fingerprint):
                used = set(steps)
        except (ValueError, TypeError, KeyError):
            raise HTTPException(status_code=503, detail="双因素验证状态不可用，请检查本机服务") from None

    floor = max(used) - _TOTP_HISTORY_STEPS if used else 0
    if matching & used or min(matching) < floor:
        return False
    used.update(matching)
    floor = max(used) - _TOTP_HISTORY_STEPS
    _set_config(db, _TOTP_USE_STATE, json.dumps({
        "factor": fingerprint,
        "steps": sorted(step for step in used if step >= floor),
    }, separators=(",", ":")))
    return True


# ── Schemas ────────────────────────────────────────────────────────────────────

class LoginRequest(BaseModel):
    password: str = BodyField(max_length=1024)


class TotpVerifyRequest(BaseModel):
    temp_token: str = BodyField(max_length=100)
    code: str = BodyField(max_length=6)


class RevokeOtherSessionsRequest(BaseModel):
    current_password: str = BodyField(max_length=1024)


class ChangePasswordRequest(BaseModel):
    current_password: str = BodyField(max_length=1024)
    new_password: str = BodyField(max_length=1024)


class ChangeTotpRequest(BaseModel):
    current_password: str = BodyField(max_length=1024)
    code: str = BodyField(max_length=6)


class EnableTotpRequest(ChangeTotpRequest):
    secret: str = BodyField(max_length=32)


# ── Routes ────────────────────────────────────────────────────────────────────

@router.get("/status")
def auth_status(credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer)):
    with Session(engine) as db:
        result = {"has_password": not _password_is_uninitialized(_config(db, "auth_password_hash"))}
        # The public login page needs only the bootstrap flag. Factor settings
        # belong to an authenticated admin session.
        if credentials is not None:
            _lookup(db, _bearer_token(credentials))
            result["has_totp"] = bool(_config(db, "auth_totp_secret"))
        return result


@router.post("/login")
def login(body: LoginRequest):
    with _login_slot():
        with Session(engine) as db:
            stored = _config(db, "auth_password_hash")
            if _password_is_uninitialized(stored):
                raise HTTPException(status_code=403, detail="请先在运行主机上初始化管理员")
            if not _check_password(body.password, stored):
                raise HTTPException(status_code=401, detail="密码错误")
        upgraded = _hash_pw(body.password) if "$" not in stored else ""
        with _write_auth() as db:
            if _config(db, "auth_password_hash") != stored:
                raise HTTPException(status_code=401, detail="认证状态已变更，请重新登录")
            totp = admin_totp_configuration(_config(db, "auth_totp_secret"))
            if totp == "invalid_configuration":
                raise _unusable_totp_configuration()
            if totp == "configured":
                return {"requires_2fa": True, "temp_token": _issue(db, "totp", upgraded)}
            if upgraded:
                _set_config(db, "auth_password_hash", upgraded)
            record_admin_event(db, "login_completed")
            return {"requires_2fa": False, "access_token": _issue(db), "token_type": "bearer"}

@router.post("/verify-totp")
def verify_totp_route(body: TotpVerifyRequest):
    remaining = 0
    with _write_auth() as db:
        pending = _lookup(db, body.temp_token, "totp")
        secret = _config(db, "auth_totp_secret")
        if not secret:
            raise HTTPException(status_code=401, detail="登录验证已失效，请重新输入密码")
        if _consume_totp_code(db, secret, body.code):
            upgraded = pending.upgraded_hash
            db.delete(pending)
            if upgraded:
                _set_config(db, "auth_password_hash", upgraded)
            record_admin_event(db, "login_completed")
            return {"access_token": _issue(db), "token_type": "bearer"}
        pending.failed_totp_attempts += 1
        remaining = max(0, _MAX_TOTP_ATTEMPTS - pending.failed_totp_attempts)
        if remaining == 0:
            db.delete(pending)

    # Respond after committing; raising within the transaction rolls back a failed attempt.
    if remaining == 0:
        raise HTTPException(status_code=401, detail="验证码错误次数过多，请重新输入密码")
    raise HTTPException(status_code=400, detail=f"验证码错误或已使用，请等待新验证码（还可尝试 {remaining} 次）")


@router.post("/logout")
def logout(credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer)):
    token = _bearer_token(credentials)
    with _write_auth() as db:
        db.delete(_lookup(db, token))
        record_admin_event(db, "session_revoked")
    return {"ok": True}


@router.post("/sessions/revoke-others")
def revoke_other_sessions(
    body: RevokeOtherSessionsRequest,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer),
):
    token = _bearer_token(credentials)
    with _credential_change_slot():
        with Session(engine) as db:
            _lookup(db, token)
            stored = _config(db, "auth_password_hash")
            if not _check_password(body.current_password, stored):
                raise HTTPException(status_code=400, detail="当前密码错误")
        with _write_auth() as db:
            # Recheck under the same write lock used by issuance and rotation.
            current = _lookup(db, token)
            if _config(db, "auth_password_hash") != stored:
                raise HTTPException(status_code=401, detail="认证状态已变更，请重新登录")
            db.exec(delete(AdminSession).where(AdminSession.digest != current.digest))
            record_admin_event(db, "other_sessions_revoked")
        return {"ok": True}


@router.post("/change-password")
def change_password(
    body: ChangePasswordRequest,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer),
):
    token = _bearer_token(credentials)
    try:
        _validate_new_password(body.new_password)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    with _credential_change_slot():
        with Session(engine) as db:
            _lookup(db, token)
            stored = _config(db, "auth_password_hash")
            if not _check_password(body.current_password, stored):
                raise HTTPException(status_code=400, detail="当前密码错误")
        replacement = _hash_pw(body.new_password)
        with _write_auth() as db:
            _lookup(db, token)
            if _config(db, "auth_password_hash") != stored:
                raise HTTPException(status_code=401, detail="认证状态已变更，请重新登录")
            _set_config(db, "auth_password_hash", replacement)
            db.exec(delete(AdminSession))
            record_admin_event(db, "password_changed")
        return {"ok": True}


@router.get("/2fa/setup", dependencies=[Depends(require_auth)])
def setup_2fa():
    secret = generate_totp_secret()
    return {"secret": secret, "uri": totp_uri(secret)}


def _reauthenticate_totp_change(token: str, password: str) -> str:
    with Session(engine) as db:
        _lookup(db, token)
        stored = _config(db, "auth_password_hash")
        if not _check_password(password, stored):
            raise HTTPException(status_code=400, detail="当前密码错误")
    return stored


def _recheck_totp_change(db: Session, token: str, stored: str) -> str:
    _lookup(db, token)
    if _config(db, "auth_password_hash") != stored:
        raise HTTPException(status_code=401, detail="认证状态已变更，请重新登录")
    return _config(db, "auth_totp_secret")


@router.post("/2fa/enable")
def enable_2fa(body: EnableTotpRequest, credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer)):
    token = _bearer_token(credentials)
    if not re.fullmatch(r"[A-Z2-7]{32}", body.secret):
        raise HTTPException(status_code=400, detail="无效的密钥")
    with _credential_change_slot():
        stored = _reauthenticate_totp_change(token, body.current_password)
        with _write_auth() as db:
            if _recheck_totp_change(db, token, stored):
                raise HTTPException(status_code=409, detail="双因素认证已启用，不能直接替换")
            if not _consume_totp_code(db, body.secret, body.code):
                raise HTTPException(status_code=400, detail="验证码错误或已使用，请等待新验证码")
            _set_config(db, "auth_totp_secret", body.secret)
            db.exec(delete(AdminSession))
            record_admin_event(db, "totp_enabled")
        return {"ok": True}


@router.post("/2fa/disable")
def disable_2fa(body: ChangeTotpRequest, credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer)):
    token = _bearer_token(credentials)
    with _credential_change_slot():
        stored = _reauthenticate_totp_change(token, body.current_password)
        with _write_auth() as db:
            secret = _recheck_totp_change(db, token, stored)
            if not secret:
                raise HTTPException(status_code=409, detail="双因素认证尚未启用")
            if not _consume_totp_code(db, secret, body.code):
                raise HTTPException(status_code=400, detail="当前验证码错误或已使用，请等待新验证码")
            _set_config(db, "auth_totp_secret", "")
            db.exec(delete(AdminSession))
            record_admin_event(db, "totp_disabled")
        return {"ok": True}
