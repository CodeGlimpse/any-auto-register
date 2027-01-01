"""Isolated admin-only checks. Do not import or start the production lifespan."""
import csv
import hashlib
import io
import time

import pytest
from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.testclient import TestClient
from sqlmodel import SQLModel, Session, create_engine

from api import auth
from api.accounts import router as accounts_router
from core.config_store import ConfigItem
from core.db import AccountModel, get_session

ADMIN_PW = "only-a-synthetic-admin-password"
CHANGED_PW = "only-a-synthetic-rotated-password"


@pytest.fixture()
def isolated_admin(tmp_path, monkeypatch):
    database = create_engine(f"sqlite:///{tmp_path / 'admin-test.sqlite'}")
    SQLModel.metadata.create_all(database)
    monkeypatch.setattr(auth, "engine", database)
    monkeypatch.setattr(auth, "_get_env_fallback_value", lambda key: "")

    def session():
        with Session(database) as db:
            yield db

    app = FastAPI()
    app.middleware("http")(auth.protect_admin_api)
    app.add_exception_handler(RequestValidationError, auth.safe_admin_validation_error)
    app.include_router(auth.router, prefix="/api")
    app.include_router(accounts_router, prefix="/api")
    app.dependency_overrides[get_session] = session
    yield TestClient(app), database
    database.dispose()


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def log_in(client, password=ADMIN_PW):
    result = client.post("/api/auth/login", json={"password": password})
    assert result.status_code == 200
    return result.json()


def _legacy_config(database, with_totp=False):
    legacy_hash = hashlib.sha256(ADMIN_PW.encode()).hexdigest()
    secret = auth.generate_totp_secret() if with_totp else ""
    with Session(database) as db:
        db.add(ConfigItem(key="auth_password_hash", value=legacy_hash))
        if secret:
            db.add(ConfigItem(key="auth_totp_secret", value=secret))
        db.commit()
    return legacy_hash, secret


def _read_config(database, key):
    with Session(database) as db:
        return db.get(ConfigItem, key).value


def test_uninitialized_api_is_denied_and_only_local_cli_can_initialize(isolated_admin):
    client, database = isolated_admin
    assert client.get("/api/auth/status").json()["has_password"] is False
    assert client.get("/api/accounts").status_code == 401
    assert client.get("/api/accounts/export").status_code == 401
    assert client.post("/api/auth/setup", json={"password": ADMIN_PW}).status_code == 401
    assert client.post("/api/auth/login", json={"password": ADMIN_PW}).status_code == 403
    auth.initialize_admin(ADMIN_PW)
    assert _read_config(database, "auth_password_hash").startswith("pbkdf2_sha256$")
    assert client.get("/api/auth/status").json()["has_password"] is True
    with pytest.raises(ValueError):
        auth.initialize_admin(CHANGED_PW)
    assert log_in(client)["access_token"]


def test_legacy_password_upgrades_only_after_success_and_salts_differ(isolated_admin):
    client, database = isolated_admin
    legacy, _ = _legacy_config(database)
    response = client.post("/api/auth/login", json={"password": "synthetic-wrong-password"})
    assert response.status_code == 401
    assert _read_config(database, "auth_password_hash") == legacy
    first = log_in(client)["access_token"]
    migrated = _read_config(database, "auth_password_hash")
    assert migrated.startswith("pbkdf2_sha256$600000$")
    assert migrated != auth._hash_pw(ADMIN_PW)
    assert client.get("/api/accounts", headers=bearer(first)).status_code == 200


def test_legacy_migration_waits_for_totp_and_challenge_cannot_be_reused(isolated_admin):
    client, database = isolated_admin
    legacy, secret = _legacy_config(database, with_totp=True)
    pending = log_in(client)
    assert pending["requires_2fa"]
    assert _read_config(database, "auth_password_hash") == legacy
    temp = pending["temp_token"]
    assert client.get("/api/accounts", headers=bearer(temp)).status_code == 401
    code = auth._totp_at(secret, int(time.time()) // 30)
    body = {"temp_token": temp, "code": code}
    result = client.post("/api/auth/verify-totp", json=body)
    assert result.status_code == 200
    assert _read_config(database, "auth_password_hash").startswith("pbkdf2_sha256$")
    assert client.post("/api/auth/verify-totp", json=body).status_code == 401
    assert client.get("/api/accounts", headers=bearer(result.json()["access_token"])).status_code == 200


def test_logout_revokes_only_that_session_and_rotation_revokes_all(isolated_admin):
    client, database = isolated_admin
    auth.initialize_admin(ADMIN_PW)
    first, second, third = (log_in(client)["access_token"] for _ in range(3))
    assert len({first, second, third}) == 3
    assert client.post("/api/auth/logout", headers=bearer(first)).status_code == 200
    assert client.get("/api/accounts", headers=bearer(first)).status_code == 401
    assert client.get("/api/accounts", headers=bearer(second)).status_code == 200
    with Session(database) as db:
        assert db.get(auth.AdminSession, auth._digest(first)) is None
        assert db.get(auth.AdminSession, second) is None
        assert db.get(auth.AdminSession, auth._digest(second)) is not None
    wrong = client.post("/api/auth/change-password", headers=bearer(second), json={
        "current_password": "synthetic-wrong-password", "new_password": CHANGED_PW,
    })
    assert wrong.status_code == 400
    changed = client.post("/api/auth/change-password", headers=bearer(second), json={
        "current_password": ADMIN_PW, "new_password": CHANGED_PW,
    })
    assert changed.status_code == 200
    for token in (first, second, third):
        assert client.get("/api/accounts", headers=bearer(token)).status_code == 401
    assert client.post("/api/auth/login", json={"password": ADMIN_PW}).status_code == 401
    assert log_in(client, CHANGED_PW)["access_token"]


def test_api_and_export_do_not_disclose_account_passwords(isolated_admin):
    client, database = isolated_admin
    auth.initialize_admin(ADMIN_PW)
    headers = bearer(log_in(client)["access_token"])
    response = client.post("/api/accounts", headers=headers, json={
        "platform": "synthetic", "email": "audit@example.invalid",
        "password": "synthetic-account-password", "token": "synthetic-sensitive-token",
        "cashier_url": "https://example.invalid/private-link",
    })
    assert response.status_code == 200 and "password" not in response.json()
    account_id = response.json()["id"]
    account_path = f"/api/accounts/{account_id}"
    fetched = client.get(account_path, headers=headers)
    updated = client.patch(account_path, headers=headers, json={"status": "registered"})
    for response in (fetched, updated):
        assert response.status_code == 200 and "password" not in response.json()
    assert "password" not in client.get("/api/accounts", headers=headers).json()["items"][0]
    with Session(database) as db:
        db.add(AccountModel(platform="synthetic", email="=synthetic-formula", password="unused"))
        db.commit()
    response = client.get("/api/accounts/export", headers=headers)
    assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
    rows = list(csv.reader(io.StringIO(response.text)))
    assert rows[0] == ["platform", "email", "region", "status", "created_at"]
    assert rows[2][1] == "'=synthetic-formula"
    assert all(secret not in response.text for secret in (
        "synthetic-account-password", "synthetic-sensitive-token", "private-link",
    ))

def test_validation_errors_do_not_echo_submitted_secrets(isolated_admin):
    client, _ = isolated_admin
    submitted = "synthetic-secret-" * 100
    response = client.post("/api/auth/login", json={"password": submitted})
    assert response.status_code == 422
    assert response.headers["cache-control"] == "no-store"
    assert submitted not in response.text
    assert response.json()["detail"][0]["loc"] == ["body", "password"]


@pytest.fixture()
def admin_clock(monkeypatch):
    from types import SimpleNamespace

    clock = SimpleNamespace(now=1_800_000_000)
    monkeypatch.setattr(auth, "time", SimpleNamespace(time=lambda: clock.now))
    return clock


def test_revoke_other_sessions_requires_password_and_preserves_current(isolated_admin, admin_clock):
    client, database = isolated_admin
    auth.initialize_admin(ADMIN_PW)
    secret = auth.generate_totp_secret()
    with auth._write_auth() as db:
        auth._set_config(db, "auth_totp_secret", secret)

    def finish_login(pending):
        code = auth._totp_at(secret, int(admin_clock.now) // 30)
        return client.post("/api/auth/verify-totp", json={"temp_token": pending, "code": code})

    current = finish_login(log_in(client)["temp_token"]).json()["access_token"]
    admin_clock.now += 30
    other = finish_login(log_in(client)["temp_token"]).json()["access_token"]
    pending = log_in(client)["temp_token"]
    route = "/api/auth/sessions/revoke-others"
    confirmed = {"current_password": ADMIN_PW}
    assert client.post(route, json=confirmed).status_code == 401
    assert client.post(
        route, json={"current_password": "synthetic-incorrect-password"}, headers=bearer(current),
    ).status_code == 400
    assert client.get("/api/accounts", headers=bearer(other)).status_code == 200
    with Session(database) as db:
        assert db.get(auth.AdminSession, auth._digest(pending)) is not None
    assert client.post(route, json=confirmed, headers=bearer(current)).json() == {"ok": True}
    assert client.post(route, json=confirmed, headers=bearer(current)).json() == {"ok": True}
    assert client.get("/api/accounts", headers=bearer(other)).status_code == 401
    assert finish_login(pending).status_code == 401
    assert client.get("/api/accounts", headers=bearer(current)).status_code == 200
    admin_clock.now += 30
    assert finish_login(log_in(client)["temp_token"]).status_code == 200


def test_security_trail_records_only_successful_admin_events(isolated_admin, admin_clock):
    from datetime import datetime, timedelta

    from core.admin_security_events import recent_admin_events

    client, database = isolated_admin
    auth.initialize_admin(ADMIN_PW)
    token = log_in(client)["access_token"]
    headers = bearer(token)
    secret = auth.generate_totp_secret()
    code = auth._totp_at(secret, int(admin_clock.now) // 30)
    assert client.post("/api/auth/2fa/enable", headers=headers, json={"secret": secret, "code": code, "current_password": ADMIN_PW}).status_code == 200
    assert client.post("/api/auth/login", json={"password": "synthetic-wrong"}).status_code == 401
    admin_clock.now += 30
    code = auth._totp_at(secret, int(admin_clock.now) // 30)
    pending = log_in(client)["temp_token"]
    result = client.post("/api/auth/verify-totp", json={"temp_token": pending, "code": code})
    assert result.status_code == 200
    current = bearer(result.json()["access_token"])
    assert client.post("/api/auth/sessions/revoke-others", headers=current, json={"current_password": ADMIN_PW}).status_code == 200
    admin_clock.now += 30
    code = auth._totp_at(secret, int(admin_clock.now) // 30)
    assert client.post("/api/auth/2fa/disable", headers=current, json={"current_password": ADMIN_PW, "code": code}).status_code == 200
    current = bearer(log_in(client)["access_token"])
    assert client.post("/api/auth/change-password", headers=current, json={
        "current_password": ADMIN_PW, "new_password": CHANGED_PW,
    }).status_code == 200
    assert client.post("/api/auth/logout", headers=bearer(log_in(client, CHANGED_PW)["access_token"])).status_code == 200
    with Session(database) as db:
        rows = recent_admin_events(db, 20)
    assert [row.kind for row in reversed(rows)] == [
        "admin_initialized", "login_completed", "totp_enabled", "login_completed",
        "other_sessions_revoked", "totp_disabled", "login_completed", "password_changed",
        "login_completed", "session_revoked",
    ]
    for row in rows:
        assert set(row.model_dump()) == {"id", "kind", "occurred_at"}
        assert datetime.fromisoformat(row.occurred_at).utcoffset() == timedelta(0)


def test_security_trail_retention_and_local_read_only_cli(isolated_admin, monkeypatch, capsys):
    from core.admin_security_events import (
        AdminSecurityEvent, RETENTION_LIMIT, recent_admin_events, record_admin_event,
    )
    from scripts import admin_security_events

    _, database = isolated_admin
    with Session(database) as db:
        with pytest.raises(ValueError):
            record_admin_event(db, "unlisted-event")
        for _ in range(RETENTION_LIMIT + 1):
            record_admin_event(db, "login_completed")
        db.add(AdminSecurityEvent(occurred_at="synthetic-raw-timestamp", kind="synthetic-raw-event"))
        record_admin_event(db, "session_revoked")
        db.commit()
    with Session(database) as db:
        rows = recent_admin_events(db, RETENTION_LIMIT)
        assert len(rows) == RETENTION_LIMIT
        assert rows[0].id - rows[-1].id == RETENTION_LIMIT - 1
    monkeypatch.setattr(admin_security_events, "engine", database)
    monkeypatch.setattr("sys.argv", ["admin_security_events", "--limit", "2"])
    admin_security_events.main()
    output = capsys.readouterr().out
    assert len(output.splitlines()) == 2
    assert "\tsession_revoked" in output
    assert "unknown-time\tunknown" in output
    assert "synthetic-raw" not in output


def test_audit_storage_error_rolls_back_session_revocation(isolated_admin, monkeypatch):
    client, _ = isolated_admin
    auth.initialize_admin(ADMIN_PW)
    token = log_in(client)["access_token"]

    def failed_write(db, kind):
        raise RuntimeError("synthetic audit storage failure")

    with monkeypatch.context() as patch:
        patch.setattr(auth, "record_admin_event", failed_write)
        with pytest.raises(RuntimeError, match="synthetic audit storage failure"):
            client.post("/api/auth/logout", headers=bearer(token))
    assert client.get("/api/accounts", headers=bearer(token)).status_code == 200


def test_local_session_revocation_preserves_credentials_and_revokes_pending(isolated_admin, admin_clock):
    from core.admin_security_events import recent_admin_events
    from pathlib import Path
    from scripts.revoke_admin_sessions import revoke_all_local_sessions

    client, database = isolated_admin
    auth.initialize_admin(ADMIN_PW)
    secret = auth.generate_totp_secret()
    with auth._write_auth() as db:
        auth._set_config(db, "auth_totp_secret", secret)
    saved = _read_config(database, "auth_password_hash")
    code = auth._totp_at(secret, int(admin_clock.now) // 30)

    def complete(temp_token):
        return client.post("/api/auth/verify-totp", json={"temp_token": temp_token, "code": code})

    token = complete(log_in(client)["temp_token"]).json()["access_token"]
    pending = log_in(client)["temp_token"]
    assert revoke_all_local_sessions(Path(database.url.database)) == 2
    assert client.get("/api/accounts", headers=bearer(token)).status_code == 401
    assert complete(pending).status_code == 401
    assert _read_config(database, "auth_password_hash") == saved
    assert _read_config(database, "auth_totp_secret") == secret
    with Session(database) as db:
        assert recent_admin_events(db, 1)[0].kind == "all_sessions_revoked_local"
    admin_clock.now += 30
    code = auth._totp_at(secret, int(admin_clock.now) // 30)
    assert complete(log_in(client)["temp_token"]).status_code == 200


def test_local_session_revocation_rolls_back_when_audit_unavailable(isolated_admin):
    from core.admin_security_events import AdminSecurityEvent
    from pathlib import Path
    from sqlalchemy.exc import SQLAlchemyError
    from scripts.revoke_admin_sessions import revoke_all_local_sessions

    client, database = isolated_admin
    auth.initialize_admin(ADMIN_PW)
    token = log_in(client)["access_token"]
    AdminSecurityEvent.__table__.drop(database)
    with pytest.raises(SQLAlchemyError):
        revoke_all_local_sessions(Path(database.url.database))
    assert client.get("/api/accounts", headers=bearer(token)).status_code == 200


def test_local_revocation_rejects_piped_confirmation_and_missing_file(tmp_path, monkeypatch):
    import subprocess
    import sys
    from scripts import revoke_admin_sessions as cli

    filename = tmp_path / "missing.sqlite"
    run = subprocess.run([sys.executable, "-m", "scripts.revoke_admin_sessions", "--database", str(filename)],
                         input="REVOKE ALL ADMIN SESSIONS\n", text=True, capture_output=True)
    assert run.returncode != 0 and "interactive local terminal" in run.stderr
    assert not filename.exists()
    with pytest.raises(FileNotFoundError):
        cli.revoke_all_local_sessions(filename)
    assert not filename.exists()

    class Interactive:
        def isatty(self):
            return True

    monkeypatch.setattr("sys.stdin", Interactive())
    monkeypatch.setattr("sys.argv", ["revoke_admin_sessions", "--database", str(filename)])
    monkeypatch.setattr("builtins.input", lambda _: "no")
    with pytest.raises(SystemExit, match="Canceled"):
        cli.main()
    assert not filename.exists()


def test_admin_totp_attempts_persist_and_exhaust_only_that_challenge(isolated_admin):
    client, database = isolated_admin
    auth.initialize_admin(ADMIN_PW)
    secret = auth.generate_totp_secret()
    with auth._write_auth() as db:
        auth._set_config(db, "auth_totp_secret", secret)
    target = log_in(client)["temp_token"]
    other = log_in(client)["temp_token"]
    counter = int(time.time()) // 30
    correct = auth._totp_at(secret, counter)
    valid = {auth._totp_at(secret, counter + delta) for delta in range(-2, 3)}
    wrong = next(f"{n:06d}" for n in range(10) if f"{n:06d}" not in valid)

    def verify(temp_token, code):
        return client.post("/api/auth/verify-totp", json={"temp_token": temp_token, "code": code})

    for attempts in range(1, 5):
        failed = verify(target, wrong)
        assert failed.status_code == 400
        with Session(database) as db:
            assert db.get(auth.AdminSession, auth._digest(target)).failed_totp_attempts == attempts
    assert verify(target, wrong).status_code == 401
    assert verify(target, correct).status_code == 401
    with Session(database) as db:
        assert db.get(auth.AdminSession, auth._digest(target)) is None
    assert verify(other, wrong).status_code == 400
    accepted = verify(other, correct)
    assert accepted.status_code == 200
    assert client.get("/api/accounts", headers=bearer(accepted.json()["access_token"])).status_code == 200


def test_admin_totp_attempt_migration_preserves_existing_rows(tmp_path, monkeypatch):
    from sqlalchemy import text

    database = create_engine(f"sqlite:///{tmp_path / 'legacy-admin-table.sqlite'}")
    monkeypatch.setattr(auth, "engine", database)
    with database.begin() as connection:
        connection.execute(text(
            "CREATE TABLE admin_sessions (digest TEXT PRIMARY KEY, purpose TEXT, expires_at REAL, generation TEXT, upgraded_hash TEXT)"
        ))
        connection.execute(text("INSERT INTO admin_sessions VALUES ('synthetic', 'session', 100, 'sample', '')"))
    auth.migrate_admin_sessions()
    auth.migrate_admin_sessions()
    with Session(database) as db:
        original = db.get(auth.AdminSession, "synthetic")
        assert original.purpose == "session"
        assert original.failed_totp_attempts == 0
        assert original.last_seen_at is None
    database.dispose()


def test_optional_admin_idle_expiry_limits_writes_and_expires(isolated_admin, monkeypatch):
    from types import SimpleNamespace

    client, database = isolated_admin
    now = 1_800_000_000
    monkeypatch.setattr(auth, "time", SimpleNamespace(time=lambda: now))
    monkeypatch.setenv("APP_ADMIN_IDLE_SECONDS", "120")
    auth.initialize_admin(ADMIN_PW)
    token = log_in(client)["access_token"]

    def last_seen():
        with Session(database) as db:
            return db.get(auth.AdminSession, auth._digest(token)).last_seen_at

    assert last_seen() == now
    now += 20
    assert client.get("/api/accounts", headers=bearer(token)).status_code == 200
    assert last_seen() == now - 20  # no write before the 30-second interval
    now += 10
    assert client.get("/api/accounts", headers=bearer(token)).status_code == 200
    assert last_seen() == now
    now += 120
    assert client.get("/api/accounts", headers=bearer(token)).status_code == 401
    assert last_seen() == now - 120  # an expired token cannot refresh itself


def test_idle_expiry_is_opt_in_and_does_not_extend_absolute_expiry(isolated_admin, monkeypatch):
    from types import SimpleNamespace

    client, database = isolated_admin
    now = 1_800_000_000
    monkeypatch.setattr(auth, "time", SimpleNamespace(time=lambda: now))
    monkeypatch.setenv("APP_ADMIN_IDLE_SECONDS", "0")
    auth.initialize_admin(ADMIN_PW)
    token = log_in(client)["access_token"]
    now += 500
    assert client.get("/api/accounts", headers=bearer(token)).status_code == 200
    with Session(database) as db:
        assert db.get(auth.AdminSession, auth._digest(token)).last_seen_at is None
    monkeypatch.setenv("APP_ADMIN_IDLE_SECONDS", "120")
    assert client.get("/api/accounts", headers=bearer(token)).status_code == 401
    refreshed = log_in(client)["access_token"]
    with auth._write_auth() as db:
        db.get(auth.AdminSession, auth._digest(refreshed)).expires_at = now + 10
    now += 10
    assert client.get("/api/accounts", headers=bearer(refreshed)).status_code == 401
    monkeypatch.setenv("APP_ADMIN_IDLE_SECONDS", "synthetic-malformed-config")
    with pytest.raises(ValueError, match="integer between") as exc:
        auth.admin_idle_timeout()
    assert "synthetic-malformed" not in str(exc.value)


def test_idle_refresh_rechecks_concurrent_revocation_under_lock(isolated_admin, monkeypatch):
    from contextlib import contextmanager
    from types import SimpleNamespace

    client, database = isolated_admin
    now = 1_800_000_000
    monkeypatch.setattr(auth, "time", SimpleNamespace(time=lambda: now))
    monkeypatch.setenv("APP_ADMIN_IDLE_SECONDS", "120")
    auth.initialize_admin(ADMIN_PW)
    token = log_in(client)["access_token"]
    now += 30
    transaction = auth._write_auth

    @contextmanager
    def simulated_revocation():
        # Deterministically interleave a logout after the first read and
        # before the would-be idle refresh acquires its write lock.
        with transaction() as db:
            db.delete(db.get(auth.AdminSession, auth._digest(token)))
        with transaction() as db:
            yield db

    monkeypatch.setattr(auth, "_write_auth", simulated_revocation)
    assert client.get("/api/accounts", headers=bearer(token)).status_code == 401
    with Session(database) as db:
        assert db.get(auth.AdminSession, auth._digest(token)) is None


def test_admin_factor_changes_require_reauthentication_and_existing_factor(isolated_admin, admin_clock):
    client, database = isolated_admin
    auth.initialize_admin(ADMIN_PW)
    token = log_in(client)["access_token"]
    headers = bearer(token)
    secret = auth.generate_totp_secret()
    counter = int(admin_clock.now) // 30
    code = auth._totp_at(secret, counter)
    enrollment = {"secret": secret, "code": code}
    assert client.post("/api/auth/2fa/enable", headers=headers, json=enrollment).status_code == 422
    assert client.post("/api/auth/2fa/enable", headers=headers, json={
        **enrollment, "current_password": "synthetic-wrong-password",
    }).status_code == 400
    assert client.post("/api/auth/2fa/enable", headers=headers, json={
        **enrollment, "current_password": ADMIN_PW,
    }).status_code == 200
    admin_clock.now += 30
    counter = int(admin_clock.now) // 30
    code = auth._totp_at(secret, counter)
    pending = log_in(client)["temp_token"]
    active = client.post("/api/auth/verify-totp", json={"temp_token": pending, "code": code})
    headers = bearer(active.json()["access_token"])
    assert client.post("/api/auth/2fa/disable", headers=headers).status_code == 422
    replacement = auth.generate_totp_secret()
    assert client.post("/api/auth/2fa/enable", headers=headers, json={
        "secret": replacement, "code": auth._totp_at(replacement, counter), "current_password": ADMIN_PW,
    }).status_code == 409
    valid = {auth._totp_at(secret, counter + delta) for delta in range(-2, 3)}
    wrong_code = next(f"{n:06d}" for n in range(10) if f"{n:06d}" not in valid)
    assert client.post("/api/auth/2fa/disable", headers=headers, json={
        "current_password": ADMIN_PW, "code": wrong_code,
    }).status_code == 400
    rejected = client.post("/api/auth/2fa/disable", headers=headers, json={
        "current_password": "synthetic-wrong-password", "code": code,
    })
    assert rejected.status_code == 400
    assert rejected.headers["cache-control"] == "no-store"
    assert all(value not in rejected.text for value in ("synthetic-wrong-password", code, secret))
    malformed_value = "synthetic-overlong-credential" * 50
    malformed = client.post("/api/auth/2fa/disable", headers=headers, json={
        "current_password": malformed_value, "code": code,
    })
    assert malformed.status_code == 422
    assert malformed.headers["cache-control"] == "no-store"
    assert malformed_value not in malformed.text
    admin_clock.now += 30
    code = auth._totp_at(secret, int(admin_clock.now) // 30)
    assert _read_config(database, "auth_totp_secret") == secret
    assert client.get("/api/accounts", headers=headers).status_code == 200
    assert client.post("/api/auth/2fa/disable", headers=headers, json={
        "current_password": ADMIN_PW, "code": code,
    }).status_code == 200
    assert _read_config(database, "auth_totp_secret") == ""
    assert client.get("/api/accounts", headers=headers).status_code == 401


def test_admin_factor_change_rechecks_session_after_concurrent_state_change(isolated_admin, monkeypatch):
    from contextlib import contextmanager

    client, database = isolated_admin
    auth.initialize_admin(ADMIN_PW)
    headers = bearer(log_in(client)["access_token"])
    first, competing = auth.generate_totp_secret(), auth.generate_totp_secret()
    old_write = auth._write_auth

    @contextmanager
    def interleaved_factor_change():
        # Another legitimate writer completes its enrollment before the first
        # request acquires the write lock. Its new factor must not be replaced.
        with old_write() as db:
            auth._set_config(db, "auth_totp_secret", competing)
        with old_write() as db:
            yield db

    monkeypatch.setattr(auth, "_write_auth", interleaved_factor_change)
    response = client.post("/api/auth/2fa/enable", headers=headers, json={
        "secret": first, "code": auth._totp_at(first, int(time.time()) // 30), "current_password": ADMIN_PW,
    })
    assert response.status_code == 401
    assert response.headers["cache-control"] == "no-store"
    assert _read_config(database, "auth_totp_secret") == competing


def test_admin_totp_steps_are_single_use_across_local_transactions(isolated_admin, admin_clock):
    client, database = isolated_admin
    auth.initialize_admin(ADMIN_PW)
    secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
    with auth._write_auth() as db:
        auth._set_config(db, "auth_totp_secret", secret)
    counter = admin_clock.now // 30
    first = log_in(client)["temp_token"]
    second = log_in(client)["temp_token"]
    other = log_in(client)["temp_token"]

    def finish(pending, step):
        return client.post("/api/auth/verify-totp", json={
            "temp_token": pending, "code": auth._totp_at(secret, step),
        })

    current = finish(first, counter + 1)
    assert current.status_code == 200
    database.dispose()  # next request reconnects; use state must come from SQLite
    assert finish(second, counter + 1).status_code == 400
    assert finish(other, counter - 1).status_code == 200  # valid unused lower adjacent step
    assert finish(second, counter).status_code == 200  # not a per-account denial
    assert client.post("/api/auth/2fa/disable", headers=bearer(current.json()["access_token"]), json={
        "current_password": ADMIN_PW, "code": auth._totp_at(secret, counter + 1),
    }).status_code == 400
    assert _read_config(database, "auth_totp_secret") == secret


def test_admin_totp_use_rolls_back_on_failed_auth_transaction(isolated_admin, admin_clock, monkeypatch):
    client, database = isolated_admin
    auth.initialize_admin(ADMIN_PW)
    secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
    with auth._write_auth() as db:
        auth._set_config(db, "auth_totp_secret", secret)
    pending = log_in(client)["temp_token"]
    body = {"temp_token": pending, "code": auth._totp_at(secret, admin_clock.now // 30)}

    def fail_record(db, kind):
        raise RuntimeError("synthetic transaction failure")

    with monkeypatch.context() as patch:
        patch.setattr(auth, "record_admin_event", fail_record)
        with pytest.raises(RuntimeError, match="synthetic transaction failure"):
            client.post("/api/auth/verify-totp", json=body)
    with Session(database) as db:
        assert db.get(ConfigItem, auth._TOTP_USE_STATE) is None
    assert client.post("/api/auth/verify-totp", json=body).status_code == 200


def test_admin_totp_counter_history_stays_bounded_during_clock_correction(isolated_admin, admin_clock):
    import json

    _, database = isolated_admin
    secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
    original = admin_clock.now
    for _ in range(auth._TOTP_HISTORY_STEPS + 5):
        with auth._write_auth() as db:
            assert auth._consume_totp_code(db, secret, auth._totp_at(secret, admin_clock.now // 30))
        admin_clock.now += 30
    current_state = json.loads(_read_config(database, auth._TOTP_USE_STATE))
    assert len(current_state["steps"]) <= auth._TOTP_HISTORY_STEPS + 1
    assert secret not in _read_config(database, auth._TOTP_USE_STATE)

    with auth._write_auth() as db:
        admin_clock.now = original
        assert not auth._consume_totp_code(db, secret, auth._totp_at(secret, original // 30))
        admin_clock.now = original + 60 * 30
        assert auth._consume_totp_code(db, secret, auth._totp_at(secret, admin_clock.now // 30))


def test_malformed_installed_admin_factor_fails_closed_without_disclosure(isolated_admin, monkeypatch):
    from sqlmodel import select

    from scripts import admin_security_check

    client, database = isolated_admin
    prior_hash, _ = _legacy_config(database)
    sentinel = "synthetic malformed old factor"
    with auth._write_auth() as db:
        auth._set_config(db, "auth_totp_secret", sentinel)
    monkeypatch.setattr(admin_security_check, "engine", database)
    assert client.get("/api/auth/status").json() == {"has_password": True}
    rejected = client.post("/api/auth/login", json={"password": "synthetic-incorrect"})
    assert rejected.status_code == 401
    failed = client.post("/api/auth/login", json={"password": ADMIN_PW})
    assert failed.status_code == 503 and failed.headers["cache-control"] == "no-store"
    assert failed.json() == {"detail": "管理员双因素配置无效，请在服务主机运行安全自检"}
    assert ADMIN_PW not in failed.text and sentinel not in failed.text
    assert _read_config(database, "auth_password_hash") == prior_hash
    with Session(database) as db:
        assert not db.exec(select(auth.AdminSession)).all()
    checked, status = admin_security_check.collect_local_checks()
    assert status == 1 and checked["totp"] == "invalid_configuration"
    assert sentinel not in checked.values()


def test_admin_factor_validation_does_not_reject_legacy_compatible_encoding():
    assert auth.admin_totp_configuration("") == "not_configured"
    assert auth.admin_totp_configuration("JBSWY3DPEHPK3PXP") == "configured"
    assert auth.admin_totp_configuration("jbswy3dpehpk3pxp") == "configured"
    assert auth.admin_totp_configuration("not base32") == "invalid_configuration"
    assert auth.admin_totp_configuration("合成字符") == "invalid_configuration"

def test_factor_status_is_limited_to_authenticated_admin(isolated_admin, admin_clock):
    client, database = isolated_admin
    auth.initialize_admin(ADMIN_PW)
    valid_secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
    with auth._write_auth() as db:
        auth._set_config(db, "auth_totp_secret", valid_secret)
    anonymous = client.get("/api/auth/status")
    assert anonymous.json() == {"has_password": True}
    invalid = client.get("/api/auth/status", headers=bearer("synthetic-invalid"))
    assert invalid.status_code == 401 and "has_totp" not in invalid.json()
    pending = log_in(client)["temp_token"]
    response = client.post("/api/auth/verify-totp", json={
        "temp_token": pending, "code": auth._totp_at(valid_secret, admin_clock.now // 30),
    })
    status = client.get("/api/auth/status", headers=bearer(response.json()["access_token"]))
    assert status.json() == {"has_password": True, "has_totp": True}
    assert status.headers["cache-control"] == "no-store"


@pytest.mark.parametrize("malformed_factor", (b"JBSWY3DPEHPK3PXP", b""))
def test_nontext_stored_factor_denies_admin_auth_without_exposing_it(
    isolated_admin, malformed_factor,
):
    from sqlmodel import select

    client, database = isolated_admin
    auth.initialize_admin(ADMIN_PW)
    token = log_in(client)["access_token"]
    with database.begin() as conn:
        # Model an installed SQLite database with an incorrectly typed factor.
        conn.exec_driver_sql(
            "INSERT INTO configs (key, value) VALUES (?, ?)",
            ("auth_totp_secret", malformed_factor),
        )
    with Session(database) as db:
        sessions_before = [(row.digest, row.purpose) for row in db.exec(select(auth.AdminSession))]
        events_before = [row.kind for row in db.exec(select(auth.AdminSecurityEvent))]

    limited = TestClient(client.app, raise_server_exceptions=False)
    assert limited.get("/api/auth/status").json() == {"has_password": True}
    retry = limited.post("/api/auth/login", json={"password": ADMIN_PW})
    prior = limited.get("/api/auth/status", headers=bearer(token))
    assert retry.status_code == 503
    assert "在服务主机运行安全自检" in retry.json()["detail"]
    assert prior.status_code == 401
    assert set(retry.json()) == set(prior.json()) == {"detail"}
    assert retry.headers["cache-control"] == prior.headers["cache-control"] == "no-store"
    private_values = (token, ADMIN_PW, "JBSWY3DPEHPK3PXP", "Traceback")
    assert all(value not in retry.text + prior.text for value in private_values)
    with Session(database) as db:
        assert [(row.digest, row.purpose) for row in db.exec(select(auth.AdminSession))] == sessions_before
        assert [row.kind for row in db.exec(select(auth.AdminSecurityEvent))] == events_before
        assert db.get(ConfigItem, "auth_totp_secret").value == malformed_factor


@pytest.mark.parametrize("malformed_verifier", (b"synthetic-legacy-verifier-blob", b""))
def test_nontext_password_verifier_is_not_a_bootstrap_state(isolated_admin, malformed_verifier):
    from sqlmodel import select

    client, database = isolated_admin
    with database.begin() as conn:
        conn.exec_driver_sql(
            "INSERT INTO configs (key, value) VALUES (?, ?)",
            ("auth_password_hash", malformed_verifier),
        )

    local = TestClient(client.app, raise_server_exceptions=False)
    status = local.get("/api/auth/status")
    attempt = local.post("/api/auth/login", json={"password": ADMIN_PW})
    before = _read_config(database, "auth_password_hash")
    with pytest.raises(ValueError, match="不会覆盖现有密码"):
        auth.initialize_admin(CHANGED_PW)

    assert status.status_code == 200 and status.json() == {"has_password": True}
    assert attempt.status_code == 401 and set(attempt.json()) == {"detail"}
    assert attempt.headers["cache-control"] == status.headers["cache-control"] == "no-store"
    assert all(value not in attempt.text + status.text for value in (
        ADMIN_PW, "synthetic-legacy-verifier-blob", "Traceback",
    ))
    assert before == malformed_verifier == _read_config(database, "auth_password_hash")
    assert auth.password_hash_scheme(before) == "unsupported"
    with Session(database) as db:
        assert not list(db.exec(select(auth.AdminSession)))
        assert not list(db.exec(select(auth.AdminSecurityEvent)))


def test_busy_admin_password_checks_do_not_start_another_hash_or_block_status(isolated_admin, monkeypatch):
    """Only synthetic credentials in the disposable admin-only ASGI fixture."""
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event, Lock

    client, database = isolated_admin
    auth.initialize_admin(ADMIN_PW)
    real_check = auth._check_password
    release = Event()
    ready = Event()
    lock = Lock()
    calls = 0

    def held_check(password, stored):
        nonlocal calls
        with lock:
            calls += 1
            ordinal = calls
            if calls == 2:
                ready.set()
        if ordinal <= 2:
            assert release.wait(10), "the isolated fixture did not release its held checks"
        return real_check(password, stored)

    monkeypatch.setattr(auth, "_check_password", held_check)

    def local_invalid_login():
        # No production app, network listener, accounts, or external services.
        with TestClient(client.app) as worker:
            return worker.post("/api/auth/login", json={"password": "synthetic-invalid-password"})

    with ThreadPoolExecutor(max_workers=2) as pool:
        held = [pool.submit(local_invalid_login) for _ in range(2)]
        try:
            assert ready.wait(10), "two independent fixture calls did not reach the password checker"
            assert client.get("/api/auth/status").status_code == 200
            busy = client.post("/api/auth/login", json={"password": ADMIN_PW})
            assert busy.status_code == 429
            assert busy.headers["retry-after"] == "1"
            assert busy.headers["cache-control"] == "no-store"
            assert ADMIN_PW not in busy.text
            assert "access_token" not in busy.json()
            with lock:
                assert calls == 2
        finally:
            release.set()
        assert [future.result(timeout=10).status_code for future in held] == [401, 401]

    # There is no account-level lockout; legitimate authentication resumes.
    assert log_in(client)["access_token"]
    with lock:
        assert calls == 3
    from sqlmodel import select
    with Session(database) as db:
        assert len(db.exec(select(auth.AdminSession)).all()) == 1


def test_admin_password_check_capacity_is_released_even_after_unexpected_exception(isolated_admin, monkeypatch):
    client, _ = isolated_admin
    auth.initialize_admin(ADMIN_PW)
    real_check = auth._check_password
    def fault(password, stored):
        raise RuntimeError("synthetic verifier failure")
    monkeypatch.setattr(auth, "_check_password", fault)
    for _ in range(2):
        with pytest.raises(RuntimeError, match="synthetic verifier failure"):
            auth.login(auth.LoginRequest(password=ADMIN_PW))
    monkeypatch.setattr(auth, "_check_password", real_check)
    assert log_in(client)["access_token"]


def test_legacy_hash_upgrade_holds_same_login_capacity_until_authentication_finishes(isolated_admin, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event, Lock

    client, database = isolated_admin
    legacy, _ = _legacy_config(database)
    real_hash = auth._hash_pw
    release = Event()
    ready = Event()
    lock = Lock()
    upgrades = 0

    def held_upgrade(password):
        nonlocal upgrades
        with lock:
            upgrades += 1
            ordinal = upgrades
            if ordinal == 2:
                ready.set()
        if ordinal <= 2:
            assert release.wait(10), "fixture did not release the held hash migration"
        return real_hash(password)

    monkeypatch.setattr(auth, "_hash_pw", held_upgrade)

    def local_valid_login():
        with TestClient(client.app) as worker:
            return worker.post("/api/auth/login", json={"password": ADMIN_PW})

    with ThreadPoolExecutor(max_workers=2) as pool:
        held = [pool.submit(local_valid_login) for _ in range(2)]
        try:
            assert ready.wait(10)
            assert _read_config(database, "auth_password_hash") == legacy
            busy = client.post("/api/auth/login", json={"password": ADMIN_PW})
            assert busy.status_code == 429
            with lock:
                assert upgrades == 2
        finally:
            release.set()
        replies = [future.result(timeout=10) for future in held]
        # The existing transaction guard still prevents the second request
        # from replacing the first successfully migrated password.
        assert sorted(response.status_code for response in replies) == [200, 401]
    assert _read_config(database, "auth_password_hash").startswith("pbkdf2_sha256$")
    assert log_in(client)["access_token"]


def test_busy_credential_change_does_not_start_more_checks_or_block_login(isolated_admin, monkeypatch):
    """Exercise only the isolated admin ASGI endpoints with synthetic inputs."""
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event, Lock

    client, _ = isolated_admin
    auth.initialize_admin(ADMIN_PW)
    token = log_in(client)["access_token"]
    real_check = auth._check_password
    release, entered = Event(), Event()
    lock = Lock()
    contended_checks = 0
    held_password = "synthetic-held-wrong-password"
    other_password = "synthetic-contended-wrong-password"

    def controlled_check(password, stored):
        nonlocal contended_checks
        if password == held_password:
            entered.set()
            assert release.wait(15), "fixture did not release the held verification"
        elif password == other_password:
            with lock:
                contended_checks += 1
        return real_check(password, stored)

    monkeypatch.setattr(auth, "_check_password", controlled_check)

    def held_revocation():
        with TestClient(client.app) as worker:
            return worker.post("/api/auth/sessions/revoke-others", headers=bearer(token),
                               json={"current_password": held_password})

    requests = (
        ("/api/auth/sessions/revoke-others", {"current_password": other_password}),
        ("/api/auth/change-password", {"current_password": other_password, "new_password": CHANGED_PW}),
        ("/api/auth/2fa/enable", {"current_password": other_password, "secret": auth.generate_totp_secret(), "code": "000000"}),
        ("/api/auth/2fa/disable", {"current_password": other_password, "code": "000000"}),
    )
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(held_revocation)
        try:
            assert entered.wait(10)
            for route, body in requests:
                reply = client.post(route, headers=bearer(token), json=body)
                assert reply.status_code == 429
                assert reply.headers["retry-after"] == "1"
                assert reply.headers["cache-control"] == "no-store"
                assert other_password not in reply.text
            with lock:
                assert contended_checks == 0
            # Recovery/status must not depend on the credential-change slot.
            assert client.get("/api/auth/status", headers=bearer(token)).status_code == 200
            assert log_in(client)["access_token"]
        finally:
            release.set()
        assert pending.result(timeout=15).status_code == 400
    assert client.post("/api/auth/sessions/revoke-others", headers=bearer(token),
                       json={"current_password": ADMIN_PW}).status_code == 200


def test_credential_change_capacity_covers_new_password_derivation(isolated_admin, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    client, _ = isolated_admin
    auth.initialize_admin(ADMIN_PW)
    token = log_in(client)["access_token"]
    real_hash = auth._hash_pw
    entered, release = Event(), Event()

    def held_replacement(password):
        if password == CHANGED_PW:
            entered.set()
            assert release.wait(15), "fixture did not release the held derivation"
        return real_hash(password)

    monkeypatch.setattr(auth, "_hash_pw", held_replacement)

    def change():
        with TestClient(client.app) as worker:
            return worker.post("/api/auth/change-password", headers=bearer(token),
                               json={"current_password": ADMIN_PW, "new_password": CHANGED_PW})

    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(change)
        try:
            assert entered.wait(10)
            busy = client.post("/api/auth/sessions/revoke-others", headers=bearer(token),
                               json={"current_password": "synthetic-wrong-password"})
            assert busy.status_code == 429
            assert busy.headers["retry-after"] == "1"
            assert client.get("/api/auth/status", headers=bearer(token)).status_code == 200
        finally:
            release.set()
        assert pending.result(timeout=15).status_code == 200
    assert client.get("/api/auth/status", headers=bearer(token)).status_code == 401
    assert log_in(client, CHANGED_PW)["access_token"]


def test_credential_change_capacity_released_after_verifier_exception(isolated_admin, monkeypatch):
    client, _ = isolated_admin
    auth.initialize_admin(ADMIN_PW)
    token = log_in(client)["access_token"]
    real_check = auth._check_password

    def fault(password, stored):
        raise RuntimeError("synthetic verifier exception")

    monkeypatch.setattr(auth, "_check_password", fault)
    for _ in range(2):
        with pytest.raises(RuntimeError, match="synthetic verifier exception"):
            auth.revoke_other_sessions(
                auth.RevokeOtherSessionsRequest(current_password=ADMIN_PW),
                auth.HTTPAuthorizationCredentials(scheme="Bearer", credentials=token),
            )
    monkeypatch.setattr(auth, "_check_password", real_check)
    assert client.post("/api/auth/sessions/revoke-others", headers=bearer(token),
                       json={"current_password": ADMIN_PW}).status_code == 200
