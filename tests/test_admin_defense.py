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


def test_revoke_other_sessions_requires_password_and_preserves_current(isolated_admin):
    client, database = isolated_admin
    auth.initialize_admin(ADMIN_PW)
    secret = auth.generate_totp_secret()
    with auth._write_auth() as db:
        auth._set_config(db, "auth_totp_secret", secret)

    def finish_login(pending):
        code = auth._totp_at(secret, int(time.time()) // 30)
        return client.post("/api/auth/verify-totp", json={"temp_token": pending, "code": code})

    current = finish_login(log_in(client)["temp_token"]).json()["access_token"]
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
    assert finish_login(log_in(client)["temp_token"]).status_code == 200
