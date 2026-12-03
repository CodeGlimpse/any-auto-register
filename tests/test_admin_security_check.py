"""Synthetic local-database checks; no full application or outside connections."""
import hashlib
import json
import os

import pytest
from sqlmodel import Session, create_engine

from api import auth
from core.config_store import ConfigItem
from scripts import admin_security_check as check


def test_local_diagnostic_distinguishes_ready_and_review(tmp_path, monkeypatch, capsys):
    filename = tmp_path / "synthetic-private-database.sqlite"
    engine = create_engine(f"sqlite:///{filename}")
    monkeypatch.setattr(auth, "engine", engine)
    monkeypatch.setattr(check, "engine", engine)
    monkeypatch.setattr(auth, "_get_env_fallback_value", lambda key: "")
    monkeypatch.delenv("HOST", raising=False)
    password = "synthetic-admin-check-password"
    auth.initialize_admin(password)
    filename.chmod(0o600)
    result, status = check.collect_local_checks()
    assert status == 1 and result["totp"] == "not_configured"
    assert result["password_hash"] == "pbkdf2_sha256"
    assert result["session_table"] == result["audit_table"] == "present"
    secret = auth.generate_totp_secret()
    with auth._write_auth() as db:
        auth._set_config(db, "auth_totp_secret", secret)
    before = filename.read_bytes()
    monkeypatch.setattr("sys.argv", ["admin_security_check", "--json"])
    with pytest.raises(SystemExit) as exited:
        check.main()
    assert exited.value.code == 0
    output = capsys.readouterr().out
    assert json.loads(output)["configured_bind"] == "loopback"
    assert all(value not in output for value in (password, secret, filename.name))
    assert filename.read_bytes() == before

    monkeypatch.setenv("HOST", "0.0.0.0")
    result, status = check.collect_local_checks()
    assert status == 1 and result["configured_bind"] == "all_interfaces"
    monkeypatch.setenv("HOST", "synthetic-private-hostname")
    result, _ = check.collect_local_checks()
    assert result["configured_bind"] == "not_verified"
    assert "synthetic-private-hostname" not in result.values()
    if os.name == "posix":
        filename.chmod(0o640)
        assert check.collect_local_checks()[0]["db_file_mode"] == "group_or_other"
    engine.dispose()


def test_legacy_or_incomplete_database_is_flagged(tmp_path, monkeypatch):
    filename = tmp_path / "legacy.sqlite"
    engine = create_engine(f"sqlite:///{filename}")
    monkeypatch.setattr(check, "engine", engine)
    monkeypatch.setattr(auth, "_get_env_fallback_value", lambda key: "")
    ConfigItem.__table__.create(engine)
    verifier = hashlib.sha256(b"synthetic-legacy-password").hexdigest()
    with Session(engine) as db:
        db.add(ConfigItem(key="auth_password_hash", value=verifier))
        db.commit()
    result, status = check.collect_local_checks()
    assert status == 1 and result["password_hash"] == "legacy_sha256"
    assert result["session_table"] == result["audit_table"] == "missing"
    assert verifier not in result.values()
    engine.dispose()


def test_diagnostic_does_not_create_missing_database(tmp_path, monkeypatch):
    filename = tmp_path / "missing.sqlite"
    engine = create_engine(f"sqlite:///{filename}")
    monkeypatch.setattr(check, "engine", engine)
    assert check.collect_local_checks()[1] == 2
    assert not filename.exists()
    filename.write_text("synthetic incorrect sqlite contents")
    result, status = check.collect_local_checks()
    assert status == 2 and result["database"] == "unreadable"
    assert filename.read_text() == "synthetic incorrect sqlite contents"
    engine.dispose()
