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
    assert exited.value.code == (0 if os.name == "posix" else 1)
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


@pytest.mark.parametrize(("stored_hash", "secret", "hash_status", "totp_status"), (
    (b"fixture verifier blob", "", "unsupported", "not_configured"),
    ("", b"MZXW6===", "not_configured", "invalid_configuration"),
    ("", 25, "not_configured", "invalid_configuration"),
    (None, None, "unsupported", "invalid_configuration"),
))
def test_self_check_json_classifies_nontext_admin_metadata(
    monkeypatch, tmp_path, capsys, stored_hash, secret, hash_status, totp_status
):
    from contextlib import nullcontext
    from types import SimpleNamespace

    lifecycle = []
    mock_db = object()
    readonly = SimpleNamespace(dispose=lambda: lifecycle.append("disposed"))
    db_path = tmp_path / "must-never-be-created.sqlite"
    monkeypatch.setattr(check, "open_admin_db_readonly", lambda _: (db_path, readonly))
    monkeypatch.setattr(check, "_filesystem_status", lambda _: {"db_file_mode": "owner_only"})
    monkeypatch.setattr(check, "_idle_status", lambda: "disabled")
    monkeypatch.setenv("HOST", "127.0.0.1")
    tables = {
        model.__tablename__: model.__table__ for model in (check.AdminSession, check.AdminSecurityEvent, ConfigItem)
    }
    monkeypatch.setattr(check, "inspect", lambda db: SimpleNamespace(
        get_table_names=lambda: list(tables),
        get_columns=lambda name: [{"name": column.name} for column in tables[name].columns],
    ))
    monkeypatch.setattr(check, "Session", lambda db: nullcontext(mock_db))
    monkeypatch.setattr(check, "_config", lambda db, key: {
        "auth_password_hash": stored_hash, "auth_totp_secret": secret,
    }[key])
    monkeypatch.setattr("sys.argv", ["admin_security_check", "--json"])

    with pytest.raises(SystemExit) as exited:
        check.main()
    assert exited.value.code == 1
    output = capsys.readouterr()
    assert not output.err
    assert "fixture verifier blob" not in output.out and "MZXW6===" not in output.out
    state = json.loads(output.out)
    assert state["database"] == "read_only"
    assert state["password_hash"] == hash_status
    assert state["totp"] == totp_status
    assert "totp_key_length" not in state
    assert state["session_table"] == state["audit_table"] == "present"
    assert lifecycle == ["disposed"] and not db_path.exists()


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


@pytest.mark.parametrize(
    "missing_table, missing_column, expected_session, expected_audit",
    [
        (None, None, "present", "present"),
        ("admin_sessions", None, "missing", "present"),
        ("admin_sessions", "generation", "missing_columns", "present"),
        ("admin_sessions", "last_seen_at", "missing_columns", "present"),
        ("admin_security_events", None, "present", "missing"),
        ("admin_security_events", "occurred_at", "present", "missing_columns"),
    ],
)
def test_local_cli_checks_columns_in_existing_admin_tables(
    tmp_path, missing_table, missing_column, expected_session, expected_audit
):
    import sqlite3
    import subprocess
    import sys
    from contextlib import closing

    filename = tmp_path / "synthetic-private-partial-restore.sqlite"
    verifier = "pbkdf2_sha256$600000$" + ("1" * 32) + "$" + ("2" * 64)
    totp = auth.generate_totp_secret()
    schema = {
        "admin_sessions": {
            "digest": "TEXT PRIMARY KEY",
            "purpose": "TEXT NOT NULL",
            "expires_at": "FLOAT NOT NULL",
            "generation": "TEXT NOT NULL",
            "upgraded_hash": "TEXT NOT NULL",
            "failed_totp_attempts": "INTEGER NOT NULL DEFAULT 0",
            "last_seen_at": "FLOAT",
        },
        "admin_security_events": {
            "id": "INTEGER PRIMARY KEY",
            "occurred_at": "TEXT NOT NULL",
            "kind": "TEXT NOT NULL",
        },
    }
    if missing_table and missing_column:
        del schema[missing_table][missing_column]
    elif missing_table:
        del schema[missing_table]
    with closing(sqlite3.connect(filename)) as connection, connection:
        connection.execute("CREATE TABLE configs (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        connection.executemany("INSERT INTO configs VALUES (?, ?)", [
            ("auth_password_hash", verifier),
            ("auth_totp_secret", totp),
        ])
        for table, columns in schema.items():
            # A restored database may also contain unrelated columns, which
            # do not make an otherwise complete schema incompatible.
            specs = [f"{column} {spec}" for column, spec in columns.items()]
            specs.append("synthetic_private_metadata TEXT")
            connection.execute(f"CREATE TABLE {table} ({', '.join(specs)})")
    filename.chmod(0o600)
    original = filename.read_bytes()
    env = {key: os.environ[key] for key in ("PATH", "SystemRoot", "PYTHONPATH") if key in os.environ}
    env.update({
        "DATABASE_URL": f"sqlite:///{filename.as_posix()}",
        "PYTHONDONTWRITEBYTECODE": "1",
    })

    result = subprocess.run(
        [sys.executable, "-m", "scripts.admin_security_check", "--json"],
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert not result.stderr
    assert all(value not in result.stdout for value in (filename.name, verifier, totp, "synthetic_private_metadata"))
    assert filename.read_bytes() == original
    assert set(tmp_path.iterdir()) == {filename}
    evidence = json.loads(result.stdout)
    assert evidence["database"] == "read_only"
    assert evidence["password_hash"] == "pbkdf2_sha256"
    assert evidence["totp"] == "configured"
    assert evidence["session_table"] == expected_session
    assert evidence["audit_table"] == expected_audit
    assert result.returncode == int(missing_table is not None or os.name != "posix")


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


@pytest.mark.skipif(os.name != "posix", reason="Checks POSIX permissions only")
def test_filesystem_check_flags_existing_wal_shm_and_parent_without_connecting(tmp_path, monkeypatch):
    import sqlite3

    parent = tmp_path / "synthetic-private-parent"
    parent.mkdir()
    filename = parent / "synthetic-private-name.sqlite"
    engine = create_engine(f"sqlite:///{filename}")
    monkeypatch.setattr(check, "engine", engine)
    original = check.open_admin_db_readonly

    def forbid_connection(configured):
        class NoConnection:
            def connect(self):
                raise AssertionError("filesystem-only mode must not connect to SQLite")

            def dispose(self):
                pass

        path, dormant = original(configured)
        dormant.dispose()
        return path, NoConnection()

    monkeypatch.setattr(check, "open_admin_db_readonly", forbid_connection)
    previous = os.umask(0o022)
    try:
        with sqlite3.connect(filename) as connection:
            assert connection.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal"
            connection.execute("CREATE TABLE fixture (value TEXT)")
            connection.execute("INSERT INTO fixture VALUES ('synthetic fixture')")
            filename.chmod(0o600)
            parent.chmod(0o775)
            results, status = check.collect_local_checks(filesystem_only=True)
            assert status == 1
            assert results == {
                "db_file_mode": "owner_only",
                "db_parent_mode": "group_or_other_writable",
                "db_wal_mode": "group_or_other",
                "db_shm_mode": "group_or_other",
                "db_journal_mode": "not_present",
            }
            assert all(filename.name not in value and parent.name not in value for value in results.values())
            assert (filename.stat().st_mode & 0o777) == 0o600
            assert (parent.stat().st_mode & 0o777) == 0o775
        connection.close()
    finally:
        os.umask(previous)
        engine.dispose()


@pytest.mark.skipif(os.name != "posix", reason="Checks POSIX permissions only")
def test_admin_check_does_not_open_sqlite_when_a_sidecar_is_a_symlink(tmp_path, monkeypatch):
    filename = tmp_path / "database.sqlite"
    filename.touch(mode=0o600)
    target = tmp_path / "other-file"
    target.write_text("synthetic")
    sidecar = tmp_path / "database.sqlite-journal"
    sidecar.symlink_to(target)
    engine = create_engine(f"sqlite:///{filename}")
    monkeypatch.setattr(check, "engine", engine)
    result, status = check.collect_local_checks()
    assert result["db_journal_mode"] == "unexpected_file_type"
    assert result["database"] == "not_opened" and status == 2
    assert sidecar.is_symlink() and target.read_text() == "synthetic"
    engine.dispose()


@pytest.mark.skipif(os.name != "posix", reason="Checks POSIX permissions only")
def test_filesystem_check_includes_existing_rollback_journal(tmp_path, monkeypatch):
    filename = tmp_path / "private.sqlite"
    filename.touch(mode=0o600)
    journal = tmp_path / "private.sqlite-journal"
    journal.touch(mode=0o644)
    journal.chmod(0o644)
    engine = create_engine(f"sqlite:///{filename}")
    monkeypatch.setattr(check, "engine", engine)
    try:
        result, status = check.collect_local_checks(filesystem_only=True)
        assert status == 1 and result["db_journal_mode"] == "group_or_other"
        assert result["db_wal_mode"] == result["db_shm_mode"] == "not_present"
        assert (journal.stat().st_mode & 0o777) == 0o644
    finally:
        engine.dispose()


def test_idle_timeout_check_uses_startup_validation_without_echoing_value(tmp_path, monkeypatch, capsys):
    filename = tmp_path / "synthetic-self-check.sqlite"
    engine = create_engine(f"sqlite:///{filename}")
    monkeypatch.setattr(auth, "engine", engine)
    monkeypatch.setattr(check, "engine", engine)
    monkeypatch.setattr(auth, "_get_env_fallback_value", lambda key: "")
    monkeypatch.setenv("HOST", "127.0.0.1")
    auth.initialize_admin("synthetic-no-real-password")
    with auth._write_auth() as db:
        auth._set_config(db, "auth_totp_secret", auth.generate_totp_secret())
    monkeypatch.setattr("sys.argv", ["admin_security_check", "--json"])

    try:
        for setting, expected, exit_code in (
            ("0", "disabled", 0),
            ("120", "enabled", 0),
            ("86400", "enabled", 0),
            ("119", "invalid_configuration", 1),
            ("86401", "invalid_configuration", 1),
            ("synthetic-private-value", "invalid_configuration", 1),
        ):
            monkeypatch.setenv("APP_ADMIN_IDLE_SECONDS", setting)
            with pytest.raises(SystemExit) as raised:
                check.main()
            assert raised.value.code == max(exit_code, int(os.name != "posix"))
            output = capsys.readouterr().out
            assert json.loads(output)["admin_idle_timeout"] == expected
            assert "synthetic-private-value" not in output
        filesystem, _ = check.collect_local_checks(filesystem_only=True)
        assert "admin_idle_timeout" not in filesystem
    finally:
        engine.dispose()


def test_local_audit_cli_sanitizes_unreadable_database_error(tmp_path):
    import subprocess
    import sys

    filename = tmp_path / "synthetic-private-audit-file.sqlite"
    payload = b"synthetic wrong database content"
    filename.write_bytes(payload)
    result = subprocess.run(
        [sys.executable, "-m", "scripts.admin_security_events"],
        env={**os.environ, "DATABASE_URL": f"sqlite:///{filename}"},
        capture_output=True,
        text=True,
    )
    assert result.returncode == 1 and not result.stdout
    assert "Verify the configured SQLite database and audit schema" in result.stderr
    assert "Traceback" not in result.stderr and filename.name not in result.stderr
    assert payload.decode() not in result.stderr
    assert filename.read_bytes() == payload


def test_local_audit_cli_keeps_neighbors_around_malformed_historical_record(tmp_path):
    import sqlite3
    import subprocess
    import sys

    filename = tmp_path / "synthetic-legacy-audit.sqlite"
    connection = sqlite3.connect(filename)
    with connection:
        connection.execute("CREATE TABLE admin_security_events (id INTEGER PRIMARY KEY, occurred_at TEXT NOT NULL, kind TEXT NOT NULL)")
        connection.executemany("INSERT INTO admin_security_events VALUES (?, ?, ?)", [
            (1, "2026-12-03T12:00:00+00:00", "login_completed"),
            (2, b"synthetic invalid timestamp", b"synthetic invalid event"),
            (3, "2026-12-03T12:01:00+00:00", "session_revoked"),
        ])
    connection.close()
    original = filename.read_bytes()
    result = subprocess.run(
        [sys.executable, "-m", "scripts.admin_security_events", "--limit", "3"],
        env={**os.environ, "DATABASE_URL": f"sqlite:///{filename}"},
        capture_output=True,
        text=True,
        check=True,
    )
    assert not result.stderr
    assert result.stdout.splitlines() == [
        "2026-12-03T12:01:00.000+00:00\tsession_revoked",
        "unknown-time\tunknown",
        "2026-12-03T12:00:00.000+00:00\tlogin_completed",
    ]
    assert filename.read_bytes() == original


@pytest.mark.parametrize("args", [[], ["--json"], ["--json", "--filesystem-only"]])
def test_security_check_requires_review_when_filesystem_modes_are_not_checked(tmp_path, monkeypatch, capsys, args):
    from types import SimpleNamespace

    # Exercise the actual diagnostic and read-only SQLite on this test host.
    # Emulate only the unsupported platform branch, not Windows ACL handling.
    filename = tmp_path / "synthetic-otherwise-ready.sqlite"
    engine = create_engine(f"sqlite:///{filename}")
    monkeypatch.setattr(auth, "engine", engine)
    monkeypatch.setattr(check, "engine", engine)
    monkeypatch.setattr(auth, "_get_env_fallback_value", lambda key: "")
    monkeypatch.setattr(check, "os", SimpleNamespace(name="nt", environ=os.environ))
    monkeypatch.setenv("HOST", "127.0.0.1")
    monkeypatch.delenv("APP_ADMIN_IDLE_SECONDS", raising=False)
    secret = auth.generate_totp_secret()
    try:
        auth.initialize_admin("synthetic-admin-otherwise-ready")
        with auth._write_auth() as db:
            auth._set_config(db, "auth_totp_secret", secret)
        original = filename.read_bytes()
        monkeypatch.setattr("sys.argv", ["admin_security_check", *args])
        with pytest.raises(SystemExit) as status:
            check.main()
        output = capsys.readouterr()
        assert not output.err
        assert filename.name not in output.out and secret not in output.out
        assert filename.read_bytes() == original
        assert status.value.code == 1
        if "--json" in args:
            result = json.loads(output.out)
            assert all(result[f"db_{name}_mode"] == "not_checked" for name in ("file", "parent", "wal", "shm", "journal"))
            if "--filesystem-only" not in args:
                assert result["database"] == "read_only"
                assert result["password_hash"] == "pbkdf2_sha256"
                assert result["totp"] == "configured"
        else:
            assert "Filesystem permissions were not checked on this platform." in output.out
    finally:
        engine.dispose()


@pytest.mark.parametrize("variant,expected_hash,expected_totp,note", [
    ("plain", "legacy_sha256", "not_configured", None),
    ("first", "not_configured", "not_configured", "utf8_bom_first_password_hash_ignored"),
    ("export-first", "not_configured", "not_configured", "utf8_bom_first_password_hash_ignored"),
    ("comment", "legacy_sha256", "not_configured", None),
    ("env-override", "legacy_sha256", "not_configured", None),
    ("db-override", "legacy_sha256", "not_configured", None),
    ("db-empty", "not_configured", "not_configured", None),
    ("invalid-prefix", "not_configured", "not_configured", None),
    ("factor-first", "legacy_sha256", "not_configured", "utf8_bom_first_totp_ignored"),
])
def test_self_check_explains_only_unoverridden_first_admin_key_after_utf8_bom(
    tmp_path, variant, expected_hash, expected_totp, note,
):
    import codecs
    import sqlite3
    import subprocess
    import sys
    from pathlib import Path

    source = tmp_path / "fixture.env"
    verifier = "a" * 64
    factor = "JBSWY3DPEHPK3PXP"
    key_value = f"AUTH_PASSWORD_HASH={verifier}\r\n".encode()
    options = {
        "plain": key_value,
        "export-first": codecs.BOM_UTF8 + b"  export " + key_value,
        "comment": codecs.BOM_UTF8 + b"# local settings\r\n" + key_value,
        "invalid-prefix": codecs.BOM_UTF16_LE + key_value.decode().encode("utf-16-le"),
        "factor-first": codecs.BOM_UTF8 + f"AUTH_TOTP_SECRET={factor}\r\n".encode() + key_value,
    }
    source.write_bytes(options.get(variant, codecs.BOM_UTF8 + key_value))
    database = tmp_path / "fixture.sqlite"
    with sqlite3.connect(database) as storage:
        storage.execute("CREATE TABLE configs (key TEXT PRIMARY KEY, value TEXT)")
        if variant.startswith("db-"):
            value = "" if variant == "db-empty" else verifier
            storage.execute("INSERT INTO configs VALUES ('auth_password_hash', ?)", (value,))
    database.chmod(0o600)
    before = database.read_bytes()
    run = """
import runpy
import sys
from pathlib import Path
from core import config_store

def deny_network(event, args):
    if event.startswith("socket."):
        raise AssertionError("The local admin diagnostic must not access the network.")

config_store._ENV_FILE = Path(sys.argv.pop(1))
sys.addaudithook(deny_network)
runpy.run_module("scripts.admin_security_check", run_name="__main__")
"""
    root = Path(__file__).resolve().parents[1]
    env = {name: os.environ[name] for name in ("PATH", "SYSTEMROOT", "WINDIR") if name in os.environ}
    env.update(DATABASE_URL=f"sqlite:///{database}", PYTHONPATH=str(root), PYTHONDONTWRITEBYTECODE="1")
    if variant == "env-override":
        env["AUTH_PASSWORD_HASH"] = verifier

    def diagnostic(*options):
        return subprocess.run(
            [sys.executable, "-c", run, str(source), *options],
            cwd=tmp_path, env=env, text=True, capture_output=True, timeout=15,
        )

    json_output = diagnostic("--json")
    assert json_output.returncode == 1 and not json_output.stderr
    results = json.loads(json_output.stdout)
    assert results["database"] == "read_only"
    assert results["password_hash"] == expected_hash
    assert results["totp"] == expected_totp
    assert results.get("admin_env_encoding") == note
    assert all(value not in json_output.stdout for value in (verifier, factor, str(source), str(database)))
    if variant in ("first", "plain"):
        plain_output = diagnostic()
        assert plain_output.returncode == 1 and not plain_output.stderr
        assert ("Save .env as UTF-8 without a BOM" in plain_output.stdout) is (note is not None)
        assert all(value not in plain_output.stdout for value in (verifier, factor, str(source), str(database)))
    assert database.read_bytes() == before
    assert sorted(tmp_path.iterdir()) == [source, database]


def test_admin_bom_diagnostic_never_reads_the_setting_value():
    from codecs import BOM_UTF8
    from io import BytesIO

    prefix = BOM_UTF8 + b"AUTH_PASSWORD_HASH="
    reads = []

    class KeyOnlyStream(BytesIO):
        def read(self, size=-1):
            assert 0 < size <= len(prefix) - self.tell()
            reads.append(size)
            return super().read(size)

    class KeyOnlyPath:
        def is_file(self):
            return True

        def open(self, mode, *, buffering):
            assert mode == "rb" and buffering == 0
            return KeyOnlyStream(prefix)

    assert check._first_admin_setting_after_bom(KeyOnlyPath()) == ("auth_password_hash", "password_hash")
    assert sum(reads) == len(prefix)


@pytest.mark.parametrize("source", ["database", "environment"])
@pytest.mark.parametrize("size", [1, 10, 15, 16, 20])
def test_self_check_reports_totp_key_length_without_changing_auth(tmp_path, monkeypatch, size, source):
    import base64
    import subprocess
    import sys
    from pathlib import Path

    filename = tmp_path / "synthetic-key-length.sqlite"
    engine = create_engine(f"sqlite:///{filename}")
    monkeypatch.setattr(auth, "engine", engine)
    monkeypatch.setattr(auth, "_get_env_fallback_value", lambda key: "")
    auth.initialize_admin("synthetic-key-length-password")
    secret = base64.b32encode(bytes(range(1, size + 1))).decode("ascii")
    if source == "environment":
        secret = secret.lower()
    # Legacy decoder compatibility is intentional: this is a diagnostic, not
    # a forced rotation or an authentication lockout.
    assert auth.admin_totp_configuration(secret) == "configured"
    if source == "database":
        with auth._write_auth() as db:
            auth._set_config(db, "auth_totp_secret", secret)
    engine.dispose()
    filename.chmod(0o600)
    original = filename.read_bytes()
    root = Path(__file__).resolve().parents[1]
    env = {key: os.environ[key] for key in ("PATH", "SYSTEMROOT", "WINDIR") if key in os.environ}
    env.update(DATABASE_URL=f"sqlite:///{filename.as_posix()}", PYTHONPATH=str(root),
               PYTHONDONTWRITEBYTECODE="1")
    if source == "environment":
        env["AUTH_TOTP_SECRET"] = secret
    expected = "below_minimum" if size < 16 else "meets_minimum"
    for options in (["--json"], []):
        result = subprocess.run(
            [sys.executable, "-m", "scripts.admin_security_check", *options],
            cwd=tmp_path, env=env, capture_output=True, text=True, timeout=15,
        )
        assert not result.stderr
        assert secret not in result.stdout and filename.name not in result.stdout
        assert result.returncode == int(size < 16 or os.name != "posix")
        if options:
            output = json.loads(result.stdout)
            assert output["totp"] == "configured"
            assert output["totp_key_length"] == expected
        else:
            assert f"totp_key_length: {expected}" in result.stdout
            assert ("fewer than 128 bits" in result.stdout) is (size < 16)
    assert filename.read_bytes() == original
    assert set(tmp_path.iterdir()) == {filename}
