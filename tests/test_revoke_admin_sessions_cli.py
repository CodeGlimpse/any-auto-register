"""Normal operator entry points; no production database or network."""
import ast
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest
from sqlalchemy import delete
from sqlalchemy.dialects import sqlite
from sqlalchemy.exc import OperationalError, SQLAlchemyError

from scripts.revoke_admin_sessions import (
    _ADMIN_SESSIONS_TABLE,
    _is_sqlite_lock_contention,
    revoke_all_local_sessions,
)


ROOT = Path(__file__).resolve().parents[1]


def _offline_cli(*args):
    env = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "WINDIR") if k in os.environ}
    env.update(DATABASE_URL="synthetic-invalid-local-ambient", PYTHONDONTWRITEBYTECODE="1")
    return subprocess.run(
        [sys.executable, "-m", "scripts.revoke_admin_sessions", *args],
        cwd=ROOT, env=env, input="", text=True, capture_output=True, timeout=15,
    )


def test_offline_help_and_noninteractive_refusal_ignore_invalid_app_database(tmp_path):
    help_result = _offline_cli("--help")
    assert help_result.returncode == 0
    assert "--database" in help_result.stdout
    assert not help_result.stderr

    missing = tmp_path / "still-missing.sqlite"
    refused = _offline_cli("--database", str(missing))
    assert refused.returncode != 0
    assert "interactive local terminal" in refused.stderr
    assert "synthetic-invalid-local-ambient" not in refused.stderr
    assert not missing.exists()


def test_offline_table_matches_admin_model_without_loading_application_database():
    module = ast.parse((ROOT / "api" / "auth.py").read_text(encoding="utf-8"))
    model = next(node for node in module.body if isinstance(node, ast.ClassDef) and node.name == "AdminSession")
    declared_name = next(
        ast.literal_eval(node.value) for node in model.body if isinstance(node, ast.Assign)
        and any(isinstance(target, ast.Name) and target.id == "__tablename__" for target in node.targets)
    )
    assert _ADMIN_SESSIONS_TABLE.name == declared_name
    assert str(delete(_ADMIN_SESSIONS_TABLE).compile(dialect=sqlite.dialect())) == "DELETE FROM " + declared_name


def _disposable_db(filename, *, audit):
    with sqlite3.connect(filename) as db:
        db.execute("CREATE TABLE admin_sessions (id INTEGER PRIMARY KEY)")
        db.executemany("INSERT INTO admin_sessions (id) VALUES (?)", [(1,), (2,)])
        db.execute("CREATE TABLE untouched_fixture (value TEXT)")
        db.execute("INSERT INTO untouched_fixture (value) VALUES ('synthetic')")
        if audit:
            db.execute("CREATE TABLE admin_security_events (id INTEGER PRIMARY KEY, occurred_at TEXT NOT NULL, kind TEXT NOT NULL)")


def test_offline_recovery_removes_only_sessions_and_writes_one_audit_item(tmp_path):
    filename = tmp_path / "disposable-revoke.sqlite"
    _disposable_db(filename, audit=True)
    assert revoke_all_local_sessions(filename) == 2
    with sqlite3.connect(filename) as db:
        assert db.execute("SELECT id FROM admin_sessions").fetchall() == []
        assert db.execute("SELECT value FROM untouched_fixture").fetchall() == [("synthetic",)]
        assert db.execute("SELECT kind FROM admin_security_events").fetchall() == [("all_sessions_revoked_local",)]


def test_missing_audit_table_rolls_back_only_disposable_fixture(tmp_path):
    filename = tmp_path / "disposable-rollback.sqlite"
    _disposable_db(filename, audit=False)
    with pytest.raises(SQLAlchemyError):
        revoke_all_local_sessions(filename)
    with sqlite3.connect(filename) as db:
        assert db.execute("SELECT id FROM admin_sessions ORDER BY id").fetchall() == [(1,), (2,)]
        assert db.execute("SELECT value FROM untouched_fixture").fetchall() == [("synthetic",)]


def _confirmed_offline_cli(database):
    env = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "WINDIR") if k in os.environ}
    env.update(DATABASE_URL="synthetic-invalid-local-ambient", PYTHONDONTWRITEBYTECODE="1")
    guard = """
import builtins
import runpy
import sys

def no_network(event, args):
    if event.startswith("socket."):
        raise AssertionError("Local administrator recovery must not access the network.")

builtins.input = lambda prompt: "REVOKE ALL ADMIN SESSIONS"
sys.stdin.isatty = lambda: True
sys.argv = ["revoke_admin_sessions", "--database", sys.argv[1]]
sys.addaudithook(no_network)
runpy.run_module("scripts.revoke_admin_sessions", run_name="__main__")
"""
    return subprocess.run(
        [sys.executable, "-c", guard, str(database)],
        cwd=ROOT, env=env, text=True, capture_output=True, timeout=15,
    )


def test_busy_local_database_reports_retry_advice_and_preserves_state(tmp_path):
    filename = tmp_path / "synthetic-private-busy #1.sqlite"
    _disposable_db(filename, audit=True)

    with sqlite3.connect(filename) as writer:
        writer.execute("BEGIN IMMEDIATE")
        busy = _confirmed_offline_cli(filename)
        assert busy.returncode == 1
        assert busy.stdout == ""
        assert busy.stderr.strip() == (
            "The SQLite database is busy. Wait for other database activity to finish, then retry session revocation."
        )
        assert writer.execute("SELECT COUNT(*) FROM admin_sessions").fetchone() == (2,)
        assert writer.execute("SELECT COUNT(*) FROM admin_security_events").fetchone() == (0,)
        writer.rollback()

    recovered = _confirmed_offline_cli(filename)
    assert recovered.returncode == 0
    assert not recovered.stderr
    assert "Revoked 2" in recovered.stdout
    with sqlite3.connect(filename) as db:
        assert db.execute("SELECT COUNT(*) FROM admin_sessions").fetchone() == (0,)
        assert db.execute("SELECT kind FROM admin_security_events").fetchall() == [("all_sessions_revoked_local",)]


def test_non_busy_database_error_remains_generic_and_redacted(tmp_path):
    filename = tmp_path / "synthetic-private-schema.sqlite"
    _disposable_db(filename, audit=False)
    refused = _confirmed_offline_cli(filename)

    assert refused.returncode == 1
    assert refused.stdout == ""
    assert refused.stderr.strip() == (
        "Unable to confirm revocation. Verify the existing writable SQLite database and the admin/audit schema."
    )
    with sqlite3.connect(filename) as db:
        assert db.execute("SELECT COUNT(*) FROM admin_sessions").fetchone() == (2,)

@pytest.mark.parametrize(("sqlite_code", "recognized"), [
    (sqlite3.SQLITE_BUSY, True),
    (sqlite3.SQLITE_LOCKED, True),
    (sqlite3.SQLITE_BUSY_SNAPSHOT, True),
    (sqlite3.SQLITE_LOCKED_SHAREDCACHE, True),
    (sqlite3.SQLITE_READONLY, False),
    (None, False),
])
def test_lock_classification_only_accepts_sqlite_result_codes(sqlite_code, recognized):
    error = sqlite3.OperationalError("synthetic database is locked")
    if sqlite_code is not None:
        error.sqlite_errorcode = sqlite_code
    wrapped = OperationalError("synthetic fixture query", {}, error)
    assert _is_sqlite_lock_contention(wrapped) is recognized
    assert not _is_sqlite_lock_contention(OSError("synthetic database is locked"))
