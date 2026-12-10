"""Verify bounded, non-disclosing local admin diagnostics for unusual DB paths."""
import json
import os
from pathlib import Path
import subprocess
import sys
from unittest.mock import Mock

import pytest
from sqlmodel import create_engine

from core import local_admin_db


@pytest.mark.parametrize("error", [OSError, RuntimeError, ValueError])
def test_unresolvable_path_does_not_create_or_open_sqlite(tmp_path, monkeypatch, error):
    database = tmp_path / "synthetic-private-db.sqlite"
    engine = create_engine(f"sqlite:///{database}")
    resolver = Mock()
    resolver.resolve.side_effect = error(f"Cannot resolve {database}")
    monkeypatch.setattr(local_admin_db, "Path", Mock(return_value=resolver))
    open_readonly = Mock()
    monkeypatch.setattr(local_admin_db, "create_engine", open_readonly)
    with pytest.raises(local_admin_db.LocalAdminDatabaseError) as caught:
        local_admin_db.open_admin_db_readonly(engine)
    assert str(caught.value) == "Cannot access the configured SQLite file."
    assert caught.value.__suppress_context__
    assert not database.exists()
    open_readonly.assert_not_called()


def test_missing_file_keeps_distinct_message(tmp_path):
    database = tmp_path / "missing.sqlite"
    engine = create_engine(f"sqlite:///{database}")
    with pytest.raises(local_admin_db.LocalAdminDatabaseError, match="Database file not found"):
        local_admin_db.open_admin_db_readonly(engine)
    assert not database.exists()


@pytest.mark.parametrize(
    "module, args, code",
    [
        ("scripts.admin_security_check", ["--json"], 2),
        ("scripts.admin_security_check", ["--json", "--filesystem-only"], 2),
        ("scripts.admin_security_events", [], 1),
    ],
)
def test_local_admin_cli_hides_cyclic_database_paths(tmp_path, module, args, code):
    a = tmp_path / "synthetic-private-mount.sqlite"
    b = tmp_path / "linked-volume.sqlite"
    try:
        a.symlink_to(b)
        b.symlink_to(a)
    except (OSError, NotImplementedError):
        pytest.skip("Creating symlinks is not supported in this test environment.")
    repo = Path(__file__).resolve().parents[1]
    env = {"DATABASE_URL": f"sqlite:///{a.as_posix()}", "PYTHONDONTWRITEBYTECODE": "1"}
    for key in ("PATH", "SystemRoot"):
        if key in os.environ:
            env[key] = os.environ[key]
    completed = subprocess.run(
        [sys.executable, "-m", module, *args],
        cwd=repo, env=env, text=True, capture_output=True, timeout=10,
    )
    assert "Traceback" not in completed.stderr
    assert a.name not in completed.stderr + completed.stdout
    assert b.name not in completed.stderr + completed.stdout
    assert completed.returncode == code
    if code == 2:
        assert json.loads(completed.stdout)["database"] == "unavailable"
    else:
        assert completed.stderr.strip() in {
            "Cannot access the configured SQLite file.",
            "Database file not found; verify that the command uses the application's database.",
        }
    assert a.is_symlink() and b.is_symlink()


@pytest.mark.parametrize(
    "module, args, code, expected",
    [
        ("scripts.admin_security_check", ["--json"], 2, "unavailable"),
        ("scripts.admin_security_check", ["--json", "--filesystem-only"], 2, "unavailable"),
        ("scripts.admin_security_events", [], 1, "Database unavailable"),
        ("scripts.admin_security_check", ["--help"], 0, "usage:"),
        ("scripts.admin_security_events", ["--help"], 0, "usage:"),
        ("scripts.admin_security_events", ["--limit", "0"], 2, "--limit must be between"),
    ],
)
@pytest.mark.parametrize("database_url", [
    "sqlite://synthetic-mistyped-host/synthetic-local-fixture.sqlite",
    "postgresql+pg8000://fixture:synthetic-only@fixture.invalid/synthetic-local-fixture.sqlite",
    "sqlite+aiosqlite:///synthetic-local-fixture.sqlite",
    "sqlite+pysqlcipher:///synthetic-local-fixture.sqlite",
], ids=["malformed-sqlite", "unsupported-backend", "async-sqlite", "missing-sqlite-driver"])
def test_local_admin_cli_handles_invalid_database_configuration(tmp_path, module, args, code, expected, database_url):
    guard = """
import os
import runpy
import sys

def deny_io(event, args):
    if event == "sqlite3.connect" or event.startswith("socket."):
        raise AssertionError("Invalid configuration must not open a database or socket.")
    if event == "import" and os.environ["DATABASE_URL"].startswith(("postgresql", "sqlite+aiosqlite")) and args[0] in ("core.db", "pg8000", "aiosqlite"):
        raise AssertionError("Unsupported database must be refused before loading its engine or driver.")

if os.environ["DATABASE_URL"].startswith("sqlite+pysqlcipher"):
    sys.modules["sqlcipher3"] = None
    sys.modules["pysqlcipher3"] = None
sys.addaudithook(deny_io)
sys.argv = sys.argv[1:]
runpy.run_module(sys.argv[0], run_name="__main__")
"""
    env = {
        "DATABASE_URL": database_url,
        "PYTHONPATH": str(Path(__file__).resolve().parents[1]),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    for key in ("PATH", "SystemRoot"):
        if key in os.environ:
            env[key] = os.environ[key]
    result = subprocess.run(
        [sys.executable, "-c", guard, module, *args],
        cwd=tmp_path,
        env=env,
        text=True,
        capture_output=True,
        timeout=10,
    )
    output = result.stdout + result.stderr
    assert result.returncode == code
    assert "Traceback" not in output
    assert "synthetic-local-fixture.sqlite" not in output
    assert "synthetic-only" not in output
    assert list(tmp_path.iterdir()) == []
    if expected == "unavailable":
        assert json.loads(result.stdout) == {"database": "unavailable"}
        assert not result.stderr
    elif code == 0:
        assert expected in result.stdout and not result.stderr
    else:
        assert expected in result.stderr and not result.stdout


@pytest.mark.parametrize(
    "module, args, expected_code",
    [
        ("scripts.admin_security_check", ["--json"], 2),
        ("scripts.admin_security_check", ["--json", "--filesystem-only"], 2),
        ("scripts.admin_security_events", [], 1),
    ],
)
@pytest.mark.skipif(os.name != "posix", reason="POSIX filename containing a colon")
def test_local_checks_do_not_read_a_literal_path_instead_of_an_explicit_sqlite_uri(
    tmp_path, module, args, expected_code,
):
    import sqlite3

    expected_db = tmp_path / "fixture-service.sqlite"
    unrelated_db = tmp_path / "file:fixture-service.sqlite"
    for path, event in (
        (expected_db, "admin_initialized"),
        (unrelated_db, "password_changed"),
    ):
        with sqlite3.connect(path) as db:
            db.execute("CREATE TABLE admin_security_events (id INTEGER PRIMARY KEY, occurred_at TEXT, kind TEXT)")
            db.execute("INSERT INTO admin_security_events VALUES (?, ?, ?)", (1, "2026-01-01T00:00:00+00:00", event))
        path.chmod(0o600)
    before = {path: path.read_bytes() for path in (expected_db, unrelated_db)}

    guard = """
import runpy
import sys

def deny_io(event, args):
    if event == 'sqlite3.connect' or event.startswith('socket.'):
        raise AssertionError('An unsupported URI must not be opened by a local diagnostic.')

sys.addaudithook(deny_io)
sys.argv = sys.argv[1:]
runpy.run_module(sys.argv[0], run_name='__main__')
"""
    env = {
        "DATABASE_URL": "sqlite:///file:fixture-service.sqlite?mode=rw&uri=y",
        "PYTHONPATH": str(Path(__file__).resolve().parents[1]),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PATH": os.environ.get("PATH", os.defpath),
    }
    # The application driver opens the URI target, not the colon-prefixed file.
    service = create_engine(env["DATABASE_URL"])
    current = Path.cwd()
    try:
        os.chdir(tmp_path)
        with service.connect() as connection:
            assert connection.exec_driver_sql("SELECT kind FROM admin_security_events").scalar_one() == "admin_initialized"
    finally:
        service.dispose()
        os.chdir(current)
    result = subprocess.run(
        [sys.executable, "-c", guard, module, *args],
        cwd=tmp_path, env=env, text=True, capture_output=True, timeout=10,
    )
    output = result.stdout + result.stderr
    assert result.returncode == expected_code
    for raw in ("Traceback", "fixture-service.sqlite", "admin_initialized", "password_changed"):
        assert raw not in output
    if expected_code == 2:
        assert json.loads(result.stdout)["database"] == "unsupported_sqlite_uri"
        assert not result.stderr
    else:
        assert "SQLite URI filenames" in result.stderr and "plain SQLite file path" in result.stderr
        assert not result.stdout
    assert {path: path.read_bytes() for path in before} == before
    assert set(tmp_path.iterdir()) == set(before)


def _run_local_operator_check(path, module, args):
    env = {
        "DATABASE_URL": f"sqlite:///{path.as_posix()}",
        "PYTHONDONTWRITEBYTECODE": "1",
        **{key: os.environ[key] for key in ("PATH", "SystemRoot", "PYTHONPATH") if key in os.environ},
    }
    return subprocess.run(
        [sys.executable, "-m", module, *args],
        cwd=Path(__file__).resolve().parents[1],
        env=env,
        text=True,
        capture_output=True,
        timeout=10,
    )


@pytest.mark.parametrize(("module", "args", "code"), [
    ("scripts.admin_security_check", ["--json"], 2),
    ("scripts.admin_security_check", ["--json", "--filesystem-only"], 2),
    ("scripts.admin_security_check", [], 2),
    ("scripts.admin_security_events", [], 1),
])
def test_existing_directory_is_distinguished_from_a_missing_database(tmp_path, module, args, code):
    directory = tmp_path / "synthetic-private-directory.sqlite"
    directory.mkdir()
    guard = """
import runpy
import sys

def deny_sqlite_or_sockets(event, args):
    if event == "sqlite3.connect" or event.startswith("socket."):
        raise AssertionError("A directory configured as SQLite must not be opened.")

sys.addaudithook(deny_sqlite_or_sockets)
sys.argv = sys.argv[1:]
runpy.run_module(sys.argv[0], run_name="__main__")
"""
    env = {
        "DATABASE_URL": f"sqlite:///{directory.as_posix()}",
        "PYTHONPATH": str(Path(__file__).resolve().parents[1]),
        "PYTHONDONTWRITEBYTECODE": "1",
        **{key: os.environ[key] for key in ("PATH", "SystemRoot") if key in os.environ},
    }
    result = subprocess.run(
        [sys.executable, "-c", guard, module, *args],
        cwd=tmp_path, env=env, text=True, capture_output=True, timeout=10,
    )
    assert result.returncode == code
    output = result.stdout + result.stderr
    assert all(raw not in output for raw in ("Traceback", directory.name, "Database file not found"))
    assert list(tmp_path.iterdir()) == [directory] and list(directory.iterdir()) == []
    if "--json" in args:
        assert not result.stderr
        report = json.loads(result.stdout)
        assert report["database"] == "unavailable"
        assert report["database_reason"] == "not_regular_file"
    elif module == "scripts.admin_security_events":
        assert not result.stdout and "must point to a regular file" in result.stderr
    else:
        assert not result.stderr and "must point to a regular file" in result.stdout


def _add_wal_fixture_event(db):
    db.execute("CREATE TABLE admin_security_events (id INTEGER PRIMARY KEY, occurred_at TEXT, kind TEXT)")
    db.execute("INSERT INTO admin_security_events VALUES (?, ?, ?)", (1, "2026-01-01T00:00:00+00:00", "admin_initialized"))
    db.commit()


@pytest.mark.parametrize(
    "module, args, expected",
    [
        ("scripts.admin_security_check", ["--json"], 2),
        ("scripts.admin_security_check", [], 2),
        ("scripts.admin_security_events", [], 1),
        ("scripts.admin_security_check", ["--json", "--filesystem-only"], None),
    ],
)
def test_closed_wal_diagnostics_do_not_create_missing_files(tmp_path, module, args, expected):
    import sqlite3
    from contextlib import closing

    path = tmp_path / "synthetic-private-wal.sqlite"
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
        _add_wal_fixture_event(db)
    path.chmod(0o600)
    assert set(tmp_path.iterdir()) == {path}
    content = path.read_bytes()

    result = _run_local_operator_check(path, module, args)

    assert set(tmp_path.iterdir()) == {path}
    assert path.read_bytes() == content
    out = result.stdout + result.stderr
    assert not any(raw in out for raw in ("Traceback", path.name, "admin_initialized"))
    if expected is None:
        assert result.returncode == (0 if os.name == "posix" else 1)
        report = json.loads(result.stdout)
        assert "database" not in report
        assert report["db_wal_mode"] == ("not_present" if os.name == "posix" else "not_checked")
    else:
        assert result.returncode == expected
        if "--json" in args:
            assert json.loads(result.stdout)["database"] == "wal_sidecars_unavailable"
        else:
            assert "WAL companion files" in out


def test_active_wal_audit_reads_uncheckpointed_event_with_existing_sidecars(tmp_path):
    import sqlite3
    from contextlib import closing

    path = tmp_path / "synthetic-active-wal.sqlite"
    wal = path.with_name(path.name + "-wal")
    shm = path.with_name(path.name + "-shm")
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
        db.execute("PRAGMA wal_autocheckpoint=0")
        _add_wal_fixture_event(db)
        assert path.is_file() and wal.is_file() and shm.is_file()
        before = {file: file.read_bytes() for file in (path, wal)}

        audit = _run_local_operator_check(path, "scripts.admin_security_events", [])
        check = _run_local_operator_check(path, "scripts.admin_security_check", ["--json"])

        assert audit.returncode == 0 and not audit.stderr
        assert audit.stdout.strip() == "2026-01-01T00:00:00.000+00:00\tadmin_initialized"
        assert path.name not in audit.stdout
        assert check.returncode == 1 and not check.stderr
        report = json.loads(check.stdout)
        assert report["database"] == "read_only" and report["audit_table"] == "present"
        assert set(tmp_path.iterdir()) == {path, wal, shm}
        assert {file: file.read_bytes() for file in before} == before


def test_interrupted_rollback_storage_reports_read_only_recovery_required(tmp_path):
    import sqlite3
    from contextlib import closing

    path = tmp_path / "synthetic-private-rollback.sqlite"
    journal = path.with_name(path.name + "-journal")
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("PRAGMA journal_mode=DELETE").fetchone() == ("delete",)
        _add_wal_fixture_event(db)
        db.execute("CREATE TABLE storage_fixture (id INTEGER PRIMARY KEY, value BLOB)")
        db.executemany("INSERT INTO storage_fixture (value) VALUES (?)", [(b"a" * 3000,)] * 32)
        db.commit()
    path.chmod(0o600)
    initial = path.read_bytes()
    # In a fresh process, interrupt an ordinary synthetic write after SQLite
    # has spilled its cache. Neither diagnostic may perform the required rollback.
    interrupted = """
import os, sqlite3, sys
db = sqlite3.connect(sys.argv[1])
db.execute("PRAGMA cache_size=5")
db.execute("PRAGMA synchronous=FULL")
db.execute("BEGIN IMMEDIATE")
db.execute("UPDATE storage_fixture SET value=?", (b"b" * 3000,))
os._exit(0)
"""
    subprocess.run([sys.executable, "-c", interrupted, str(path)], timeout=10, check=True)
    assert journal.is_file() and path.read_bytes() != initial
    before = {file: file.read_bytes() for file in (path, journal)}
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as readonly:
        with pytest.raises(sqlite3.OperationalError) as refused:
            readonly.execute("SELECT name FROM sqlite_master").fetchall()
    assert refused.value.sqlite_errorcode == sqlite3.SQLITE_READONLY_ROLLBACK

    filesystem = _run_local_operator_check(path, "scripts.admin_security_check", ["--json", "--filesystem-only"])
    assert filesystem.returncode == (0 if os.name == "posix" else 1) and not filesystem.stderr
    assert "database" not in json.loads(filesystem.stdout)
    machine = _run_local_operator_check(path, "scripts.admin_security_check", ["--json"])
    assert machine.returncode == 2 and not machine.stderr
    report = json.loads(machine.stdout)
    assert report["database"] == "sqlite_rollback_required"
    assert "session_table" not in report and "audit_table" not in report
    human = _run_local_operator_check(path, "scripts.admin_security_check", [])
    audit = _run_local_operator_check(path, "scripts.admin_security_events", [])
    assert human.returncode == 2 and not human.stderr
    assert audit.returncode == 1 and not audit.stdout
    for output in (human.stdout, audit.stderr):
        assert "SQLite requires rollback recovery" in output
        assert "Keep the database and its journal together" in output
        assert all(item not in output for item in (str(path), path.name, "Traceback", "admin_initialized"))
    assert set(tmp_path.iterdir()) == {path, journal}
    assert {file: file.read_bytes() for file in before} == before

    # Only this explicitly writable synthetic connection performs the recovery.
    with closing(sqlite3.connect(path)) as writer:
        assert writer.execute("SELECT count(*) FROM storage_fixture WHERE value = ?", (b"a" * 3000,)).fetchone() == (32,)
    assert not journal.exists() and path.read_bytes() == initial
    recovered = _run_local_operator_check(path, "scripts.admin_security_events", [])
    assert recovered.returncode == 0 and not recovered.stderr
    assert recovered.stdout.strip() == "2026-01-01T00:00:00.000+00:00\tadmin_initialized"


def test_admin_readonly_recovery_requires_exact_driver_result_not_error_text(monkeypatch):
    import sqlite3

    from sqlalchemy.exc import OperationalError

    error = sqlite3.OperationalError("synthetic recovery error")
    wrapped = OperationalError("synthetic database reflection", {}, error)
    assert not local_admin_db.admin_readonly_needs_rollback(wrapped)
    for unrelated in (sqlite3.SQLITE_READONLY, sqlite3.SQLITE_READONLY_RECOVERY, sqlite3.SQLITE_BUSY):
        error.sqlite_errorcode = unrelated
        assert not local_admin_db.admin_readonly_needs_rollback(wrapped)
    error.sqlite_errorcode = sqlite3.SQLITE_READONLY_ROLLBACK
    assert local_admin_db.admin_readonly_needs_rollback(wrapped)
    assert not local_admin_db.admin_readonly_needs_rollback(OSError("synthetic recovery error"))
    monkeypatch.delattr(sqlite3, "SQLITE_READONLY_ROLLBACK")
    assert not local_admin_db.admin_readonly_needs_rollback(wrapped)
