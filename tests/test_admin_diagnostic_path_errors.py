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
