"""POSIX SQLite permissions checked against disposable synthetic databases."""
import os
import stat

import pytest
from sqlmodel import create_engine

from api import auth
from core import db
from core.local_admin_db import ensure_private_sqlite_file


pytestmark = pytest.mark.skipif(os.name != "posix", reason="Windows uses ACLs")


def test_local_admin_bootstrap_creates_owner_only_database(tmp_path, monkeypatch):
    path = tmp_path / "fresh.sqlite"
    engine = create_engine(f"sqlite:///{path}")
    monkeypatch.setattr(auth, "engine", engine)
    monkeypatch.setattr(auth, "_get_env_fallback_value", lambda key: "")
    previous = os.umask(0o022)
    try:
        auth.initialize_admin("synthetic-admin-storage-password")
    finally:
        os.umask(previous)
        engine.dispose()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_db_init_creates_a_private_file_behind_container_symlink(tmp_path, monkeypatch):
    path = tmp_path / "runtime" / "account_manager.db"
    path.parent.mkdir()
    link = tmp_path / "account_manager.db"
    link.symlink_to(path)
    engine = create_engine(f"sqlite:///{link}")
    monkeypatch.setattr(db, "engine", engine)
    previous = os.umask(0o022)
    try:
        db.init_db()
    finally:
        os.umask(previous)
        engine.dispose()
    assert link.is_symlink()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_private_creation_never_changes_configured_existing_file(tmp_path):
    path = tmp_path / "existing.sqlite"
    path.write_bytes(b"synthetic-existing-data")
    path.chmod(0o640)
    engine = create_engine(f"sqlite:///{path}")
    try:
        ensure_private_sqlite_file(engine)
        ensure_private_sqlite_file(engine)
    finally:
        engine.dispose()
    assert path.read_bytes() == b"synthetic-existing-data"
    assert stat.S_IMODE(path.stat().st_mode) == 0o640


def test_private_creation_rejects_nonregular_target_without_replacing_it(tmp_path):
    from core.local_admin_db import LocalAdminDatabaseError

    original = tmp_path / "nonregular"
    original.mkdir()
    link = tmp_path / "symlink.sqlite"
    link.symlink_to(original)
    engine = create_engine(f"sqlite:///{link}")
    try:
        with pytest.raises(LocalAdminDatabaseError, match="regular file"):
            ensure_private_sqlite_file(engine)
    finally:
        engine.dispose()
    assert link.is_symlink() and original.is_dir()


@pytest.mark.parametrize("journal_mode,suffixes", [("DELETE", ["-journal"]), ("WAL", ["-wal", "-shm"])])
def test_fresh_db_derived_sqlite_sidecars_are_private(tmp_path, journal_mode, suffixes):
    import sqlite3

    path = tmp_path / "sidecars.sqlite"
    engine = create_engine(f"sqlite:///{path}")
    previous = os.umask(0o022)
    try:
        ensure_private_sqlite_file(engine)
        connection = sqlite3.connect(path)
        try:
            assert connection.execute(f"PRAGMA journal_mode={journal_mode}").fetchone()[0].upper() == journal_mode
            connection.execute("CREATE TABLE fixture (value TEXT)")
            connection.execute("INSERT INTO fixture VALUES ('synthetic')")
            for suffix in suffixes:
                sidecar = path.with_name(path.name + suffix)
                assert sidecar.exists(), suffix
                assert stat.S_IMODE(sidecar.stat().st_mode) & 0o077 == 0
        finally:
            connection.close()
    finally:
        os.umask(previous)
        engine.dispose()
