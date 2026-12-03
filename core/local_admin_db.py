"""Read-only SQLite access for host-local administrator commands."""
import sqlite3
from pathlib import Path

from sqlalchemy.engine import Engine
from sqlmodel import create_engine


class LocalAdminDatabaseError(ValueError):
    """Safe configuration error that does not expose a database URL or path."""


def open_admin_db_readonly(engine: Engine) -> tuple[Path, Engine]:
    name = engine.url.database
    if engine.dialect.name != "sqlite" or not name or name == ":memory:":
        raise LocalAdminDatabaseError("The local admin command requires an on-disk SQLite database.")
    try:
        database = Path(name).resolve()
        if not database.is_file():
            raise LocalAdminDatabaseError("Database file not found; verify that the command uses the application's database.")
    except OSError:
        raise LocalAdminDatabaseError("Cannot access the configured SQLite file.") from None
    readonly = create_engine(
        "sqlite://", creator=lambda: sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True),
    )
    return database, readonly
