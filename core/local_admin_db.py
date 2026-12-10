"""Local SQLite file helpers for administrator state."""
import os
import stat
import sqlite3
from pathlib import Path

from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.util import asbool
from sqlmodel import create_engine


class LocalAdminDatabaseError(ValueError):
    """Safe configuration error that does not expose a database URL or path."""


class UnsupportedAdminSQLiteURIError(LocalAdminDatabaseError):
    """An explicit SQLite URI has connection semantics these checks cannot preserve."""


class NonRegularAdminSQLitePathError(LocalAdminDatabaseError):
    """The configured path exists but is not a regular database file."""

    def __init__(self) -> None:
        super().__init__("The configured SQLite path must point to a regular file, not a directory or other file type.")


class UnavailableAdminSQLiteWALSidecarsError(LocalAdminDatabaseError):
    """The WAL companions cannot be confirmed as existing regular files."""

    def __init__(self) -> None:
        super().__init__("SQLite WAL companion files are missing or unavailable; database contents were not checked.")


SQLITE_ROLLBACK_REQUIRED_MESSAGE = (
    "SQLite requires rollback recovery before the read-only check can continue. "
    "Keep the database and its journal together, and rerun after your normal SQLite recovery process."
)


def admin_readonly_needs_rollback(error: BaseException) -> bool:
    original = error.orig if isinstance(error, DBAPIError) else error
    if not isinstance(original, sqlite3.Error):
        return False
    code = getattr(original, "sqlite_errorcode", None)
    return type(code) is int and code == getattr(sqlite3, "SQLITE_READONLY_ROLLBACK", None)


def _connect_admin_readonly(database: Path) -> sqlite3.Connection:
    # Check just the SQLite file header (versions at offsets 18 and 19).
    # mode=ro protects the main database but can create WAL/SHM sidecars.
    # Do not opt into immutable mode: it can miss changes in a live database.
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(database, flags)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise LocalAdminDatabaseError("Cannot access the configured SQLite file.")
            header = os.read(fd, 20)
        finally:
            os.close(fd)
    except OSError:
        raise LocalAdminDatabaseError("Cannot access the configured SQLite file.") from None
    if header.startswith(b"SQLite format 3\0") and header[18:20] == b"\x02\x02":
        for suffix in ("-wal", "-shm"):
            try:
                mode = database.with_name(database.name + suffix).lstat().st_mode
            except OSError:
                raise UnavailableAdminSQLiteWALSidecarsError() from None
            if not stat.S_ISREG(mode):
                raise UnavailableAdminSQLiteWALSidecarsError()
    # This is a metadata preflight, not a lock on a changing database or its sidecars.
    return sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True)


def configured_backend_is_sync_sqlite() -> bool:
    """Check the synchronous local CLI dialect without loading the DBAPI driver."""
    configured = os.environ.get("DATABASE_URL")
    if configured is None:
        return True
    url = make_url(configured)
    return url.get_backend_name() == "sqlite" and not url.get_dialect().is_async


def load_configured_admin_engine() -> Engine:
    """Load the engine only after the calling CLI validates its local configuration."""
    try:
        from .db import engine
    except ModuleNotFoundError:
        # Scope this to engine setup, not other CLI or application imports.
        raise LocalAdminDatabaseError("Cannot load the configured SQLite engine or its driver.") from None
    return engine


def open_admin_db_readonly(engine: Engine) -> tuple[Path, Engine]:
    name = engine.url.database
    if engine.dialect.name != "sqlite" or not name or name == ":memory:":
        raise LocalAdminDatabaseError("The local admin command requires an on-disk SQLite database.")
    # SQLAlchemy passes URI-enabled filenames and options to SQLite rather
    # than treating url.database as the literal filesystem path. Never
    # inspect or open a possibly different file by dropping those semantics.
    if asbool(engine.url.query.get("uri", False)):
        raise UnsupportedAdminSQLiteURIError(
            "SQLite URI filenames are not supported by local read-only diagnostics; use a plain SQLite file path."
        )
    try:
        database = Path(name).resolve()
        mode = database.stat().st_mode
    except (FileNotFoundError, NotADirectoryError):
        raise LocalAdminDatabaseError("Database file not found; verify that the command uses the application's database.") from None
    except (OSError, RuntimeError, ValueError):
        raise LocalAdminDatabaseError("Cannot access the configured SQLite file.") from None
    if not stat.S_ISREG(mode):
        raise NonRegularAdminSQLitePathError()
    readonly = create_engine(
        "sqlite://", creator=lambda: _connect_admin_readonly(database),
    )
    return database, readonly


def ensure_private_sqlite_file(engine: Engine) -> None:
    """Precreate ordinary on-disk SQLite files owner-only on POSIX.

    Existing data and file modes are never changed. The container's existing
    database symlink is intentionally resolved to its volume destination.
    Windows ACLs and explicit SQLite URI configurations are administrator-managed.
    """
    name = engine.url.database
    if (
        os.name != "posix" or engine.dialect.name != "sqlite" or not name
        or name == ":memory:" or asbool(engine.url.query.get("uri", False))
    ):
        return
    try:
        path = Path(name).resolve(strict=False)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    except FileExistsError:
        # No permission changes to installed files. Refuse unexpected final
        # objects rather than asking SQLite to open a device, FIFO or directory.
        try:
            mode = path.lstat().st_mode
        except OSError:
            raise LocalAdminDatabaseError("Cannot verify the configured SQLite file.") from None
        if not stat.S_ISREG(mode):
            raise LocalAdminDatabaseError("The configured SQLite database must resolve to a regular file.")
        return
    except (OSError, RuntimeError):
        raise LocalAdminDatabaseError("Cannot privately create the configured SQLite file.") from None
    try:
        mode = os.fstat(fd).st_mode
        if not stat.S_ISREG(mode) or mode & 0o077:
            raise LocalAdminDatabaseError("New SQLite file is not a private regular file.")
    finally:
        os.close(fd)
