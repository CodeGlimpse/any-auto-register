"""Invalidate existing admin sessions locally without changing credentials."""
import argparse
import sqlite3
import sys
from pathlib import Path

from sqlalchemy import delete, table
from sqlalchemy.exc import DBAPIError, SQLAlchemyError
from sqlmodel import Session, create_engine

from core.admin_security_events import record_admin_event

_CONFIRM = "REVOKE ALL ADMIN SESSIONS"
# Explicit-path offline recovery must not load the application database configuration.
_ADMIN_SESSIONS_TABLE = table("admin_sessions")


def revoke_all_local_sessions(database: Path) -> int:
    """Open an existing database only; revocation and its audit row commit together."""
    database = database.resolve(strict=True)
    if not database.is_file():
        raise ValueError("An existing SQLite file is required.")
    engine = create_engine(
        "sqlite://", creator=lambda: sqlite3.connect(f"{database.as_uri()}?mode=rw", uri=True),
    )
    try:
        with Session(engine) as db, db.begin():
            deleted = db.exec(delete(_ADMIN_SESSIONS_TABLE)).rowcount
            if deleted < 0:
                raise RuntimeError("Session revocation count was not available.")
            record_admin_event(db, "all_sessions_revoked_local")
        return deleted
    finally:
        engine.dispose()


def _is_sqlite_lock_contention(error: BaseException) -> bool:
    original = error.orig if isinstance(error, DBAPIError) else error
    if not isinstance(original, sqlite3.Error):
        return False
    code = getattr(original, "sqlite_errorcode", None)
    # SQLite extended result codes keep their primary result code in the lower byte.
    return type(code) is int and (code & 0xFF) in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, required=True, help="Explicit path to the current application's SQLite database.")
    args = parser.parse_args()
    if not sys.stdin.isatty():
        raise SystemExit("Session revocation requires an interactive local terminal.")
    try:
        response = input(f"This will sign out every existing admin session and cancel pending admin logins. Type {_CONFIRM} to continue: ")
    except (EOFError, KeyboardInterrupt):
        raise SystemExit("Canceled; no session changes were made.") from None
    if response != _CONFIRM:
        raise SystemExit("Canceled; no session changes were made.")
    try:
        deleted = revoke_all_local_sessions(args.database)
    except (OSError, ValueError, RuntimeError, SQLAlchemyError) as exc:
        if _is_sqlite_lock_contention(exc):
            raise SystemExit(
                "The SQLite database is busy. Wait for other database activity to finish, then retry session revocation."
            ) from None
        raise SystemExit("Unable to confirm revocation. Verify the existing writable SQLite database and the admin/audit schema.") from None
    print(f"Revoked {deleted} existing administrator session or pending login record(s).")


if __name__ == "__main__":
    main()
