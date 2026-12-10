"""Read the recent administrator security trail on the host."""
import argparse
from datetime import datetime, timezone

from sqlalchemy import inspect
from sqlalchemy.exc import SQLAlchemyError
from sqlmodel import Session

from core.admin_security_events import AdminEventKind, AdminSecurityEvent, RETENTION_LIMIT, recent_admin_events
from core.local_admin_db import (
    SQLITE_ROLLBACK_REQUIRED_MESSAGE,
    LocalAdminDatabaseError,
    UnavailableAdminSQLiteWALSidecarsError,
    admin_readonly_needs_rollback,
    configured_backend_is_sync_sqlite,
    load_configured_admin_engine,
    open_admin_db_readonly,
)

try:
    if not configured_backend_is_sync_sqlite():
        raise LocalAdminDatabaseError("The local admin command requires an on-disk SQLite database.")
    engine = load_configured_admin_engine()
except (SQLAlchemyError, ValueError):
    # Invalid configuration can fail before SQLite is opened.
    engine = None


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=20, help=f"Show 1–{RETENTION_LIMIT} events, newest first.")
    args = parser.parse_args()
    if not 1 <= args.limit <= RETENTION_LIMIT:
        parser.error(f"--limit must be between 1 and {RETENTION_LIMIT}")
    if engine is None:
        raise SystemExit("Database unavailable; verify the configured SQLite database.")
    try:
        _, readonly = open_admin_db_readonly(engine)
    except LocalAdminDatabaseError as exc:
        raise SystemExit(str(exc)) from None
    try:
        if not inspect(readonly).has_table(AdminSecurityEvent.__tablename__):
            raise SystemExit("The updated administrator service has not initialized the audit table.")
        with Session(readonly) as db:
            events = recent_admin_events(db, args.limit)
    except UnavailableAdminSQLiteWALSidecarsError as exc:
        raise SystemExit(str(exc)) from None
    except (LocalAdminDatabaseError, OSError, SQLAlchemyError) as exc:
        if admin_readonly_needs_rollback(exc):
            raise SystemExit(SQLITE_ROLLBACK_REQUIRED_MESSAGE) from None
        raise SystemExit("Cannot read the administrator audit history. Verify the configured SQLite database and audit schema.") from None
    finally:
        readonly.dispose()
    if not events:
        print("No admin security events recorded.")
        return
    for event in events:
        # Never echo a raw database event type if an invalid record was inserted.
        try:
            kind = AdminEventKind(event.kind).value
        except (TypeError, ValueError, OverflowError):
            kind = "unknown"
        try:
            timestamp = datetime.fromisoformat(event.occurred_at)
            when = timestamp.astimezone(timezone.utc).isoformat(timespec="milliseconds") if timestamp.tzinfo else "unknown-time"
        except (TypeError, ValueError, OverflowError):
            when = "unknown-time"
        print(f"{when}\t{kind}")


if __name__ == "__main__":
    main()
