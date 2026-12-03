"""Read the recent administrator security trail on the host."""
import argparse
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import inspect
from sqlmodel import Session, create_engine

from core.admin_security_events import AdminEventKind, AdminSecurityEvent, RETENTION_LIMIT, recent_admin_events
from core.db import engine


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=20, help=f"Show 1–{RETENTION_LIMIT} events, newest first.")
    args = parser.parse_args()
    if not 1 <= args.limit <= RETENTION_LIMIT:
        parser.error(f"--limit must be between 1 and {RETENTION_LIMIT}")
    if engine.dialect.name != "sqlite" or not engine.url.database or engine.url.database == ":memory:":
        raise SystemExit("The local audit reader requires an on-disk SQLite database.")
    database = Path(engine.url.database).resolve()
    if not database.is_file():
        raise SystemExit("Database file not found; verify that the command uses the application's database.")
    readonly = create_engine(
        "sqlite://", creator=lambda: sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True),
    )
    try:
        if not inspect(readonly).has_table(AdminSecurityEvent.__tablename__):
            raise SystemExit("The updated administrator service has not initialized the audit table.")
        with Session(readonly) as db:
            events = recent_admin_events(db, args.limit)
    finally:
        readonly.dispose()
    if not events:
        print("No admin security events recorded.")
        return
    for event in events:
        # Never echo a raw database event type if an invalid record was inserted.
        try:
            kind = AdminEventKind(event.kind).value
        except (ValueError, OverflowError):
            kind = "unknown"
        try:
            timestamp = datetime.fromisoformat(event.occurred_at)
            when = timestamp.astimezone(timezone.utc).isoformat(timespec="milliseconds") if timestamp.tzinfo else "unknown-time"
        except (ValueError, OverflowError):
            when = "unknown-time"
        print(f"{when}\t{kind}")


if __name__ == "__main__":
    main()
