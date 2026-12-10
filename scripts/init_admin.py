"""Initialize the management password without listening on a network socket."""
from __future__ import annotations

import argparse
from getpass import GetPassWarning, getpass
import sys
from typing import TYPE_CHECKING
from urllib.parse import unquote
import warnings

if TYPE_CHECKING:
    from sqlalchemy.engine import Engine


def _is_in_memory_sqlite(engine: Engine) -> bool:
    if engine.dialect.name != "sqlite":
        return False
    database = engine.url.database
    if not database or database == ":memory:":
        return True
    # Match the same SQLite driver option coercion used by SQLAlchemy.
    from sqlalchemy.util import asbool

    query = engine.url.query
    uri_enabled = asbool(query.get("uri", False))
    return uri_enabled and database.startswith("file:") and (
        unquote(database) == "file::memory:" or query.get("mode") == "memory"
    )


def main(argv: list[str] | None = None) -> None:
    argparse.ArgumentParser(description=__doc__).parse_args(argv)
    if not sys.stdin.isatty():
        raise SystemExit("Run initialization from an interactive local terminal.")

    from sqlalchemy.exc import SQLAlchemyError

    from core.local_admin_db import configured_backend_is_sync_sqlite, load_configured_admin_engine

    try:
        # Refuse external database backends before constructing their engine or loading a driver.
        if not configured_backend_is_sync_sqlite():
            raise SystemExit("Administrator initialization requires a local SQLite database with a synchronous driver.")
        engine = load_configured_admin_engine()
        from api.auth import initialize_admin
    except (OSError, SQLAlchemyError, ValueError):
        raise SystemExit("Database unavailable; verify the configured application database.") from None
    # A memory-only store disappears when the CLI exits. Never report that as initialization.
    if _is_in_memory_sqlite(engine):
        raise SystemExit("Administrator initialization requires a persistent SQLite database, not an in-memory one.")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", GetPassWarning)
            password = getpass("New admin password (12+ characters): ")
            repeated = getpass("Repeat admin password: ")
    except GetPassWarning:
        raise SystemExit(
            "Cannot hide password input. Run initialization in a local terminal that supports hidden input."
        ) from None
    except (EOFError, KeyboardInterrupt):
        raise SystemExit("Canceled; no administrator password was initialized.") from None
    if password != repeated:
        raise SystemExit("Passwords do not match.")
    try:
        initialize_admin(password)
    except (OSError, SQLAlchemyError):
        raise SystemExit(
            "Unable to confirm administrator initialization. Verify the application "
            "database configuration, write access, and administrator schema before retrying."
        ) from None
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    print("Management password initialized.")


if __name__ == "__main__":
    main()
