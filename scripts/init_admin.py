"""Initialize the management password without listening on a network socket."""
from getpass import GetPassWarning, getpass
import sys
import warnings

from sqlalchemy.exc import SQLAlchemyError


def main() -> None:
    if not sys.stdin.isatty():
        raise SystemExit("Run initialization from an interactive local terminal.")
    try:
        from api.auth import initialize_admin
    except (OSError, SQLAlchemyError, ValueError):
        raise SystemExit("Database unavailable; verify the configured application database.") from None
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
