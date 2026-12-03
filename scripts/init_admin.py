"""Initialize the management password without listening on a network socket."""
from getpass import getpass
import sys

from api.auth import initialize_admin


def main() -> None:
    if not sys.stdin.isatty():
        raise SystemExit("Run initialization from an interactive local terminal.")
    password = getpass("New admin password (12+ characters): ")
    if password != getpass("Repeat admin password: "):
        raise SystemExit("Passwords do not match.")
    try:
        initialize_admin(password)
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    print("Management password initialized.")


if __name__ == "__main__":
    main()
