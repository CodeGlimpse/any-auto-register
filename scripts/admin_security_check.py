"""Check local administrator security settings without starting the service."""
import argparse
import ipaddress
import json
import os
import stat

from sqlalchemy import inspect
from sqlalchemy.exc import SQLAlchemyError
from sqlmodel import Session

from api.auth import AdminSession, _config, password_hash_scheme
from core.admin_security_events import AdminSecurityEvent
from core.config_store import ConfigItem
from core.db import engine
from core.local_admin_db import LocalAdminDatabaseError, open_admin_db_readonly


def _bind_scope(host: str) -> str:
    if host.lower() == "localhost":
        return "loopback"
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return "not_verified"
    if addr.is_unspecified:
        return "all_interfaces"
    return "loopback" if addr.is_loopback else "non_loopback"


def collect_local_checks() -> tuple[dict[str, str], int]:
    results = {"configured_bind": _bind_scope(os.environ.get("HOST", "127.0.0.1"))}
    try:
        database, readonly = open_admin_db_readonly(engine)
    except (LocalAdminDatabaseError, OSError):
        return {**results, "database": "unavailable"}, 2
    try:
        results["database"] = "read_only"
        if os.name == "posix":
            private = not (stat.S_IMODE(database.stat().st_mode) & 0o077)
            results["db_file_mode"] = "owner_only" if private else "group_or_other"
        else:
            results["db_file_mode"] = "not_checked"
        tables = set(inspect(readonly).get_table_names())
        results["session_table"] = "present" if AdminSession.__tablename__ in tables else "missing"
        results["audit_table"] = "present" if AdminSecurityEvent.__tablename__ in tables else "missing"
        if ConfigItem.__tablename__ in tables:
            with Session(readonly) as db:
                results["password_hash"] = password_hash_scheme(_config(db, "auth_password_hash"))
                results["totp"] = "configured" if _config(db, "auth_totp_secret") else "not_configured"
        else:
            results["password_hash"] = "unknown"
            results["totp"] = "unknown"
    except (SQLAlchemyError, OSError, ValueError):
        return {**results, "database": "unreadable"}, 2
    finally:
        readonly.dispose()

    action = any((
        results["configured_bind"] != "loopback",
        results["db_file_mode"] == "group_or_other",
        results["session_table"] != "present",
        results["audit_table"] != "present",
        results["password_hash"] != "pbkdf2_sha256",
        results["totp"] != "configured",
    ))
    return results, int(action)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Output status labels only in JSON.")
    args = parser.parse_args()
    results, status = collect_local_checks()
    if args.json:
        print(json.dumps(results, sort_keys=True))
    else:
        for key, value in results.items():
            print(f"{key}: {value}")
        print("Configuration only: live sockets, container host ports, reverse proxies, and ACLs are not checked.")
    raise SystemExit(status)


if __name__ == "__main__":
    main()
