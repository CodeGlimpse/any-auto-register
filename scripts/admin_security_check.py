"""Check local administrator security settings without starting the service."""
import argparse
import base64
from codecs import BOM_UTF8
import ipaddress
import json
import os
import stat
from pathlib import Path

from sqlalchemy import Table, inspect
from sqlalchemy.engine.reflection import Inspector
from sqlalchemy.exc import SQLAlchemyError
from sqlmodel import Session, select

from core.admin_security_events import AdminSecurityEvent
from core.local_admin_db import (
    SQLITE_ROLLBACK_REQUIRED_MESSAGE,
    LocalAdminDatabaseError,
    NonRegularAdminSQLitePathError,
    UnavailableAdminSQLiteWALSidecarsError,
    UnsupportedAdminSQLiteURIError,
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
    # Invalid configuration can fail during engine setup, before SQLite is opened.
    engine = None
else:
    from api.auth import AdminSession, _config, admin_idle_timeout, admin_totp_configuration, password_hash_scheme
    from core.config_store import ConfigItem, _ENV_FILE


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


def _file_mode(path: Path, *, optional: bool = False) -> str:
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return "not_present" if optional else "unknown"
    except OSError:
        return "unknown"
    if not stat.S_ISREG(mode):
        return "unexpected_file_type"
    return "group_or_other" if mode & 0o077 else "owner_only"


def _filesystem_status(database: Path) -> dict[str, str]:
    if os.name != "posix":
        return dict.fromkeys(
            ("db_file_mode", "db_parent_mode", "db_wal_mode", "db_shm_mode", "db_journal_mode"),
            "not_checked",
        )
    try:
        parent_mode = database.parent.stat().st_mode
        parent_status = "group_or_other_writable" if parent_mode & 0o022 else "not_group_or_other_writable"
    except OSError:
        parent_status = "unknown"
    return {
        "db_file_mode": _file_mode(database),
        "db_parent_mode": parent_status,
        "db_wal_mode": _file_mode(database.with_name(database.name + "-wal"), optional=True),
        "db_shm_mode": _file_mode(database.with_name(database.name + "-shm"), optional=True),
        "db_journal_mode": _file_mode(database.with_name(database.name + "-journal"), optional=True),
    }


def _idle_status() -> str:
    try:
        return "enabled" if admin_idle_timeout() else "disabled"
    except ValueError:
        # Startup refuses invalid values. Report the condition only, never
        # echo process environment values into a diagnostic.
        return "invalid_configuration"


def _first_admin_setting_after_bom(path: Path) -> tuple[str, str] | None:
    """Recognize a first admin key without reading its value or changing config loading."""
    try:
        if not path.is_file():
            return None
        with path.open("rb", buffering=0) as env:
            if env.read(len(BOM_UTF8)) != BOM_UTF8:
                return None
            prefix = bytearray()
            for _ in range(128):
                character = env.read(1)
                if character == b"=":
                    break
                if character in (b"", b"\r", b"\n"):
                    return None
                prefix.extend(character)
            else:
                return None
    except OSError:
        return None

    name = prefix.strip()
    if name.lower().startswith(b"export "):
        name = name[7:].strip()
    for key, field in (("auth_password_hash", "password_hash"), ("auth_totp_secret", "totp")):
        if name in (key.encode("ascii"), key.upper().encode("ascii")):
            return key, field
    return None


def _required_columns_status(inspector: Inspector, table_names: set[str], model_table: Table) -> str:
    if model_table.name not in table_names:
        return "missing"
    found = {column["name"] for column in inspector.get_columns(model_table.name)}
    return "present" if set(model_table.columns.keys()) <= found else "missing_columns"


def collect_local_checks(*, filesystem_only: bool = False) -> tuple[dict[str, str], int]:
    if engine is None:
        return {"database": "unavailable"}, 2
    results = {} if filesystem_only else {
        "configured_bind": _bind_scope(os.environ.get("HOST", "127.0.0.1")),
        "admin_idle_timeout": _idle_status(),
    }
    try:
        database, readonly = open_admin_db_readonly(engine)
    except UnsupportedAdminSQLiteURIError:
        return {**results, "database": "unsupported_sqlite_uri"}, 2
    except NonRegularAdminSQLitePathError:
        return {**results, "database": "unavailable", "database_reason": "not_regular_file"}, 2
    except (LocalAdminDatabaseError, OSError):
        return {**results, "database": "unavailable"}, 2
    try:
        filesystem = _filesystem_status(database)
        results.update(filesystem)
        modes_requiring_review = {
            "group_or_other", "group_or_other_writable", "unexpected_file_type", "unknown", "not_checked",
        }
        filesystem_action = any(mode in modes_requiring_review for mode in filesystem.values())
        if filesystem_only:
            return results, int(filesystem_action)
        if "unexpected_file_type" in filesystem.values():
            return {**results, "database": "not_opened"}, 2
        results["database"] = "read_only"
        inspector = inspect(readonly)
        tables = set(inspector.get_table_names())
        results["session_table"] = _required_columns_status(inspector, tables, AdminSession.__table__)
        results["audit_table"] = _required_columns_status(inspector, tables, AdminSecurityEvent.__table__)
        if ConfigItem.__tablename__ in tables:
            with Session(readonly) as db:
                stored_hash = _config(db, "auth_password_hash")
                secret = _config(db, "auth_totp_secret")
                results["password_hash"] = (
                    password_hash_scheme(stored_hash) if isinstance(stored_hash, str) else "unsupported"
                )
                results["totp"] = (
                    admin_totp_configuration(secret) if isinstance(secret, str) else "invalid_configuration"
                )
                if results["totp"] == "configured":
                    # RFC 4226 section 4 R6 requires at least 128 bits. Preserve
                    # the existing decoder/login compatibility for legacy seeds;
                    # this read-only diagnostic reports length, not actual entropy.
                    key_bytes = len(base64.b32decode(secret.upper()))
                    results["totp_key_length"] = "meets_minimum" if key_bytes >= 16 else "below_minimum"
                if "not_configured" in (results["password_hash"], results["totp"]):
                    first_setting = _first_admin_setting_after_bom(_ENV_FILE)
                    if first_setting is not None:
                        key, field = first_setting
                        if results[field] == "not_configured":
                            stored_key = db.exec(select(ConfigItem.key).where(ConfigItem.key == key)).first()
                            if stored_key is None:
                                results["admin_env_encoding"] = f"utf8_bom_first_{field}_ignored"
        else:
            results["password_hash"] = "unknown"
            results["totp"] = "unknown"
    except UnavailableAdminSQLiteWALSidecarsError:
        return {**results, "database": "wal_sidecars_unavailable"}, 2
    except (SQLAlchemyError, OSError, ValueError) as exc:
        status = "sqlite_rollback_required" if admin_readonly_needs_rollback(exc) else "unreadable"
        return {**results, "database": status}, 2
    finally:
        readonly.dispose()

    action = any((
        results["configured_bind"] != "loopback",
        results["admin_idle_timeout"] == "invalid_configuration",
        filesystem_action,
        results["session_table"] != "present",
        results["audit_table"] != "present",
        results["password_hash"] != "pbkdf2_sha256",
        results["totp"] != "configured",
        results.get("totp_key_length") == "below_minimum",
    ))
    return results, int(action)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Output status labels only in JSON.")
    parser.add_argument("--filesystem-only", action="store_true", help="Inspect POSIX file modes without connecting to SQLite.")
    args = parser.parse_args()
    results, status = collect_local_checks(filesystem_only=args.filesystem_only)
    if args.json:
        print(json.dumps(results, sort_keys=True))
    else:
        for key, value in results.items():
            print(f"{key}: {value}")
        if results.get("database_reason") == "not_regular_file":
            print(str(NonRegularAdminSQLitePathError()))
        if results.get("database") == "unsupported_sqlite_uri":
            print("Use a plain SQLite file path for local read-only diagnostics.")
        if results.get("database") == "wal_sidecars_unavailable":
            print(str(UnavailableAdminSQLiteWALSidecarsError()))
        if results.get("database") == "sqlite_rollback_required":
            print(SQLITE_ROLLBACK_REQUIRED_MESSAGE)
        if "admin_env_encoding" in results:
            print("The first administrator .env setting is ignored. Save .env as UTF-8 without a BOM, then rerun this check.")
        if results.get("totp_key_length") == "below_minimum":
            print("The configured TOTP key has fewer than 128 bits. Plan a secure rotation through the existing administrator settings; the check does not change credentials.")
        if results.get("totp_key_length") is not None:
            print("TOTP key length checks the decoded size only, not randomness or storage security.")
        if results.get("admin_idle_timeout") == "invalid_configuration":
            print("Set APP_ADMIN_IDLE_SECONDS to 0 (disabled) or an integer from 120 to 86400.")
        if any(results.get(key) == "missing_columns" for key in ("session_table", "audit_table")):
            print("Verify the configured SQLite database and its administrator schema before use.")
        if results.get("db_file_mode") == "not_checked":
            print("Filesystem permissions were not checked on this platform.")
        print("POSIX mode metadata only: ACLs and higher ancestor directories are not checked.")
        if not args.filesystem_only:
            print("Table checks cover required column names only, not stored rows or constraints.")
            print("Configured bind only: live sockets, host container ports, and reverse proxies are not checked.")
    raise SystemExit(status)


if __name__ == "__main__":
    main()
