"""Bounded local audit history for successful admin security actions."""
from datetime import datetime, timezone
from enum import StrEnum

from sqlalchemy import delete
from sqlmodel import Field, SQLModel, Session, select


RETENTION_LIMIT = 200


class AdminEventKind(StrEnum):
    INITIALIZED = "admin_initialized"
    LOGIN_COMPLETED = "login_completed"
    SESSION_REVOKED = "session_revoked"
    ALL_SESSIONS_REVOKED_LOCAL = "all_sessions_revoked_local"
    OTHER_SESSIONS_REVOKED = "other_sessions_revoked"
    PASSWORD_CHANGED = "password_changed"
    TOTP_ENABLED = "totp_enabled"
    TOTP_DISABLED = "totp_disabled"


class AdminSecurityEvent(SQLModel, table=True):
    __tablename__ = "admin_security_events"

    id: int | None = Field(default=None, primary_key=True)
    occurred_at: str
    kind: str


def record_admin_event(db: Session, kind: str) -> None:
    """Write using the caller's transaction. Never attach request data."""
    db.add(AdminSecurityEvent(
        occurred_at=datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        kind=AdminEventKind(kind).value,
    ))
    db.flush()
    latest_ids = select(AdminSecurityEvent.id).order_by(AdminSecurityEvent.id.desc()).limit(RETENTION_LIMIT)
    db.exec(delete(AdminSecurityEvent).where(AdminSecurityEvent.id.not_in(latest_ids)))


def recent_admin_events(db: Session, limit: int) -> list[AdminSecurityEvent]:
    if not 1 <= limit <= RETENTION_LIMIT:
        raise ValueError(f"limit must be between 1 and {RETENTION_LIMIT}")
    return list(db.exec(select(AdminSecurityEvent).order_by(AdminSecurityEvent.id.desc()).limit(limit)))
