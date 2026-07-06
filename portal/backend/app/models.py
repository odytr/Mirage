"""SQLAlchemy ORM models for the portal user store."""

from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base


VALID_ROLES = ("admin", "analyst", "visitor")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id:            Mapped[int]      = mapped_column(Integer, primary_key=True)
    username:      Mapped[str]      = mapped_column(String(64), unique=True, nullable=False, index=True)
    password_hash: Mapped[str]      = mapped_column(String(255), nullable=False)
    role:          Mapped[str]      = mapped_column(String(16), nullable=False)
    disabled:      Mapped[bool]     = mapped_column(Boolean, nullable=False, default=False)

    # Comma-separated CIDR list. Empty string = no IP restriction.
    # Stored as text rather than JSON because SQLite has no JSON type and we
    # only ever read/write the whole field together. Validated at write time.
    ip_allowlist:  Mapped[str]      = mapped_column(String(512), nullable=False, default="")

    created_at:    Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at:    Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)
    created_by:    Mapped[str]      = mapped_column(String(64), nullable=False, default="system")

    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_login_ip: Mapped[str | None]      = mapped_column(String(64),              nullable=True)


class Report(Base):
    __tablename__ = "ioc_reports"

    id:               Mapped[int]          = mapped_column(Integer, primary_key=True)
    report_type:      Mapped[str]          = mapped_column(String(8),   nullable=False)           # ip | hash
    ioc:              Mapped[str]          = mapped_column(String(128), nullable=False, index=True)
    destination:      Mapped[str]          = mapped_column(String(32),  nullable=False)           # abuseipdb | malwarebazaar
    categories:       Mapped[str]          = mapped_column(String(256), nullable=False, default="")
    comment:          Mapped[str]          = mapped_column(Text,        nullable=False, default="")
    submitted_by:     Mapped[str]          = mapped_column(String(64),  nullable=False)
    submitted_at:     Mapped[datetime]     = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    status:           Mapped[str]          = mapped_column(String(16),  nullable=False, default="submitted")  # submitted | failed | duplicate
    response_code:    Mapped[int | None]   = mapped_column(Integer,     nullable=True)
    response_message: Mapped[str | None]   = mapped_column(String(512), nullable=True)
