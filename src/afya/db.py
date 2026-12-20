"""Tables. Clinical content lives only in sealed columns; everything else is metadata."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    create_engine,
    event,
)
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker


def utcnow() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    pass


class Resource(Base):
    """Current version of each FHIR resource."""

    __tablename__ = "resources"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    type: Mapped[str] = mapped_column(String(40), index=True)
    version: Mapped[int] = mapped_column(Integer)
    # The facility that created the record (data controller under the Data Protection Act).
    facility: Mapped[str] = mapped_column(String(40), index=True)
    # The patient this record is about (the Patient's own id for Patient resources).
    patient_id: Mapped[str | None] = mapped_column(String(64), index=True)
    effective: Mapped[str | None] = mapped_column(String(10))  # yyyy-mm-dd, for date search
    deleted: Mapped[bool] = mapped_column(Boolean, default=False)
    body_sealed: Mapped[str] = mapped_column(Text)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ResourceVersion(Base):
    """Every version ever written, for _history and medico-legal review. Never updated."""

    __tablename__ = "resource_versions"
    __table_args__ = (UniqueConstraint("resource_id", "version"),)

    pk: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    resource_id: Mapped[str] = mapped_column(String(64), ForeignKey("resources.id"), index=True)
    version: Mapped[int] = mapped_column(Integer)
    deleted: Mapped[bool] = mapped_column(Boolean, default=False)
    body_sealed: Mapped[str] = mapped_column(Text)
    author: Mapped[str] = mapped_column(String(255))
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class SearchToken(Base):
    """Blind-index tokens for search parameters (identifier, family, code)."""

    __tablename__ = "search_tokens"
    __table_args__ = (Index("ix_search_tokens_lookup", "type", "param", "token"),)

    pk: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    resource_id: Mapped[str] = mapped_column(String(64), ForeignKey("resources.id"), index=True)
    type: Mapped[str] = mapped_column(String(40))
    param: Mapped[str] = mapped_column(String(40))
    token: Mapped[str] = mapped_column(String(64))


class ConsentGrant(Base):
    """Patient consent letting another facility see their records (or explicitly not)."""

    __tablename__ = "consent_grants"
    __table_args__ = (Index("ix_consent_lookup", "patient_id", "grantee_facility"),)

    resource_id: Mapped[str] = mapped_column(String(64), ForeignKey("resources.id"), primary_key=True)
    patient_id: Mapped[str] = mapped_column(String(64))
    grantee_facility: Mapped[str] = mapped_column(String(40))
    decision: Mapped[str] = mapped_column(String(8))  # permit | deny
    active: Mapped[bool] = mapped_column(Boolean)
    period_end: Mapped[str | None] = mapped_column(String(10))


class Attachment(Base):
    __tablename__ = "attachments"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    patient_id: Mapped[str] = mapped_column(String(64), index=True)
    facility: Mapped[str] = mapped_column(String(40))
    content_type: Mapped[str] = mapped_column(String(80))
    size: Mapped[int] = mapped_column(Integer)
    sha256: Mapped[str] = mapped_column(String(64))
    object_key: Mapped[str] = mapped_column(String(200))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AuditRecord(Base):
    """Who touched which record, when and why. Hash-chained: editing or deleting a row
    breaks every hash after it, and /admin/audit/verify reports where."""

    __tablename__ = "audit_records"

    seq: Mapped[int] = mapped_column(Integer, primary_key=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    actor: Mapped[str] = mapped_column(String(255))
    facility: Mapped[str | None] = mapped_column(String(40))
    action: Mapped[str] = mapped_column(String(20))  # create read update delete search export
    resource_type: Mapped[str | None] = mapped_column(String(40))
    resource_id: Mapped[str | None] = mapped_column(String(64))
    patient_id: Mapped[str | None] = mapped_column(String(64), index=True)
    outcome: Mapped[str] = mapped_column(String(10))  # success | denied | error
    break_glass_reason: Mapped[str | None] = mapped_column(Text)
    source_ip: Mapped[str | None] = mapped_column(String(64))
    prev_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64))


def make_engine(url: str) -> Engine:
    if url.startswith("sqlite"):
        engine = create_engine(url, connect_args={"check_same_thread": False})

        @event.listens_for(engine, "connect")
        def _fk_on(dbapi_conn: Any, _record: Any) -> None:
            dbapi_conn.execute("PRAGMA foreign_keys=ON")

        return engine
    return create_engine(url, pool_pre_ping=True, pool_size=10, max_overflow=10)


def make_sessionmaker(engine: Engine) -> sessionmaker:
    return sessionmaker(engine, expire_on_commit=False)
