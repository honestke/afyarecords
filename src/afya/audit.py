"""Tamper-evident audit trail (Kenya Data Protection Act 2019, s.41: security safeguards).

Each record stores the hash of the one before it. Changing, deleting or inserting a row
anywhere in the past breaks the chain from that point on, and ``verify`` says where.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from .db import AuditRecord, utcnow

GENESIS = "0" * 64
_LOCK_ID = 7_461_221  # advisory lock key serialising appends on PostgreSQL


@dataclass(frozen=True)
class Event:
    actor: str
    facility: str | None
    action: str
    outcome: str
    resource_type: str | None = None
    resource_id: str | None = None
    patient_id: str | None = None
    break_glass_reason: str | None = None
    source_ip: str | None = None


def _utc(at: datetime) -> datetime:
    # SQLite hands back naive datetimes and PostgreSQL uses the session time zone:
    # hash one canonical form so the chain verifies on both.
    return at.replace(tzinfo=UTC) if at.tzinfo is None else at.astimezone(UTC)


def _digest(prev: str, seq: int, at: datetime, e: Event) -> str:
    fields = [
        prev,
        str(seq),
        _utc(at).isoformat(),
        e.actor,
        e.facility or "",
        e.action,
        e.resource_type or "",
        e.resource_id or "",
        e.patient_id or "",
        e.outcome,
        e.break_glass_reason or "",
        e.source_ip or "",
    ]
    return hashlib.sha256("\x1f".join(fields).encode()).hexdigest()


def append(session: Session, e: Event) -> AuditRecord:
    """Append within the caller's transaction, so the audit row commits with the action."""
    if session.get_bind().dialect.name == "postgresql":
        session.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _LOCK_ID})
    last = session.execute(select(AuditRecord.seq, AuditRecord.hash).order_by(AuditRecord.seq.desc()).limit(1)).first()
    seq = (last.seq + 1) if last else 1
    prev = last.hash if last else GENESIS
    at = utcnow().replace(microsecond=0)
    rec = AuditRecord(
        seq=seq,
        at=at,
        actor=e.actor,
        facility=e.facility,
        action=e.action,
        resource_type=e.resource_type,
        resource_id=e.resource_id,
        patient_id=e.patient_id,
        outcome=e.outcome,
        break_glass_reason=e.break_glass_reason,
        source_ip=e.source_ip,
        prev_hash=prev,
        hash=_digest(prev, seq, at, e),
    )
    session.add(rec)
    session.flush()
    return rec


def verify(session: Session) -> dict[str, object]:
    prev = GENESIS
    expected_seq = 1
    count = session.scalar(select(func.count()).select_from(AuditRecord)) or 0
    for rec in session.scalars(select(AuditRecord).order_by(AuditRecord.seq)).yield_per(1000):
        e = Event(
            actor=rec.actor,
            facility=rec.facility,
            action=rec.action,
            outcome=rec.outcome,
            resource_type=rec.resource_type,
            resource_id=rec.resource_id,
            patient_id=rec.patient_id,
            break_glass_reason=rec.break_glass_reason,
            source_ip=rec.source_ip,
        )
        at = rec.at
        if rec.seq != expected_seq:
            return {"valid": False, "records": count, "brokenAt": expected_seq, "reason": "missing record"}
        if rec.prev_hash != prev or rec.hash != _digest(prev, rec.seq, at, e):
            return {"valid": False, "records": count, "brokenAt": rec.seq, "reason": "record altered"}
        prev = rec.hash
        expected_seq += 1
    return {"valid": True, "records": count, "head": prev}
