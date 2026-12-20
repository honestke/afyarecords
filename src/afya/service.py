"""Record operations and the access rules that guard them.

Who may see a patient's records (``patient-level access``):
  1. the facility that registered the patient;
  2. a facility the patient has consented to, through an active, unexpired ``permit``
     Consent that the registering facility recorded, and with no active ``deny`` for it;
  3. a clinician declaring an emergency ("break-glass"), with a written reason. The access
     is allowed for that request only and stands out in the audit trail for review.
A facility can always see the records it wrote itself. Only the facility that wrote a
record may change it. Clinical searches must name one patient: there is no way to list
records across patients.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Any

from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session, sessionmaker

from . import audit, fhir
from .auth import CLINICAL_TYPES, Principal
from .crypto import BlindIndex, Sealer
from .db import Attachment, AuditRecord, ConsentGrant, Resource, ResourceVersion, SearchToken
from .storage import ObjectStore, sniff

MIN_BREAK_GLASS_REASON = 15
MAX_PAGE = 100


class Denied(Exception):
    def __init__(self, message: str, status: int = 403):
        super().__init__(message)
        self.status = status


class NotFound(Exception):
    pass


class Conflict(Exception):
    def __init__(self, message: str, status: int = 409):
        super().__init__(message)
        self.status = status


@dataclass
class RequestContext:
    principal: Principal
    source_ip: str | None = None
    break_glass_reason: str | None = None

    def event(self, action: str, outcome: str, **kw: Any) -> audit.Event:
        return audit.Event(
            actor=self.principal.username,
            facility=self.principal.facility,
            action=action,
            outcome=outcome,
            source_ip=self.source_ip,
            break_glass_reason=self.break_glass_reason if kw.pop("bg", False) else None,
            **kw,
        )


class Records:
    def __init__(self, sessions: sessionmaker, sealer: Sealer, index: BlindIndex, store: ObjectStore, base_url: str):
        self.sessions = sessions
        self.sealer = sealer
        self.index = index
        self.store = store
        self.base_url = base_url

    # --- helpers -------------------------------------------------------------------------

    def _context(self, r_type: str, rid: str, version: int) -> str:
        return f"{r_type}/{rid}/{version}"

    def _render(self, row: Resource | ResourceVersion, r_type: str, rid: str, updated: datetime) -> dict[str, Any]:
        body = json.loads(self.sealer.open(row.body_sealed, self._context(r_type, rid, row.version)))
        body["id"] = rid
        stamp = updated if updated.tzinfo else updated.replace(tzinfo=UTC)
        body["meta"] = {**body.get("meta", {}), "versionId": str(row.version), "lastUpdated": stamp.isoformat()}
        return body

    def _record_denial(self, ctx: RequestContext, action: str, message: str, **kw: Any) -> Denied:
        # Denials are audited in their own transaction, since the request itself fails.
        with self.sessions.begin() as s:
            audit.append(s, ctx.event(action, "denied", **kw))
        return Denied(message)

    def _require_role(self, ctx: RequestContext, r_type: str, interaction: str, action: str) -> None:
        if r_type not in CLINICAL_TYPES:
            raise fhir.FhirError(f"resource type {r_type} is not supported", 404, "not-supported")
        if not ctx.principal.can(r_type, interaction):
            raise self._record_denial(ctx, action, f"your role does not allow this on {r_type}", resource_type=r_type)

    def _patient_row(self, s: Session, patient_id: str) -> Resource:
        row = s.get(Resource, patient_id)
        if row is None or row.type != "Patient" or row.deleted:
            raise NotFound(f"Patient/{patient_id} not found")
        return row

    def _consent_allows(self, s: Session, patient_id: str, facility: str) -> bool:
        today = date.today().isoformat()
        grants = s.scalars(
            select(ConsentGrant).where(
                ConsentGrant.patient_id == patient_id,
                ConsentGrant.grantee_facility == facility,
                ConsentGrant.active.is_(True),
                or_(ConsentGrant.period_end.is_(None), ConsentGrant.period_end >= today),
            )
        ).all()
        decisions = {g.decision for g in grants}
        return "permit" in decisions and "deny" not in decisions

    def access_basis(self, s: Session, ctx: RequestContext, patient_id: str) -> str | None:
        """Why this facility may see the patient's records, or None."""
        patient = self._patient_row(s, patient_id)
        if patient.facility == ctx.principal.facility:
            return "registering-facility"
        if self._consent_allows(s, patient_id, ctx.principal.facility):
            return "consent"
        if ctx.break_glass_reason is not None:
            if not ctx.principal.is_clinician:
                return None
            if len(ctx.break_glass_reason.strip()) < MIN_BREAK_GLASS_REASON:
                return None
            return "break-glass"
        return None

    def _require_access(self, s: Session, ctx: RequestContext, patient_id: str, action: str, **kw: Any) -> str:
        basis = self.access_basis(s, ctx, patient_id)
        if basis is None:
            hint = ""
            if ctx.break_glass_reason is not None and len(ctx.break_glass_reason.strip()) < MIN_BREAK_GLASS_REASON:
                hint = f" (a break-glass reason must be at least {MIN_BREAK_GLASS_REASON} characters)"
            raise self._record_denial(
                ctx, action, "no consent or care relationship for this patient" + hint, patient_id=patient_id, **kw
            )
        return basis

    def _index(self, s: Session, row: Resource, body: dict[str, Any]) -> None:
        s.query(SearchToken).filter(SearchToken.resource_id == row.id).delete()
        for param, value in fhir.search_values(row.type, body):
            s.add(SearchToken(resource_id=row.id, type=row.type, param=param, token=self.index.token(param, value)))

    def _sync_consent(self, s: Session, ctx: RequestContext, row: Resource, body: dict[str, Any]) -> None:
        s.query(ConsentGrant).filter(ConsentGrant.resource_id == row.id).delete()
        if row.deleted:
            return
        provision = body["provision"]
        grantee = fhir.reference_id(provision["actor"][0]["reference"], "Organization")
        s.add(
            ConsentGrant(
                resource_id=row.id,
                patient_id=row.patient_id,
                grantee_facility=grantee,
                decision=provision["type"],
                active=body["status"] == "active",
                period_end=(provision.get("period") or {}).get("end", None) and provision["period"]["end"][:10],
            )
        )

    # --- interactions ----------------------------------------------------------------------

    def create(self, ctx: RequestContext, r_type: str, body: Any) -> dict[str, Any]:
        self._require_role(ctx, r_type, "w", "create")
        body = fhir.validate(r_type, body)
        rid = str(uuid.uuid4())
        body = {k: v for k, v in body.items() if k not in ("id", "meta")}
        with self.sessions.begin() as s:
            patient_id = fhir.patient_of(r_type, body, rid)
            basis = None
            if r_type != "Patient":
                basis = self._require_access(s, ctx, patient_id, "create", resource_type=r_type)
            if r_type == "Consent":
                owner = self._patient_row(s, patient_id).facility
                if owner != ctx.principal.facility:
                    raise self._record_denial(
                        ctx,
                        "create",
                        "consents are recorded by the facility that registered the patient",
                        resource_type=r_type,
                        patient_id=patient_id,
                    )
            row = Resource(
                id=rid,
                type=r_type,
                version=1,
                facility=ctx.principal.facility,
                patient_id=patient_id,
                effective=fhir.effective_of(r_type, body),
                body_sealed=self.sealer.seal(json.dumps(body).encode(), self._context(r_type, rid, 1)),
            )
            s.add(row)
            s.flush()
            s.add(
                ResourceVersion(resource_id=rid, version=1, body_sealed=row.body_sealed, author=ctx.principal.username)
            )
            self._index(s, row, body)
            if r_type == "Consent":
                self._sync_consent(s, ctx, row, body)
            audit.append(
                s,
                ctx.event(
                    "create",
                    "success",
                    resource_type=r_type,
                    resource_id=rid,
                    patient_id=patient_id,
                    bg=basis == "break-glass",
                ),
            )
            return self._render(row, r_type, rid, row.updated_at)

    def read(self, ctx: RequestContext, r_type: str, rid: str) -> dict[str, Any]:
        self._require_role(ctx, r_type, "r", "read")
        with self.sessions.begin() as s:
            row = s.get(Resource, rid)
            if row is None or row.type != r_type:
                raise NotFound(f"{r_type}/{rid} not found")
            basis = self._can_see(s, ctx, row, "read")
            if row.deleted:
                raise Conflict(f"{r_type}/{rid} was deleted", 410)
            audit.append(
                s,
                ctx.event(
                    "read",
                    "success",
                    resource_type=r_type,
                    resource_id=rid,
                    patient_id=row.patient_id,
                    bg=basis == "break-glass",
                ),
            )
            return self._render(row, r_type, rid, row.updated_at)

    def _can_see(self, s: Session, ctx: RequestContext, row: Resource, action: str) -> str:
        if row.facility == ctx.principal.facility and row.type != "Patient":
            return "author"
        assert row.patient_id is not None
        return self._require_access(s, ctx, row.patient_id, action, resource_type=row.type, resource_id=row.id)

    def update(self, ctx: RequestContext, r_type: str, rid: str, body: Any, if_match: str | None) -> dict[str, Any]:
        self._require_role(ctx, r_type, "w", "update")
        body = fhir.validate(r_type, body)
        if body.get("id") not in (None, rid):
            raise fhir.FhirError("the id in the body does not match the URL")
        body = {k: v for k, v in body.items() if k not in ("id", "meta")}
        with self.sessions.begin() as s:
            row = s.execute(select(Resource).where(Resource.id == rid).with_for_update()).scalar_one_or_none()
            if row is None or row.type != r_type:
                raise NotFound(f"{r_type}/{rid} not found")
            if row.deleted:
                raise Conflict(f"{r_type}/{rid} was deleted", 410)
            if row.facility != ctx.principal.facility:
                raise self._record_denial(
                    ctx,
                    "update",
                    "only the facility that wrote a record can change it",
                    resource_type=r_type,
                    resource_id=rid,
                    patient_id=row.patient_id,
                )
            if if_match is not None and if_match.strip() not in (f'W/"{row.version}"', f'"{row.version}"'):
                raise Conflict(f"version conflict: current version is {row.version}", 412)
            new_patient = fhir.patient_of(r_type, body, rid)
            if new_patient != row.patient_id:
                raise fhir.FhirError("a record cannot be moved to another patient; delete it and create a new one")
            row.version += 1
            row.effective = fhir.effective_of(r_type, body)
            row.body_sealed = self.sealer.seal(json.dumps(body).encode(), self._context(r_type, rid, row.version))
            row.updated_at = datetime.now(UTC)
            s.add(
                ResourceVersion(
                    resource_id=rid, version=row.version, body_sealed=row.body_sealed, author=ctx.principal.username
                )
            )
            self._index(s, row, body)
            if r_type == "Consent":
                self._sync_consent(s, ctx, row, body)
            audit.append(
                s, ctx.event("update", "success", resource_type=r_type, resource_id=rid, patient_id=row.patient_id)
            )
            return self._render(row, r_type, rid, row.updated_at)

    def delete(self, ctx: RequestContext, r_type: str, rid: str) -> None:
        """Soft delete ("entered in error"): history is kept for medico-legal review."""
        self._require_role(ctx, r_type, "d", "delete")
        with self.sessions.begin() as s:
            row = s.execute(select(Resource).where(Resource.id == rid).with_for_update()).scalar_one_or_none()
            if row is None or row.type != r_type:
                raise NotFound(f"{r_type}/{rid} not found")
            if row.facility != ctx.principal.facility:
                raise self._record_denial(
                    ctx,
                    "delete",
                    "only the facility that wrote a record can delete it",
                    resource_type=r_type,
                    resource_id=rid,
                    patient_id=row.patient_id,
                )
            if row.deleted:
                return
            body = json.loads(self.sealer.open(row.body_sealed, self._context(r_type, rid, row.version)))
            row.deleted = True
            row.version += 1
            row.updated_at = datetime.now(UTC)
            row.body_sealed = self.sealer.seal(json.dumps(body).encode(), self._context(r_type, rid, row.version))
            s.add(
                ResourceVersion(
                    resource_id=rid,
                    version=row.version,
                    deleted=True,
                    body_sealed=row.body_sealed,
                    author=ctx.principal.username,
                )
            )
            s.query(SearchToken).filter(SearchToken.resource_id == rid).delete()
            if r_type == "Consent":
                self._sync_consent(s, ctx, row, body)
            audit.append(
                s, ctx.event("delete", "success", resource_type=r_type, resource_id=rid, patient_id=row.patient_id)
            )

    def history(self, ctx: RequestContext, r_type: str, rid: str) -> dict[str, Any]:
        self._require_role(ctx, r_type, "r", "read")
        with self.sessions.begin() as s:
            row = s.get(Resource, rid)
            if row is None or row.type != r_type:
                raise NotFound(f"{r_type}/{rid} not found")
            self._can_see(s, ctx, row, "read")
            versions = s.scalars(
                select(ResourceVersion)
                .where(ResourceVersion.resource_id == rid)
                .order_by(ResourceVersion.version.desc())
            ).all()
            audit.append(
                s, ctx.event("read", "success", resource_type=r_type, resource_id=rid, patient_id=row.patient_id)
            )
            entries = []
            for v in versions:
                rendered = self._render(v, r_type, rid, v.recorded_at)
                entries.append(
                    {
                        "fullUrl": f"{self.base_url}/fhir/{r_type}/{rid}",
                        "resource": rendered,
                        "request": {"method": "DELETE" if v.deleted else ("POST" if v.version == 1 else "PUT")},
                    }
                )
            return {"resourceType": "Bundle", "type": "history", "total": len(entries), "entry": entries}

    def search(self, ctx: RequestContext, r_type: str, params: dict[str, str]) -> dict[str, Any]:
        self._require_role(ctx, r_type, "r", "search")
        count = min(max(int(params.get("_count", "20") or 20), 1), MAX_PAGE)
        with self.sessions.begin() as s:
            q = select(Resource).where(Resource.type == r_type, Resource.deleted.is_(False))
            if r_type == "Patient":
                return self._search_patients(s, ctx, q, params, count)
            patient_ref = params.get("patient") or params.get("subject")
            if not patient_ref:
                raise fhir.FhirError("searches must name one patient: add patient=Patient/<id>")
            patient_id = patient_ref.removeprefix("Patient/")
            basis = self._require_access(s, ctx, patient_id, "search", resource_type=r_type)
            q = q.where(Resource.patient_id == patient_id)
            if code := params.get("code"):
                q = q.where(
                    Resource.id.in_(
                        select(SearchToken.resource_id).where(
                            SearchToken.type == r_type,
                            SearchToken.param == "code",
                            SearchToken.token == self.index.token("code", _token(code)),
                        )
                    )
                )
            q = _date_filter(q, params.get("date"))
            rows = s.scalars(q.order_by(Resource.effective.desc(), Resource.updated_at.desc()).limit(count)).all()
            audit.append(
                s,
                ctx.event("search", "success", resource_type=r_type, patient_id=patient_id, bg=basis == "break-glass"),
            )
            return fhir.bundle(
                "searchset", [self._render(r, r_type, r.id, r.updated_at) for r in rows], self.base_url, len(rows)
            )

    def _search_patients(self, s: Session, ctx: RequestContext, q: Any, params: dict[str, str], count: int) -> dict:
        identifier, family = params.get("identifier"), params.get("family")
        if not identifier and not family:
            raise fhir.FhirError("search patients by identifier or family name")
        for param, value in (("identifier", identifier), ("family", family)):
            if value:
                q = q.where(
                    Resource.id.in_(
                        select(SearchToken.resource_id).where(
                            SearchToken.type == "Patient",
                            SearchToken.param == param,
                            SearchToken.token
                            == self.index.token(param, _token(value) if param == "identifier" else value),
                        )
                    )
                )
        rows = s.scalars(q.limit(count)).all()
        results = []
        for r in rows:
            if self.access_basis(s, ctx, r.id):
                results.append(self._render(r, "Patient", r.id, r.updated_at))
            elif identifier:
                # The patient handed over their ID, so they exist and are here: say where they are
                # registered (to request consent or a referral) and nothing else.
                results.append(
                    {
                        "resourceType": "Patient",
                        "id": r.id,
                        "managingOrganization": {"reference": f"Organization/{r.facility}"},
                        "meta": {
                            "security": [
                                {
                                    "system": "http://terminology.hl7.org/CodeSystem/v3-ObservationValue",
                                    "code": "REDACTED",
                                }
                            ]
                        },
                    }
                )
        audit.append(s, ctx.event("search", "success", resource_type="Patient"))
        return fhir.bundle("searchset", results, self.base_url, len(results))

    def everything(self, ctx: RequestContext, patient_id: str) -> dict[str, Any]:
        """Patient/$everything: the full record a facility may see (referrals, data-subject requests)."""
        self._require_role(ctx, "Patient", "r", "export")
        with self.sessions.begin() as s:
            basis = self._require_access(s, ctx, patient_id, "export", resource_type="Patient", resource_id=patient_id)
            rows = s.scalars(
                select(Resource)
                .where(Resource.patient_id == patient_id, Resource.deleted.is_(False))
                .order_by(Resource.type, Resource.effective)
            ).all()
            out = [self._render(r, r.type, r.id, r.updated_at) for r in rows if ctx.principal.can(r.type, "r")]
            audit.append(
                s,
                ctx.event(
                    "export",
                    "success",
                    resource_type="Patient",
                    resource_id=patient_id,
                    patient_id=patient_id,
                    bg=basis == "break-glass",
                ),
            )
            return fhir.bundle("searchset", out, self.base_url, len(out))

    # --- attachments -------------------------------------------------------------------------

    def attach(self, ctx: RequestContext, patient_id: str, content_type: str, data: bytes, limit: int) -> dict:
        self._require_role(ctx, "DocumentReference", "w", "create")
        if len(data) > limit:
            raise Conflict(f"attachments are limited to {limit // (1024 * 1024)} MB", 413)
        sniffed = sniff(data)
        declared = content_type.split(";")[0].strip().lower()
        if sniffed is None or sniffed != declared:
            raise Conflict("only PDF, PNG and JPEG files are accepted, sent with their real content type", 415)
        aid = str(uuid.uuid4())
        with self.sessions.begin() as s:
            self._require_access(s, ctx, patient_id, "create", resource_type="Binary")
            key = f"{patient_id[:2]}/{aid}"
            self.store.put(key, self.sealer.seal(data, f"attachment/{aid}").encode())
            digest = hashlib.sha256(data).hexdigest()
            s.add(
                Attachment(
                    id=aid,
                    patient_id=patient_id,
                    facility=ctx.principal.facility,
                    content_type=sniffed,
                    size=len(data),
                    sha256=digest,
                    object_key=key,
                )
            )
            audit.append(
                s, ctx.event("create", "success", resource_type="Binary", resource_id=aid, patient_id=patient_id)
            )
        return {
            "contentType": sniffed,
            "url": f"{self.base_url}/attachments/{aid}",
            "size": len(data),
            "hash": hashlib.sha1(data).digest().hex(),  # noqa: S324 - FHIR Attachment.hash is defined as SHA-1
        }

    def download(self, ctx: RequestContext, aid: str) -> tuple[str, bytes]:
        self._require_role(ctx, "DocumentReference", "r", "read")
        with self.sessions.begin() as s:
            att = s.get(Attachment, aid)
            if att is None:
                raise NotFound("attachment not found")
            if att.facility != ctx.principal.facility:
                self._require_access(s, ctx, att.patient_id, "read", resource_type="Binary", resource_id=aid)
            audit.append(
                s, ctx.event("read", "success", resource_type="Binary", resource_id=aid, patient_id=att.patient_id)
            )
            data = self.sealer.open(self.store.get(att.object_key).decode(), f"attachment/{aid}")
            if hashlib.sha256(data).hexdigest() != att.sha256:
                raise Conflict("attachment failed its integrity check", 500)
            return att.content_type, data

    # --- audit ---------------------------------------------------------------------------------

    def audit_log(self, ctx: RequestContext, params: dict[str, str]) -> list[dict[str, Any]]:
        """For auditors: everything done at their facility, and everything any facility did
        with the records of patients their facility registered."""
        if not ctx.principal.is_auditor:
            raise self._record_denial(ctx, "read", "only auditors can read the audit trail", resource_type="AuditEvent")
        f = ctx.principal.facility
        with self.sessions.begin() as s:
            own_patients = select(Resource.id).where(Resource.type == "Patient", Resource.facility == f)
            q = select(AuditRecord).where(or_(AuditRecord.facility == f, AuditRecord.patient_id.in_(own_patients)))
            if pid := params.get("patient"):
                q = q.where(AuditRecord.patient_id == pid.removeprefix("Patient/"))
            if params.get("break-glass") == "true":
                q = q.where(and_(AuditRecord.break_glass_reason.is_not(None)))
            if params.get("outcome"):
                q = q.where(AuditRecord.outcome == params["outcome"])
            rows = s.scalars(q.order_by(AuditRecord.seq.desc()).limit(min(int(params.get("_count", 100)), 500))).all()
            audit.append(s, ctx.event("read", "success", resource_type="AuditEvent"))
            return [
                {
                    "seq": r.seq,
                    "at": (r.at if r.at.tzinfo else r.at.replace(tzinfo=UTC)).isoformat(),
                    "actor": r.actor,
                    "facility": r.facility,
                    "action": r.action,
                    "resource": f"{r.resource_type}/{r.resource_id}" if r.resource_id else r.resource_type,
                    "patient": r.patient_id,
                    "outcome": r.outcome,
                    "breakGlassReason": r.break_glass_reason,
                    "sourceIp": r.source_ip,
                }
                for r in rows
            ]

    def audit_verify(self, ctx: RequestContext) -> dict[str, object]:
        if not ctx.principal.is_auditor:
            raise self._record_denial(
                ctx, "read", "only auditors can verify the audit trail", resource_type="AuditEvent"
            )
        with self.sessions.begin() as s:
            return audit.verify(s)


def _token(value: str) -> str:
    """FHIR token search: ``system|code`` matches exactly, a bare ``code`` matches any system."""
    return value if "|" in value else f"|{value}"


def _date_filter(q: Any, value: str | None) -> Any:
    if not value:
        return q
    for part in value.split(","):
        prefix, day = (part[:2], part[2:]) if part[:2] in ("ge", "le", "gt", "lt", "eq") else ("eq", part)
        try:
            date.fromisoformat(day)
        except ValueError as err:
            raise fhir.FhirError("date must look like 2026-01-31, optionally prefixed with ge, le, gt or lt") from err
        col = Resource.effective
        q = q.where({"ge": col >= day, "le": col <= day, "gt": col > day, "lt": col < day, "eq": col == day}[prefix])
    return q
