"""Just enough FHIR R4 validation to keep bad data out, plus the helpers the API needs.

This is deliberately a strict subset: unknown resource types are refused, required
elements are checked, references must point at the right type, and dates must be
real dates. It is not a full profile validator.
"""

from __future__ import annotations

import re
from datetime import date
from typing import Any

from .auth import CLINICAL_TYPES

ID_RE = re.compile(r"^[A-Za-z0-9\-.]{1,64}$")
DATE_RE = re.compile(r"^\d{4}(-\d{2}(-\d{2})?)?$")
DATETIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2})?)?$")

# Kenya's national identifiers, as URIs, used for blind-indexed patient lookup.
NATIONAL_ID_SYSTEM = "http://health.go.ke/fhir/identifier/national-id"

# Which element holds the patient reference, and which holds the clinical date.
SUBJECT_PATH = {
    "Encounter": "subject",
    "Observation": "subject",
    "Condition": "subject",
    "AllergyIntolerance": "patient",
    "MedicationRequest": "subject",
    "Immunization": "patient",
    "DocumentReference": "subject",
    "Consent": "patient",
}
DATE_PATH = {
    "Encounter": ("period", "start"),
    "Observation": ("effectiveDateTime",),
    "Condition": ("onsetDateTime",),
    "AllergyIntolerance": ("recordedDate",),
    "MedicationRequest": ("authoredOn",),
    "Immunization": ("occurrenceDateTime",),
    "DocumentReference": ("date",),
    "Consent": ("dateTime",),
}
REQUIRED = {
    "Patient": [],
    "Encounter": ["status", "class", "subject"],
    "Observation": ["status", "code", "subject"],
    "Condition": ["code", "subject"],
    "AllergyIntolerance": ["patient", "code"],
    "MedicationRequest": ["status", "intent", "subject", "medicationCodeableConcept"],
    "Immunization": ["status", "vaccineCode", "patient", "occurrenceDateTime"],
    "DocumentReference": ["status", "subject", "content"],
    "Consent": ["status", "scope", "category", "patient", "provision"],
}
MAX_DEPTH = 12


class FhirError(Exception):
    def __init__(self, message: str, status: int = 400, code: str = "invalid"):
        super().__init__(message)
        self.status = status
        self.code = code


def outcome(message: str, code: str = "invalid", severity: str = "error") -> dict[str, Any]:
    return {
        "resourceType": "OperationOutcome",
        "issue": [{"severity": severity, "code": code, "diagnostics": message}],
    }


def _depth(value: Any, level: int = 0) -> int:
    if level > MAX_DEPTH:
        return level
    if isinstance(value, dict):
        return max((_depth(v, level + 1) for v in value.values()), default=level)
    if isinstance(value, list):
        return max((_depth(v, level + 1) for v in value), default=level)
    return level


def _get(obj: dict[str, Any], path: tuple[str, ...]) -> Any:
    cur: Any = obj
    for p in path:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(p)
    return cur


def reference_id(ref: Any, expected_type: str) -> str:
    if not isinstance(ref, dict) or not isinstance(ref.get("reference"), str):
        raise FhirError(f"expected a reference to {expected_type}")
    kind, _, rid = ref["reference"].partition("/")
    if kind != expected_type or not ID_RE.match(rid):
        raise FhirError(f"reference must look like {expected_type}/<id>")
    return rid


def _check_date(value: Any, what: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not DATETIME_RE.match(value):
        raise FhirError(f"{what} must be a FHIR date or dateTime")
    try:
        day = value[:10]
        if len(day) == 10:
            date.fromisoformat(day)
    except ValueError as err:
        raise FhirError(f"{what} is not a real date") from err
    return value[:10] if len(value) >= 10 else None


def validate(resource_type: str, body: Any) -> dict[str, Any]:
    if resource_type not in CLINICAL_TYPES:
        raise FhirError(f"resource type {resource_type} is not supported", 404, "not-supported")
    if not isinstance(body, dict):
        raise FhirError("body must be a JSON object")
    if body.get("resourceType") != resource_type:
        raise FhirError(f"resourceType must be {resource_type}")
    if _depth(body) > MAX_DEPTH:
        raise FhirError("resource is nested too deeply")
    for name in REQUIRED[resource_type]:
        if body.get(name) in (None, "", [], {}):
            raise FhirError(f"{resource_type}.{name} is required", code="required")
    if resource_type == "Patient":
        _check_date(body.get("birthDate"), "Patient.birthDate")
        if body.get("gender") not in (None, "male", "female", "other", "unknown"):
            raise FhirError("Patient.gender must be male, female, other or unknown")
        for ident in body.get("identifier", []) or []:
            if not isinstance(ident, dict) or not isinstance(ident.get("value"), str):
                raise FhirError("each Patient.identifier needs a value")
    else:
        reference_id(body.get(SUBJECT_PATH[resource_type]), "Patient")
        _check_date(_get(body, DATE_PATH[resource_type]), ".".join(DATE_PATH[resource_type]))
    if resource_type == "Consent":
        provision = body["provision"]
        if not isinstance(provision, dict) or provision.get("type") not in ("permit", "deny"):
            raise FhirError("Consent.provision.type must be permit or deny")
        actors = provision.get("actor") or []
        if not actors:
            raise FhirError("Consent.provision.actor must name the facility (Organization/<code>)")
        for a in actors:
            reference_id(a.get("reference") if isinstance(a, dict) else None, "Organization")
        _check_date(_get(provision, ("period", "end")), "Consent.provision.period.end")
    return body


def patient_of(resource_type: str, body: dict[str, Any], own_id: str) -> str:
    if resource_type == "Patient":
        return own_id
    return reference_id(body[SUBJECT_PATH[resource_type]], "Patient")


def effective_of(resource_type: str, body: dict[str, Any]) -> str | None:
    if resource_type == "Patient":
        return None
    value = _get(body, DATE_PATH[resource_type])
    return value[:10] if isinstance(value, str) and len(value) >= 10 else None


def search_values(resource_type: str, body: dict[str, Any]) -> list[tuple[str, str]]:
    """(parameter, value) pairs to blind-index for search."""
    out: list[tuple[str, str]] = []
    if resource_type == "Patient":
        for ident in body.get("identifier", []) or []:
            out.append(("identifier", f"{ident.get('system', '')}|{ident['value']}"))
            out.append(("identifier", f"|{ident['value']}"))
        for name in body.get("name", []) or []:
            if isinstance(name, dict) and isinstance(name.get("family"), str):
                out.append(("family", name["family"]))
    else:
        code_el = body.get("code") or body.get("vaccineCode") or body.get("medicationCodeableConcept")
        for coding in (code_el or {}).get("coding", []) if isinstance(code_el, dict) else []:
            if isinstance(coding, dict) and coding.get("code"):
                out.append(("code", f"{coding.get('system', '')}|{coding['code']}"))
                out.append(("code", f"|{coding['code']}"))
    return out


def bundle(kind: str, entries: list[dict[str, Any]], base: str, total: int | None = None) -> dict[str, Any]:
    b: dict[str, Any] = {"resourceType": "Bundle", "type": kind, "entry": []}
    if total is not None:
        b["total"] = total
    for r in entries:
        b["entry"].append({"fullUrl": f"{base}/fhir/{r['resourceType']}/{r['id']}", "resource": r})
    return b


def capability_statement(base: str) -> dict[str, Any]:
    def res(t: str) -> dict[str, Any]:
        params = [{"name": "patient", "type": "reference"}, {"name": "date", "type": "date"}]
        if t == "Patient":
            params = [{"name": "identifier", "type": "token"}, {"name": "family", "type": "string"}]
        elif t in ("Observation", "Condition", "Immunization", "MedicationRequest"):
            params.append({"name": "code", "type": "token"})
        return {
            "type": t,
            "versioning": "versioned-update",
            "readHistory": True,
            "updateCreate": False,
            "conditionalUpdate": False,
            "interaction": [
                {"code": c} for c in ("read", "vread", "update", "delete", "history-instance", "create", "search-type")
            ],
            "searchParam": params,
        }

    return {
        "resourceType": "CapabilityStatement",
        "status": "active",
        "date": "2026-12-20",
        "kind": "instance",
        "fhirVersion": "4.0.1",
        "format": ["json"],
        "implementation": {"description": "AfyaRecords", "url": f"{base}/fhir"},
        "rest": [
            {
                "mode": "server",
                "security": {
                    "cors": False,
                    "service": [
                        {"coding": [{"code": "SMART-on-FHIR"}], "text": "OAuth2 bearer tokens (OpenID Connect)"}
                    ],
                },
                "resource": [res(t) for t in sorted(CLINICAL_TYPES)],
            }
        ],
    }
