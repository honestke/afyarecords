"""End-to-end behaviour of the FHIR API, including every access rule."""

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text

from tests.conftest import (
    ADMIN_KNH,
    AUDITOR_KNH,
    AUDITOR_MBAGATHI,
    CLERK_KNH,
    DR_KNH,
    DR_MBAGATHI,
    FHIR,
    bearer,
    consent,
    create,
    observation,
    patient_body,
)

BREAK_GLASS = {"X-Break-Glass-Reason": "Unconscious patient brought into casualty after RTA"}


def test_service_endpoints(client):
    assert client.get("/healthz").json() == {"status": "ok"}
    assert client.get("/readyz").status_code == 200
    cap = client.get("/fhir/metadata")
    assert cap.headers["content-type"].startswith("application/fhir+json")
    assert cap.json()["fhirVersion"] == "4.0.1"
    h = client.get("/healthz").headers
    assert h["x-content-type-options"] == "nosniff"
    assert "frame-ancestors 'none'" in h["content-security-policy"]
    assert h["cache-control"] == "no-store"


def test_requires_a_token(client):
    r = client.get("/fhir/Patient?identifier=123")
    assert r.status_code == 401
    assert r.headers["www-authenticate"].startswith("Bearer")
    assert r.json()["resourceType"] == "OperationOutcome"


def test_create_read_update_with_versions(client):
    p = create(client, patient_body())
    assert p["meta"]["versionId"] == "1"
    r = client.get(f"/fhir/Patient/{p['id']}", headers=DR_KNH)
    assert r.status_code == 200
    assert r.headers["etag"] == 'W/"1"'
    assert r.json()["name"][0]["family"] == "Wanjiru"

    body = r.json()
    body["telecom"][0]["value"] = "+254711111111"
    stale = {**DR_KNH, **FHIR, "If-Match": 'W/"7"'}
    assert client.put(f"/fhir/Patient/{p['id']}", json=body, headers=stale).status_code == 412
    up = client.put(f"/fhir/Patient/{p['id']}", json=body, headers={**DR_KNH, **FHIR, "If-Match": 'W/"1"'})
    assert up.status_code == 200, up.text
    assert up.json()["meta"]["versionId"] == "2"

    hist = client.get(f"/fhir/Patient/{p['id']}/_history", headers=DR_KNH).json()
    assert [e["resource"]["meta"]["versionId"] for e in hist["entry"]] == ["2", "1"]
    assert hist["entry"][1]["resource"]["telecom"][0]["value"] == "+254700000001"
    assert [e["request"]["method"] for e in hist["entry"]] == ["PUT", "POST"]


def test_validation_errors_are_operation_outcomes(client):
    cases = [
        ({"resourceType": "Observation"}, "required"),
        ({**observation("x"), "subject": {"reference": "Group/1"}}, "Patient/"),
        ({**patient_body(), "birthDate": "2026-02-30"}, "real date"),
        ({**patient_body(), "gender": "f"}, "gender"),
        ({**patient_body(), "resourceType": "Observation"}, "required"),
    ]
    for body, msg in cases:
        r = client.post(
            "/fhir/Patient" if body["resourceType"] == "Patient" else "/fhir/Observation",
            json=body,
            headers={**DR_KNH, **FHIR},
        )
        assert r.status_code == 400, (body, r.text)
        assert msg in r.json()["issue"][0]["diagnostics"]
    assert (
        client.post("/fhir/Practitioner", json={"resourceType": "Practitioner"}, headers={**DR_KNH, **FHIR}).status_code
        == 404
    )
    r = client.post("/fhir/Patient", content="{not json", headers={**DR_KNH, **FHIR})
    assert r.status_code == 400
    r = client.post("/fhir/Patient", content="x", headers={**DR_KNH, "Content-Type": "text/plain"})
    assert r.status_code == 415
    deep: dict = {"resourceType": "Patient"}
    node = deep
    for _ in range(20):
        node["extension"] = [{}]
        node = node["extension"][0]
    assert client.post("/fhir/Patient", json=deep, headers={**DR_KNH, **FHIR}).status_code == 400


def test_records_are_encrypted_at_rest_and_searchable_by_blind_index(client, db_url):
    p = create(client, patient_body(national_id="29876543", family="Achieng"))
    create(client, observation(p["id"]))
    engine = create_engine(db_url)
    with engine.connect() as c:
        dump = " ".join(str(v) for row in c.execute(text("SELECT * FROM resources")) for v in row)
        dump += " ".join(str(v) for row in c.execute(text("SELECT * FROM search_tokens")) for v in row)
    engine.dispose()
    for secret in ("29876543", "Achieng", "Grace", "+254700000001", "8480-6", "mmHg"):
        assert secret not in dump

    found = client.get(
        "/fhir/Patient?identifier=http://health.go.ke/fhir/identifier/national-id|29876543", headers=DR_KNH
    ).json()
    assert [e["resource"]["id"] for e in found["entry"]] == [p["id"]]
    assert client.get("/fhir/Patient?identifier=29876543", headers=DR_KNH).json()["total"] == 1
    assert client.get("/fhir/Patient?family=ACHIENG", headers=DR_KNH).json()["total"] == 1
    assert client.get("/fhir/Patient?family=Otieno", headers=DR_KNH).json()["total"] == 0
    assert client.get("/fhir/Patient", headers=DR_KNH).status_code == 400


def test_clinical_search_must_name_a_patient_and_filters(client):
    p = create(client, patient_body())
    create(client, observation(p["id"], 120, when="2026-10-01"))
    create(client, observation(p["id"], 140, when="2026-11-15"))
    create(client, observation(p["id"], 37.2, code="8310-5", when="2026-11-16"))
    assert client.get("/fhir/Observation", headers=DR_KNH).status_code == 400
    all_obs = client.get(f"/fhir/Observation?patient=Patient/{p['id']}", headers=DR_KNH).json()
    assert all_obs["total"] == 3
    bp = client.get(f"/fhir/Observation?patient={p['id']}&code=http://loinc.org|8480-6", headers=DR_KNH).json()
    assert sorted(e["resource"]["valueQuantity"]["value"] for e in bp["entry"]) == [120, 140]
    recent = client.get(f"/fhir/Observation?patient={p['id']}&date=ge2026-11-01&code=8480-6", headers=DR_KNH).json()
    assert [e["resource"]["valueQuantity"]["value"] for e in recent["entry"]] == [140]
    assert client.get(f"/fhir/Observation?patient={p['id']}&date=yesterday", headers=DR_KNH).status_code == 400
    assert client.get(f"/fhir/Observation?patient={p['id']}&_count=1", headers=DR_KNH).json()["total"] == 1


def test_other_facilities_need_consent(client):
    p = create(client, patient_body(national_id="11112222"))
    obs = create(client, observation(p["id"]))

    # Mbagathi cannot read, search or add to the record.
    assert client.get(f"/fhir/Patient/{p['id']}", headers=DR_MBAGATHI).status_code == 403
    assert client.get(f"/fhir/Observation/{obs['id']}", headers=DR_MBAGATHI).status_code == 403
    assert client.get(f"/fhir/Observation?patient={p['id']}", headers=DR_MBAGATHI).status_code == 403
    r = client.post("/fhir/Observation", json=observation(p["id"]), headers={**DR_MBAGATHI, **FHIR})
    assert r.status_code == 403
    # Searching by the ID the patient handed over says where they are registered, nothing more.
    stub = client.get("/fhir/Patient?identifier=11112222", headers=DR_MBAGATHI).json()["entry"][0]["resource"]
    assert stub["managingOrganization"]["reference"] == "Organization/KNH"
    assert "name" not in stub and "birthDate" not in stub and "telecom" not in stub
    # ...but a surname search across facilities reveals nothing.
    assert client.get("/fhir/Patient?family=Wanjiru", headers=DR_MBAGATHI).json()["total"] == 0

    # Mbagathi cannot grant itself access.
    r = client.post("/fhir/Consent", json=consent(p["id"], "MBAGATHI"), headers={**DR_MBAGATHI, **FHIR})
    assert r.status_code == 403
    # KNH records the patient's consent for a referral to Mbagathi.
    c = create(client, consent(p["id"], "MBAGATHI"))
    assert client.get(f"/fhir/Observation/{obs['id']}", headers=DR_MBAGATHI).status_code == 200
    everything = client.get(f"/fhir/Patient/{p['id']}/$everything", headers=DR_MBAGATHI).json()
    assert {e["resource"]["resourceType"] for e in everything["entry"]} == {"Patient", "Observation", "Consent"}
    mine = create(client, observation(p["id"], 150), headers=DR_MBAGATHI)

    # Mbagathi can read but not change KNH's records.
    body = client.get(f"/fhir/Observation/{obs['id']}", headers=DR_MBAGATHI).json()
    r = client.put(f"/fhir/Observation/{obs['id']}", json=body, headers={**DR_MBAGATHI, **FHIR})
    assert r.status_code == 403

    # The patient withdraws consent: access ends, but Mbagathi keeps sight of what it wrote.
    withdrawn = {**consent(p["id"], "MBAGATHI"), "status": "inactive"}
    assert client.put(f"/fhir/Consent/{c['id']}", json=withdrawn, headers={**DR_KNH, **FHIR}).status_code == 200
    assert client.get(f"/fhir/Observation/{obs['id']}", headers=DR_MBAGATHI).status_code == 403
    assert client.get(f"/fhir/Observation/{mine['id']}", headers=DR_MBAGATHI).status_code == 200


def test_deny_overrides_permit_and_consent_expires(client):
    p = create(client, patient_body())
    create(client, consent(p["id"], "MBAGATHI"))
    assert client.get(f"/fhir/Patient/{p['id']}", headers=DR_MBAGATHI).status_code == 200
    create(client, consent(p["id"], "MBAGATHI", decision="deny"))
    assert client.get(f"/fhir/Patient/{p['id']}", headers=DR_MBAGATHI).status_code == 403

    q = create(client, patient_body())
    create(client, consent(q["id"], "MBAGATHI", end="2020-01-01"))
    assert client.get(f"/fhir/Patient/{q['id']}", headers=DR_MBAGATHI).status_code == 403


def test_break_glass_for_emergencies_is_allowed_and_flagged(client):
    p = create(client, patient_body())
    create(client, observation(p["id"]))
    short = {**DR_MBAGATHI, "X-Break-Glass-Reason": "urgent"}
    r = client.get(f"/fhir/Observation?patient={p['id']}", headers=short)
    assert r.status_code == 403
    assert "at least 15 characters" in r.json()["issue"][0]["diagnostics"]
    r = client.get(f"/fhir/Observation?patient={p['id']}", headers={**DR_MBAGATHI, **BREAK_GLASS})
    assert r.status_code == 200 and r.json()["total"] == 1
    # Only clinicians can break the glass.
    clerk_mbagathi = bearer(username="clerk.x", roles=("records-clerk",), facilities=("MBAGATHI",))
    assert client.get(f"/fhir/Patient/{p['id']}", headers={**clerk_mbagathi, **BREAK_GLASS}).status_code == 403

    # KNH's auditor sees that Mbagathi broke the glass on a KNH patient, and why.
    log = client.get("/admin/audit?break-glass=true", headers=AUDITOR_KNH).json()["records"]
    assert len(log) == 1
    assert log[0]["actor"] == "dr.otieno" and log[0]["facility"] == "MBAGATHI"
    assert log[0]["breakGlassReason"] == BREAK_GLASS["X-Break-Glass-Reason"]


def test_roles(client):
    p = create(client, patient_body(), headers=CLERK_KNH)
    # The registration desk sees demographics but no clinical data.
    assert client.get(f"/fhir/Patient/{p['id']}", headers=CLERK_KNH).status_code == 200
    obs = create(client, observation(p["id"]))
    assert client.get(f"/fhir/Observation/{obs['id']}", headers=CLERK_KNH).status_code == 403
    r = client.post("/fhir/Observation", json=observation(p["id"]), headers={**CLERK_KNH, **FHIR})
    assert r.status_code == 403
    # Clinicians cannot delete; records admins can, and history is kept.
    assert client.delete(f"/fhir/Observation/{obs['id']}", headers=DR_KNH).status_code == 403
    assert client.delete(f"/fhir/Observation/{obs['id']}", headers=ADMIN_KNH).status_code == 204
    assert client.get(f"/fhir/Observation/{obs['id']}", headers=DR_KNH).status_code == 410
    assert client.get(f"/fhir/Observation?patient={p['id']}", headers=DR_KNH).json()["total"] == 0
    hist = client.get(f"/fhir/Observation/{obs['id']}/_history", headers=DR_KNH).json()
    assert [e["request"]["method"] for e in hist["entry"]] == ["DELETE", "POST"]
    # Auditors see no clinical data at all.
    assert client.get(f"/fhir/Patient/{p['id']}", headers=AUDITOR_KNH).status_code == 403
    # Clinicians cannot read the audit trail.
    assert client.get("/admin/audit", headers=DR_KNH).status_code == 403


def test_records_cannot_be_moved_between_patients(client):
    a = create(client, patient_body())
    b = create(client, patient_body())
    obs = create(client, observation(a["id"]))
    r = client.put(f"/fhir/Observation/{obs['id']}", json=observation(b["id"]), headers={**DR_KNH, **FHIR})
    assert r.status_code == 400


def test_unknown_ids_and_types(client):
    assert client.get("/fhir/Patient/nope", headers=DR_KNH).status_code == 404
    p = create(client, patient_body())
    assert client.get(f"/fhir/Observation/{p['id']}", headers=DR_KNH).status_code == 404
    assert client.get("/fhir/Practitioner?name=x", headers=DR_KNH).status_code == 404
    assert client.get("/fhir/Observation?patient=Patient/missing", headers=DR_KNH).status_code == 404


def test_attachments_are_checked_encrypted_and_access_controlled(client, store):
    p = create(client, patient_body())
    pdf = b"%PDF-1.7\n% discharge summary for Grace\n" + b"0" * 1000
    up = client.post(
        f"/attachments?patient=Patient/{p['id']}", content=pdf, headers={**DR_KNH, "Content-Type": "application/pdf"}
    )
    assert up.status_code == 201, up.text
    url = up.json()["url"]
    stored = b"".join(store.objects.values())
    assert b"discharge" not in stored and b"%PDF" not in stored

    doc = {
        "resourceType": "DocumentReference",
        "status": "current",
        "subject": {"reference": f"Patient/{p['id']}"},
        "date": "2026-12-01T10:00:00+03:00",
        "content": [{"attachment": up.json()}],
    }
    create(client, doc)
    path = url.removeprefix("https://records.test")
    got = client.get(path, headers=DR_KNH)
    assert got.status_code == 200 and got.content == pdf
    assert got.headers["content-disposition"].startswith("attachment")
    assert "sandbox" in got.headers["content-security-policy"]
    assert client.get(path, headers=DR_MBAGATHI).status_code == 403

    html = b"<html><script>alert(1)</script></html>"
    r = client.post(f"/attachments?patient={p['id']}", content=html, headers={**DR_KNH, "Content-Type": "image/png"})
    assert r.status_code == 415
    r = client.post(f"/attachments?patient={p['id']}", content=pdf, headers={**DR_KNH, "Content-Type": "image/png"})
    assert r.status_code == 415
    big = b"%PDF-" + b"0" * (70 * 1024)
    r = client.post(
        f"/attachments?patient={p['id']}", content=big, headers={**DR_KNH, "Content-Type": "application/pdf"}
    )
    assert r.status_code == 413
    r = client.post(
        f"/attachments?patient={p['id']}", content=pdf, headers={**DR_MBAGATHI, "Content-Type": "application/pdf"}
    )
    assert r.status_code == 403
    assert (
        client.post("/attachments", content=pdf, headers={**DR_KNH, "Content-Type": "application/pdf"}).status_code
        == 400
    )


def test_body_size_limit(client):
    r = client.post("/fhir/Patient", content=b"{" + b" " * (1024 * 1024 + 10) + b"}", headers={**DR_KNH, **FHIR})
    assert r.status_code == 413


def test_audit_trail_records_everything_and_detects_tampering(client, db_url):
    p = create(client, patient_body())
    client.get(f"/fhir/Patient/{p['id']}", headers=DR_KNH)
    client.get(f"/fhir/Patient/{p['id']}", headers=DR_MBAGATHI)  # denied, and audited

    log = client.get(f"/admin/audit?patient=Patient/{p['id']}", headers=AUDITOR_KNH).json()["records"]
    assert [(r["action"], r["outcome"], r["facility"]) for r in reversed(log)] == [
        ("create", "success", "KNH"),
        ("read", "success", "KNH"),
        ("read", "denied", "MBAGATHI"),
    ]
    # Mbagathi's auditor sees Mbagathi's own denied attempt, but not KNH's activity.
    other = client.get("/admin/audit", headers=AUDITOR_MBAGATHI).json()["records"]
    assert {r["facility"] for r in other} == {"MBAGATHI"}

    ok = client.get("/admin/audit/verify", headers=AUDITOR_KNH).json()
    assert ok["valid"] is True and ok["records"] >= 4

    engine = create_engine(db_url)
    with engine.begin() as c:
        c.execute(text("UPDATE audit_records SET actor = 'someone-else' WHERE seq = 2"))
    engine.dispose()
    bad = client.get("/admin/audit/verify", headers=AUDITOR_KNH).json()
    assert bad == {**bad, "valid": False, "brokenAt": 2, "reason": "record altered"}

    engine = create_engine(db_url)
    with engine.begin() as c:
        c.execute(text("UPDATE audit_records SET actor = 'dr.wanjiku' WHERE seq = 2"))
        c.execute(text("DELETE FROM audit_records WHERE seq = 3"))
    engine.dispose()
    gone = client.get("/admin/audit/verify", headers=AUDITOR_KNH).json()
    assert gone["valid"] is False and gone["brokenAt"] == 3


def test_errors_do_not_leak_internals(client, monkeypatch):
    def boom(*_a, **_k):
        raise RuntimeError("password=hunter2 patient Grace Wanjiru")

    monkeypatch.setattr(client.app.state.records, "read", boom)
    r = TestClient(client.app, raise_server_exceptions=False).get("/fhir/Patient/x", headers=DR_KNH)
    assert r.status_code == 500
    assert "hunter2" not in r.text and "Grace" not in r.text
