"""Test fixtures: a real app with a real database and real JWT signatures.

Tokens are signed with an RSA key made for the run, exactly as Keycloak would sign them,
so the authentication code under test is the production code path.
Set TEST_DATABASE_URL to run everything against PostgreSQL (CI does).
"""

from __future__ import annotations

import base64
import os
import time
import uuid
from collections.abc import Iterator
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from sqlalchemy import create_engine

from afya.app import create_app
from afya.auth import Authenticator
from afya.config import Settings
from afya.db import Base
from afya.storage import MemoryStore

ISSUER = "https://id.test/realms/afya"
AUDIENCE = "afya-api"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def token(
    username: str = "dr.wanjiku",
    roles: tuple[str, ...] = ("clinician",),
    facilities: tuple[str, ...] = ("KNH",),
    scope: str = "openid profile",
    key: Any = None,
    **overrides: Any,
) -> str:
    now = int(time.time())
    claims: dict[str, Any] = {
        "iss": ISSUER,
        "aud": [AUDIENCE, "account"],
        "sub": f"user-{username}",
        "preferred_username": username,
        "iat": now,
        "exp": now + 3600,
        "realm_access": {"roles": list(roles)},
        "groups": [f"/facilities/{f}" for f in facilities],
        "scope": scope,
    }
    claims.update(overrides)
    return jwt.encode(claims, key or KEY, algorithm="RS256", headers={"kid": "test"})


def bearer(**kw: Any) -> dict[str, str]:
    return {"Authorization": f"Bearer {token(**kw)}"}


DR_KNH = bearer()
DR_MBAGATHI = bearer(username="dr.otieno", facilities=("MBAGATHI",))
CLERK_KNH = bearer(username="clerk.amina", roles=("records-clerk",))
ADMIN_KNH = bearer(username="admin.kamau", roles=("records-admin",))
AUDITOR_KNH = bearer(username="auditor.njeri", roles=("auditor",))
AUDITOR_MBAGATHI = bearer(username="auditor.ouma", roles=("auditor",), facilities=("MBAGATHI",))


def _settings(db_url: str) -> Settings:
    return Settings(
        env="test",
        database_url=db_url,
        data_keys="k1:" + base64.b64encode(os.urandom(32)).decode(),
        index_key="test-index-key-" + "x" * 32,
        oidc_issuer=ISSUER,
        oidc_audience=AUDIENCE,
        public_base_url="https://records.test",
        max_attachment_bytes=64 * 1024,
    )


@pytest.fixture
def db_url(tmp_path: Any) -> Iterator[str]:
    url = os.environ.get("TEST_DATABASE_URL")
    if not url:
        yield f"sqlite+pysqlite:///{tmp_path / 'afya.db'}"
        return
    engine = create_engine(url)
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    engine.dispose()
    yield url


@pytest.fixture
def store() -> MemoryStore:
    return MemoryStore()


@pytest.fixture
def client(db_url: str, store: MemoryStore) -> Iterator[TestClient]:
    auth = Authenticator(ISSUER, AUDIENCE, lambda _t: KEY.public_key())
    app = create_app(_settings(db_url), authenticator=auth, store=store, create_tables=True)
    with TestClient(app, base_url="https://records.test") as c:
        yield c
    app.state.engine.dispose()


def patient_body(national_id: str | None = None, family: str = "Wanjiru") -> dict[str, Any]:
    return {
        "resourceType": "Patient",
        "identifier": [
            {
                "system": "http://health.go.ke/fhir/identifier/national-id",
                "value": national_id or str(uuid.uuid4().int)[:8],
            }
        ],
        "name": [{"family": family, "given": ["Grace"]}],
        "gender": "female",
        "birthDate": "1990-04-12",
        "telecom": [{"system": "phone", "value": "+254700000001"}],
    }


def observation(patient_id: str, value: float = 128, code: str = "8480-6", when: str = "2026-11-02") -> dict[str, Any]:
    return {
        "resourceType": "Observation",
        "status": "final",
        "code": {"coding": [{"system": "http://loinc.org", "code": code, "display": "Systolic blood pressure"}]},
        "subject": {"reference": f"Patient/{patient_id}"},
        "effectiveDateTime": f"{when}T09:30:00+03:00",
        "valueQuantity": {"value": value, "unit": "mmHg", "system": "http://unitsofmeasure.org", "code": "mm[Hg]"},
    }


def consent(patient_id: str, facility: str, decision: str = "permit", end: str | None = None) -> dict[str, Any]:
    provision: dict[str, Any] = {
        "type": decision,
        "actor": [
            {
                "role": {"coding": [{"code": "PRCP"}]},
                "reference": {"reference": f"Organization/{facility}"},
            }
        ],
    }
    if end:
        provision["period"] = {"end": end}
    return {
        "resourceType": "Consent",
        "status": "active",
        "scope": {"coding": [{"code": "patient-privacy"}]},
        "category": [{"coding": [{"code": "59284-0", "system": "http://loinc.org"}]}],
        "patient": {"reference": f"Patient/{patient_id}"},
        "dateTime": "2026-12-01",
        "provision": provision,
    }


FHIR = {"Content-Type": "application/fhir+json"}


def create(client: TestClient, body: dict[str, Any], headers: dict[str, str] = DR_KNH) -> dict[str, Any]:
    r = client.post(f"/fhir/{body['resourceType']}", json=body, headers={**headers, **FHIR})
    assert r.status_code == 201, r.text
    return r.json()
