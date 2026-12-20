"""OpenID Connect access tokens (Keycloak) and what they allow.

A request is allowed when all of these hold:
  * the token is signed by the realm (RS256/ES256 only, never "none" or HMAC), unexpired,
    issued by the configured issuer and addressed to this API (audience);
  * the user's realm role allows the action on that resource type;
  * if the token carries SMART-on-FHIR scopes (``user/Observation.rs``), they allow it too:
    scopes can only narrow what roles grant, never widen it;
  * the user acts for exactly one facility (Keycloak group ``/facilities/<code>``).
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import jwt

ALLOWED_ALGORITHMS = ["RS256", "RS384", "RS512", "ES256", "ES384", "PS256"]

CLINICAL_TYPES = frozenset(
    {
        "Patient",
        "Encounter",
        "Observation",
        "Condition",
        "AllergyIntolerance",
        "MedicationRequest",
        "Immunization",
        "DocumentReference",
        "Consent",
    }
)

# role -> {resource type -> allowed interactions}; "r" read/search, "w" create/update, "d" delete
_ALL = {t: "rwd" for t in CLINICAL_TYPES}
ROLE_PERMISSIONS: dict[str, dict[str, str]] = {
    "clinician": {t: "rw" for t in CLINICAL_TYPES},
    # Registration desk: demographics only, no clinical content.
    "records-clerk": {"Patient": "rw"},
    # Corrections of records entered in error.
    "records-admin": _ALL,
}

_FACILITY_GROUP = re.compile(r"^/facilities/([A-Za-z0-9_-]{2,40})$")
_SMART_SCOPE = re.compile(r"^(user|system|patient)/(\*|[A-Za-z]+)\.([cruds]+|read|write|\*)$")


class AuthError(Exception):
    def __init__(self, message: str, status: int = 401):
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class Principal:
    subject: str
    username: str
    facility: str
    roles: frozenset[str]
    smart_scopes: tuple[tuple[str, str], ...] = field(default=())  # (type or *, letters)

    def can(self, resource_type: str, interaction: str) -> bool:
        """interaction: 'r' (read/search), 'w' (create/update) or 'd' (delete)."""
        by_role = any(interaction in ROLE_PERMISSIONS.get(r, {}).get(resource_type, "") for r in self.roles)
        if not by_role:
            return False
        if not self.smart_scopes:
            return True
        letters = {"r": "rs", "w": "cu", "d": "d"}[interaction]
        return any(t in ("*", resource_type) and all(c in granted for c in letters) for t, granted in self.smart_scopes)

    @property
    def is_auditor(self) -> bool:
        return "auditor" in self.roles

    @property
    def is_clinician(self) -> bool:
        return "clinician" in self.roles


def _smart(scope_claim: str) -> tuple[tuple[str, str], ...]:
    out = []
    for s in scope_claim.split():
        m = _SMART_SCOPE.match(s)
        if not m:
            continue
        letters = m.group(3)
        letters = {"read": "rs", "write": "cud", "*": "cruds"}.get(letters, letters)
        out.append((m.group(2), letters))
    return tuple(out)


KeyResolver = Callable[[str], Any]


class Authenticator:
    def __init__(self, issuer: str, audience: str, key_for_token: KeyResolver):
        self.issuer = issuer
        self.audience = audience
        self._key_for_token = key_for_token

    @classmethod
    def from_jwks(cls, issuer: str, audience: str, jwks_url: str) -> Authenticator:
        client = jwt.PyJWKClient(jwks_url, cache_jwk_set=True, lifespan=300, timeout=5)
        return cls(issuer, audience, lambda token: client.get_signing_key_from_jwt(token).key)

    def authenticate(self, authorization: str | None, facility_header: str | None = None) -> Principal:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise AuthError("missing bearer token")
        token = authorization[7:].strip()
        try:
            header = jwt.get_unverified_header(token)
            if header.get("alg") not in ALLOWED_ALGORITHMS:
                raise AuthError("token algorithm not allowed")
            claims = jwt.decode(
                token,
                key=self._key_for_token(token),
                algorithms=ALLOWED_ALGORITHMS,
                issuer=self.issuer,
                audience=self.audience,
                leeway=30,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            )
        except AuthError:
            raise
        except jwt.PyJWKClientError as err:
            raise AuthError("token signed by an unknown key") from err
        except jwt.InvalidTokenError as err:
            raise AuthError(f"invalid token: {err}") from err

        roles = frozenset(claims.get("realm_access", {}).get("roles", []))
        facilities = sorted(
            {m.group(1) for g in claims.get("groups", []) if isinstance(g, str) and (m := _FACILITY_GROUP.match(g))}
        )
        if facility_header:
            if facility_header not in facilities:
                raise AuthError("you are not a member of that facility", 403)
            facility = facility_header
        elif len(facilities) == 1:
            facility = facilities[0]
        elif not facilities:
            raise AuthError("your account is not assigned to a facility", 403)
        else:
            raise AuthError("you belong to several facilities: choose one with the X-Facility header", 403)

        return Principal(
            subject=str(claims["sub"]),
            username=str(claims.get("preferred_username", claims["sub"])),
            facility=facility,
            roles=roles,
            smart_scopes=_smart(str(claims.get("scope", ""))),
        )
