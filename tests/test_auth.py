import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from afya.auth import Authenticator, AuthError, Principal
from tests.conftest import AUDIENCE, ISSUER, KEY, OTHER_KEY, token

auth = Authenticator(ISSUER, AUDIENCE, lambda _t: KEY.public_key())


def test_accepts_a_valid_keycloak_token():
    p = auth.authenticate(f"Bearer {token()}")
    assert p.username == "dr.wanjiku"
    assert p.facility == "KNH"
    assert p.can("Observation", "r") and p.can("Observation", "w")
    assert not p.can("Observation", "d")


@pytest.mark.parametrize(
    "header",
    [None, "", "Basic abc", "Bearer ", "Bearer not.a.jwt"],
)
def test_rejects_missing_or_malformed_tokens(header):
    with pytest.raises(AuthError) as e:
        auth.authenticate(header)
    assert e.value.status == 401


def test_rejects_tokens_signed_by_another_key():
    with pytest.raises(AuthError, match="invalid token"):
        auth.authenticate(f"Bearer {token(key=OTHER_KEY)}")


def test_rejects_expired_tokens_beyond_clock_leeway():
    old = int(time.time()) - 3600
    with pytest.raises(AuthError, match=r"(?i)expired"):
        auth.authenticate(f"Bearer {token(iat=old, exp=old + 300)}")


def test_rejects_wrong_issuer_and_audience():
    with pytest.raises(AuthError, match=r"(?i)issuer"):
        auth.authenticate(f"Bearer {token(iss='https://evil.test/realms/afya')}")
    with pytest.raises(AuthError, match=r"(?i)audience"):
        auth.authenticate(f"Bearer {token(aud='some-other-app')}")


def test_rejects_alg_none_and_hmac_confusion():
    claims = jwt.decode(token(), options={"verify_signature": False})
    unsigned = jwt.encode(claims, key=None, algorithm="none")
    with pytest.raises(AuthError, match="algorithm"):
        auth.authenticate(f"Bearer {unsigned}")
    # Classic attack: sign with HS256 using the public key as the HMAC secret.
    hs = jwt.encode(claims, key="any-shared-secret-of-sufficient-length!!", algorithm="HS256")
    with pytest.raises(AuthError, match="algorithm"):
        auth.authenticate(f"Bearer {hs}")


def test_accepts_ec_keys():
    ec_key = ec.generate_private_key(ec.SECP256R1())
    ec_auth = Authenticator(ISSUER, AUDIENCE, lambda _t: ec_key.public_key())
    now = int(time.time())
    t = jwt.encode(
        {"iss": ISSUER, "aud": AUDIENCE, "sub": "s", "iat": now, "exp": now + 60, "groups": ["/facilities/KNH"]},
        ec_key,
        algorithm="ES256",
    )
    assert ec_auth.authenticate(f"Bearer {t}").facility == "KNH"


def test_facility_comes_from_group_membership():
    with pytest.raises(AuthError, match="not assigned") as e:
        auth.authenticate(f"Bearer {token(facilities=())}")
    assert e.value.status == 403
    multi = token(facilities=("KNH", "MBAGATHI"))
    with pytest.raises(AuthError, match="X-Facility"):
        auth.authenticate(f"Bearer {multi}")
    assert auth.authenticate(f"Bearer {multi}", "MBAGATHI").facility == "MBAGATHI"
    with pytest.raises(AuthError, match="not a member"):
        auth.authenticate(f"Bearer {multi}", "AGA-KHAN")
    # Groups that are not facility groups are ignored, and so are malformed names.
    t = token(facilities=("KNH",), groups=["/facilities/KNH", "/staff/doctors", "/facilities/../x"])
    assert auth.authenticate(f"Bearer {t}").facility == "KNH"


def test_roles_limit_resource_types():
    clerk = auth.authenticate(f"Bearer {token(roles=('records-clerk',))}")
    assert clerk.can("Patient", "w")
    assert not clerk.can("Observation", "r")
    auditor = auth.authenticate(f"Bearer {token(roles=('auditor',))}")
    assert auditor.is_auditor and not auditor.can("Patient", "r")
    nobody = auth.authenticate(f"Bearer {token(roles=())}")
    assert not nobody.can("Patient", "r")


def test_smart_scopes_only_narrow_role_permissions():
    p = auth.authenticate(f"Bearer {token(scope='openid user/Observation.rs user/Patient.read')}")
    assert p.can("Observation", "r")
    assert not p.can("Observation", "w")
    assert p.can("Patient", "r")
    assert not p.can("Condition", "r")
    # A scope cannot grant what the role lacks.
    clerk = auth.authenticate(f"Bearer {token(roles=('records-clerk',), scope='user/*.cruds')}")
    assert not clerk.can("Observation", "r")


def test_principal_without_scopes_uses_roles():
    p = Principal(subject="s", username="u", facility="KNH", roles=frozenset({"clinician"}))
    assert p.can("Immunization", "w")
