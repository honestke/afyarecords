import base64
import os

import pytest

from afya.crypto import BlindIndex, CryptoError, Sealer, normalize


def spec(*kids: str) -> tuple[str, list[bytes]]:
    keys = [os.urandom(32) for _ in kids]
    return ",".join(f"{k}:{base64.b64encode(v).decode()}" for k, v in zip(kids, keys, strict=True)), keys


def test_round_trip_and_context_binding():
    s = Sealer.from_spec(spec("k1")[0])
    sealed = s.seal(b"BP 128/82", "Observation/a/1")
    assert b"128" not in sealed.encode()
    assert s.open(sealed, "Observation/a/1") == b"BP 128/82"
    # Moved to another row or version: refuses instead of showing the wrong patient's data.
    with pytest.raises(CryptoError):
        s.open(sealed, "Observation/b/1")
    with pytest.raises(CryptoError):
        s.open(sealed, "Observation/a/2")


def test_tampering_is_detected():
    s = Sealer.from_spec(spec("k1")[0])
    sealed = s.seal(b"hello", "c")
    head, body = sealed.rsplit(".", 1)
    flipped = body[:-2] + ("A" if body[-2] != "A" else "B") + body[-1]
    with pytest.raises(CryptoError):
        s.open(f"{head}.{flipped}", "c")
    with pytest.raises(CryptoError, match="version"):
        s.open("v9." + sealed.split(".", 1)[1], "c")


def test_key_rotation_keeps_old_data_readable():
    old_spec, _ = spec("k1")
    old = Sealer.from_spec(old_spec)
    sealed = old.seal(b"x", "c")
    new_key = base64.b64encode(os.urandom(32)).decode()
    rotated = Sealer.from_spec(f"k2:{new_key},{old_spec}")
    assert rotated.primary_key_id == "k2"
    assert rotated.open(sealed, "c") == b"x"
    assert rotated.seal(b"y", "c").startswith("v1.k2.")
    with pytest.raises(CryptoError, match="unknown key id"):
        Sealer.from_spec(f"k2:{new_key}").open(sealed, "c")


@pytest.mark.parametrize(
    "bad", ["k1", "k1:not-base64!", "k1:" + base64.b64encode(b"short").decode(), "k-1:" + "A" * 44]
)
def test_rejects_bad_key_specs(bad):
    with pytest.raises(CryptoError):
        Sealer.from_spec(bad)


def test_blind_index_is_keyed_and_normalised():
    a = BlindIndex("a" * 32)
    b = BlindIndex("b" * 32)
    assert a.token("family", "Wanjirũ ") == a.token("family", "wanjiru")
    assert a.token("family", "Wanjiru") != b.token("family", "Wanjiru")
    assert a.token("family", "x") != a.token("identifier", "x")
    assert len(a.token("family", "x")) == 64
    with pytest.raises(CryptoError):
        BlindIndex("short")
    assert normalize("  Ödhiambo   Otieno ") == "odhiambo otieno"
