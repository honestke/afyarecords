"""Encryption at rest for clinical data, and blind indexes for searching it.

Every stored resource body is sealed with AES-256-GCM. The associated data binds
the ciphertext to its row (resource type, id and version), so a ciphertext copied
onto another row, or an old version swapped in, fails to decrypt instead of
silently showing the wrong patient's data.

Searchable values (national ID, family name, codes) are stored only as HMAC-SHA256
"blind indexes": equal inputs give equal tokens, but a database dump does not
reveal the values.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import unicodedata

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_VERSION = "v1"


class CryptoError(Exception):
    pass


class Sealer:
    def __init__(self, keys: list[tuple[str, bytes]]):
        if not keys:
            raise CryptoError("at least one data key is required")
        for kid, key in keys:
            if len(key) != 32:
                raise CryptoError(f"data key {kid!r} must be 32 bytes")
            if not kid.isalnum():
                raise CryptoError("key ids must be alphanumeric")
        self._primary = keys[0][0]
        self._keys = {kid: AESGCM(key) for kid, key in keys}

    @classmethod
    def from_spec(cls, spec: str) -> Sealer:
        keys: list[tuple[str, bytes]] = []
        for part in spec.split(","):
            kid, _, b64 = part.strip().partition(":")
            if not b64:
                raise CryptoError("data keys look like 'k1:<base64 of 32 bytes>'")
            try:
                keys.append((kid, base64.b64decode(b64, validate=True)))
            except ValueError as err:
                raise CryptoError(f"data key {kid!r} is not valid base64") from err
        return cls(keys)

    def seal(self, plaintext: bytes, context: str) -> str:
        nonce = os.urandom(12)
        ct = self._keys[self._primary].encrypt(nonce, plaintext, context.encode())
        body = base64.urlsafe_b64encode(nonce + ct).decode()
        return f"{_VERSION}.{self._primary}.{body}"

    def open(self, sealed: str, context: str) -> bytes:
        try:
            version, kid, body = sealed.split(".", 2)
            if version != _VERSION:
                raise CryptoError("unknown ciphertext version")
            raw = base64.urlsafe_b64decode(body)
            return self._keys[kid].decrypt(raw[:12], raw[12:], context.encode())
        except CryptoError:
            raise
        except KeyError as err:
            raise CryptoError("ciphertext uses an unknown key id") from err
        except Exception as err:  # InvalidTag, bad padding, wrong shape
            raise CryptoError("ciphertext failed authentication") from err

    @property
    def primary_key_id(self) -> str:
        return self._primary


def normalize(value: str) -> str:
    """Case-, accent- and whitespace-insensitive form used before blind indexing."""
    folded = unicodedata.normalize("NFKD", value).encode("ascii", "ignore").decode()
    return " ".join(folded.lower().split())


class BlindIndex:
    def __init__(self, key: str):
        if len(key) < 32:
            raise CryptoError("index key must be at least 32 characters")
        self._key = key.encode()

    def token(self, kind: str, value: str) -> str:
        msg = f"{kind}\x00{normalize(value)}".encode()
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()
