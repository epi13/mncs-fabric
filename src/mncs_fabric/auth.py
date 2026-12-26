"""Message and artifact authentication primitives for MNCS Fabric.

This module provides:
- Optional HMAC-SHA256 authentication (``KeyRecord`` / ``Keyring``) for the
  local protocol boundary.
- Ed25519 digital signature primitives (``Ed25519Signer`` /
  ``Ed25519PublicKeyRecord`` / ``Ed25519Keyring``) for compact authenticated
  native execution artifacts.

Keys are supplied by the operator and are never persisted implicitly by Fabric.
All lookups fail closed on unknown, inactive, or revoked keys.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
from dataclasses import dataclass
from typing import Iterable, Mapping

from .canonical import canonical_json_bytes
from .errors import ProtocolError

ED25519_ALGORITHM = "ed25519"
ED25519_KEY_BYTES = 32
ED25519_SIGNATURE_BYTES = 64


def _ed25519_primitives():
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
            Ed25519PublicKey,
        )
    except ImportError as exc:  # pragma: no cover - environment without cryptography
        raise ProtocolError("Ed25519 authentication requires the cryptography library") from exc
    return Ed25519PrivateKey, Ed25519PublicKey, serialization, InvalidSignature


def _domain_canonical_bytes(value: object, domain: str = "") -> bytes:
    encoded = canonical_json_bytes(value)
    if not domain:
        return encoded
    if not isinstance(domain, str) or "\x00" in domain:
        raise ProtocolError("signature domain must be a string without NUL bytes")
    return domain.encode("utf-8") + b"\x00" + encoded


def ed25519_key_id(raw_public_key: bytes) -> str:
    """Derive the canonical MNCS key identifier for a raw 32-byte Ed25519 public key."""
    if not isinstance(raw_public_key, (bytes, bytearray)) or len(raw_public_key) != ED25519_KEY_BYTES:
        raise ProtocolError("Ed25519 public key must be exactly 32 raw bytes")
    return "sha256:" + hashlib.sha256(bytes(raw_public_key)).hexdigest()


@dataclass(frozen=True)
class KeyRecord:
    key_id: str
    secret: bytes
    active: bool = True
    revoked: bool = False


class Keyring:
    """Explicit key-id lookup with fail-closed unknown and revoked keys."""

    def __init__(self, records: Mapping[str, KeyRecord]) -> None:
        self._records = dict(records)

    def sign(self, key_id: str, value: object) -> str:
        if not isinstance(key_id, str):
            raise ProtocolError("authentication key ID must be a string")
        record = self._records.get(key_id)
        if record is None or record.revoked or not record.active:
            raise ProtocolError(f"authentication key is unavailable: {key_id}")
        return hmac.new(record.secret, canonical_json_bytes(value), hashlib.sha256).hexdigest()

    def verify(self, key_id: str, value: object, mac: object) -> None:
        if not isinstance(key_id, str):
            raise ProtocolError("authentication key ID must be a string")
        record = self._records.get(key_id)
        if record is None or record.revoked or not record.active:
            raise ProtocolError(f"authentication key is unknown or revoked: {key_id}")
        if not isinstance(mac, str):
            raise ProtocolError("authentication MAC must be a hexadecimal string")
        expected = hmac.new(record.secret, canonical_json_bytes(value), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, mac):
            raise ProtocolError("message authentication failed")


@dataclass(frozen=True)
class Ed25519PublicKeyRecord:
    """Immutable trusted Ed25519 public key record."""

    key_id: str
    public_key: bytes
    active: bool = True
    revoked: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.key_id, str) or not self.key_id or len(self.key_id) > 256 or "\x00" in self.key_id:
            raise ProtocolError("Ed25519 key_id must be a bounded non-empty string")
        if not isinstance(self.public_key, bytes) or len(self.public_key) != ED25519_KEY_BYTES:
            raise ProtocolError("Ed25519 public_key must be exactly 32 raw bytes")

    @property
    def public_key_b64(self) -> str:
        return base64.b64encode(self.public_key).decode("ascii")

    @property
    def fingerprint(self) -> str:
        return ed25519_key_id(self.public_key)

    def to_public_dict(self) -> dict[str, str]:
        return {
            "algorithm": ED25519_ALGORITHM,
            "key_id": self.key_id,
            "public_key": self.public_key_b64,
        }

    @classmethod
    def from_raw(
        cls,
        raw_public_key: bytes,
        *,
        key_id: str | None = None,
        active: bool = True,
        revoked: bool = False,
    ) -> "Ed25519PublicKeyRecord":
        raw = bytes(raw_public_key)
        derived = ed25519_key_id(raw)
        return cls(
            key_id=key_id if key_id is not None else derived,
            public_key=raw,
            active=active,
            revoked=revoked,
        )

    @classmethod
    def from_base64(
        cls,
        encoded: str,
        *,
        key_id: str | None = None,
        active: bool = True,
        revoked: bool = False,
    ) -> "Ed25519PublicKeyRecord":
        if not isinstance(encoded, str) or not encoded:
            raise ProtocolError("Ed25519 public key encoding must be a non-empty base64 string")
        try:
            raw = base64.b64decode(encoded, validate=True)
        except (ValueError, TypeError) as exc:
            raise ProtocolError("Ed25519 public key is not valid base64") from exc
        return cls.from_raw(raw, key_id=key_id, active=active, revoked=revoked)

    @classmethod
    def from_pem(
        cls,
        pem_bytes: bytes,
        *,
        key_id: str | None = None,
        active: bool = True,
        revoked: bool = False,
    ) -> "Ed25519PublicKeyRecord":
        _, Ed25519PublicKey, serialization, _ = _ed25519_primitives()
        try:
            loaded = serialization.load_pem_public_key(pem_bytes)
        except Exception as exc:
            raise ProtocolError(f"failed to parse Ed25519 public key PEM: {exc}") from exc
        if not isinstance(loaded, Ed25519PublicKey):
            raise ProtocolError("PEM public key is not Ed25519")
        raw = loaded.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return cls.from_raw(raw, key_id=key_id, active=active, revoked=revoked)


class Ed25519Signer:
    """In-memory Ed25519 signer for operator-authenticated Fabric artifacts."""

    def __init__(self, private_key: object, *, key_id: str | None = None) -> None:
        Ed25519PrivateKey, _, serialization, _ = _ed25519_primitives()
        if not isinstance(private_key, Ed25519PrivateKey):
            raise ProtocolError("signer requires an Ed25519PrivateKey")
        self._private_key = private_key
        raw_public = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self._public_bytes = raw_public
        self.key_id = key_id if key_id is not None else ed25519_key_id(raw_public)
        if not isinstance(self.key_id, str) or not self.key_id or len(self.key_id) > 256 or "\x00" in self.key_id:
            raise ProtocolError("Ed25519 key_id must be a bounded non-empty string")

    @classmethod
    def generate(cls, *, key_id: str | None = None) -> "Ed25519Signer":
        Ed25519PrivateKey, _, _, _ = _ed25519_primitives()
        return cls(Ed25519PrivateKey.generate(), key_id=key_id)

    @classmethod
    def from_raw_seed(cls, seed: bytes, *, key_id: str | None = None) -> "Ed25519Signer":
        Ed25519PrivateKey, _, _, _ = _ed25519_primitives()
        if not isinstance(seed, (bytes, bytearray)) or len(seed) != ED25519_KEY_BYTES:
            raise ProtocolError("Ed25519 private seed must be exactly 32 raw bytes")
        return cls(Ed25519PrivateKey.from_private_bytes(bytes(seed)), key_id=key_id)

    @classmethod
    def from_pem(cls, pem_bytes: bytes, *, key_id: str | None = None) -> "Ed25519Signer":
        Ed25519PrivateKey, _, serialization, _ = _ed25519_primitives()
        try:
            loaded = serialization.load_pem_private_key(pem_bytes, password=None)
        except Exception as exc:
            raise ProtocolError(f"failed to parse Ed25519 private key PEM: {exc}") from exc
        if not isinstance(loaded, Ed25519PrivateKey):
            raise ProtocolError("PEM private key is not Ed25519")
        return cls(loaded, key_id=key_id)

    @property
    def public_key_bytes(self) -> bytes:
        return self._public_bytes

    @property
    def public_key_b64(self) -> str:
        return base64.b64encode(self._public_bytes).decode("ascii")

    def public_record(self, *, active: bool = True, revoked: bool = False) -> Ed25519PublicKeyRecord:
        return Ed25519PublicKeyRecord(
            key_id=self.key_id,
            public_key=self._public_bytes,
            active=active,
            revoked=revoked,
        )

    def sign_bytes(self, payload: bytes) -> str:
        if not isinstance(payload, (bytes, bytearray)):
            raise ProtocolError("Ed25519 signature payload must be bytes")
        signature = self._private_key.sign(bytes(payload))
        return base64.b64encode(signature).decode("ascii")

    def sign_canonical(self, value: object, *, domain: str = "") -> str:
        return self.sign_bytes(_domain_canonical_bytes(value, domain=domain))


class Ed25519Keyring:
    """Explicit Ed25519 key-id lookup with fail-closed unknown and revoked keys."""

    def __init__(
        self,
        records: Mapping[str, Ed25519PublicKeyRecord] | Iterable[Ed25519PublicKeyRecord],
    ) -> None:
        self._records: dict[str, Ed25519PublicKeyRecord] = {}
        if isinstance(records, Mapping):
            for key_id, record in records.items():
                if not isinstance(record, Ed25519PublicKeyRecord):
                    raise ProtocolError("Ed25519Keyring entries must be Ed25519PublicKeyRecord instances")
                if key_id != record.key_id:
                    raise ProtocolError(f"Ed25519 keyring key mismatch: {key_id!r} != {record.key_id!r}")
                self._records[key_id] = record
        else:
            for record in records:
                if not isinstance(record, Ed25519PublicKeyRecord):
                    raise ProtocolError("Ed25519Keyring entries must be Ed25519PublicKeyRecord instances")
                if record.key_id in self._records:
                    raise ProtocolError(f"duplicate Ed25519 key_id in keyring: {record.key_id}")
                self._records[record.key_id] = record

    def lookup(self, key_id: object) -> Ed25519PublicKeyRecord | None:
        if not isinstance(key_id, str):
            return None
        return self._records.get(key_id)

    def verify_bytes(self, key_id: object, payload: bytes, signature: object) -> Ed25519PublicKeyRecord:
        if not isinstance(key_id, str) or not key_id:
            raise ProtocolError("Ed25519 key_id must be a non-empty string")
        record = self._records.get(key_id)
        if record is None or record.revoked or not record.active:
            raise ProtocolError(f"Ed25519 signing key is unknown, inactive, or revoked: {key_id}")
        if not isinstance(signature, str) or not signature:
            raise ProtocolError("Ed25519 signature must be a canonical base64 string")
        try:
            raw_sig = base64.b64decode(signature, validate=True)
        except (ValueError, TypeError) as exc:
            raise ProtocolError("Ed25519 signature is not valid base64") from exc
        if len(raw_sig) != ED25519_SIGNATURE_BYTES or base64.b64encode(raw_sig).decode("ascii") != signature:
            raise ProtocolError("Ed25519 signature must be a canonical 64-byte base64 value")
        _, Ed25519PublicKey, _, InvalidSignature = _ed25519_primitives()
        public_key = Ed25519PublicKey.from_public_bytes(record.public_key)
        try:
            public_key.verify(raw_sig, bytes(payload))
        except InvalidSignature as exc:
            raise ProtocolError("Ed25519 signature verification failed") from exc
        return record

    def verify_canonical(
        self,
        key_id: object,
        value: object,
        signature: object,
        *,
        domain: str = "",
    ) -> Ed25519PublicKeyRecord:
        return self.verify_bytes(key_id, _domain_canonical_bytes(value, domain=domain), signature)
