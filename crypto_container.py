"""Bounded PQC file headers and recipient envelopes shared by bytes and streaming operations."""

import os
import struct
from dataclasses import dataclass
from typing import Protocol

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.keywrap import aes_key_wrap, aes_key_unwrap

from crypto_config import cfg

WRAPPED_KEY_BYTES = cfg.AES_KEY_BYTES + 8  # RFC 3394 integrity register
WRAP_DOMAIN = b"QuantumEncryptor-v5-AES256KW\x00"


class UnsupportedAlgorithmError(ValueError):
    """Raised when a KEM identifier is not supported by this application."""


class FileFormatError(ValueError):
    """Raised when an encrypted file header or payload format is invalid."""


@dataclass(frozen=True)
class EncryptedFileMetadata:
    """Non-secret encrypted-container metadata."""

    version: int
    kem_alg: str
    header_bytes: int
    kem_ciphertext_bytes: int
    x25519_ciphertext_bytes: int
    encrypted_payload_bytes: int
    total_bytes: int
    recipient_count: int = 1


@dataclass(frozen=True)
class RecipientSlot:
    kem_ciphertext: bytes
    ephemeral_public: bytes
    wrapped_key: bytes = b""


@dataclass(frozen=True)
class EncryptedFileHeader:
    """Header contents are untrusted until the payload tag verifies."""

    version: int
    kem_alg: str
    header_aad: bytes
    slots: tuple[RecipientSlot, ...]
    nonce: bytes

    def metadata(self, payload_bytes: int) -> EncryptedFileMetadata:
        return EncryptedFileMetadata(
            version=self.version,
            kem_alg=self.kem_alg,
            header_bytes=len(self.header_aad),
            kem_ciphertext_bytes=sum(len(slot.kem_ciphertext) for slot in self.slots),
            x25519_ciphertext_bytes=sum(len(slot.ephemeral_public) for slot in self.slots),
            encrypted_payload_bytes=payload_bytes,
            total_bytes=len(self.header_aad) + payload_bytes,
            recipient_count=len(self.slots),
        )


def _prefix(version: int, suite: str) -> bytes:
    name = suite.encode("ascii")
    if not 0 < len(name) <= cfg.MAX_KEM_ALG_NAME_BYTES:
        raise FileFormatError("Invalid hybrid suite length.")
    return struct.pack(cfg.HEADER_BASE_FORMAT, cfg.MAGIC_BYTES, version) + struct.pack(">H", len(name)) + name


def _wrapping_key(secret: bytes, nonce: bytes, count: int, index: int, slot: RecipientSlot) -> bytes:
    # Separate v5 key wrapping from v4 payload encryption, even for the same encapsulation.
    info = (
        WRAP_DOMAIN
        + _prefix(cfg.MULTI_FORMAT_VERSION, cfg.HYBRID_KEM_ALG)
        + struct.pack(">HH", count, index)
        + slot.kem_ciphertext
        + slot.ephemeral_public
    )
    return HKDF(algorithm=hashes.SHA256(), length=cfg.AES_KEY_BYTES, salt=nonce, info=info).derive(secret)


def unwrap_key(header: EncryptedFileHeader, index: int, secret: bytes) -> bytes:
    slot = header.slots[index]
    key = _wrapping_key(secret, header.nonce, len(header.slots), index, slot)
    return aes_key_unwrap(key, slot.wrapped_key)


def build_header(encapsulations: list[tuple[RecipientSlot, bytes]]) -> tuple[EncryptedFileHeader, bytes]:
    """Build the exact AAD and return the key for one AES-GCM payload."""
    count = len(encapsulations)
    if not 1 <= count <= cfg.MAX_RECIPIENTS:
        raise FileFormatError("Invalid recipient count.")
    nonce = os.urandom(cfg.AES_NONCE_BYTES)
    suite = cfg.HYBRID_KEM_ALG
    if count == 1:
        slot, key = encapsulations[0]
        aad = (
            _prefix(cfg.FORMAT_VERSION, suite)
            + struct.pack(">I", len(slot.kem_ciphertext))
            + slot.kem_ciphertext
            + slot.ephemeral_public
            + nonce
        )
        return EncryptedFileHeader(cfg.FORMAT_VERSION, suite, aad, (slot,), nonce), key

    file_key = os.urandom(cfg.AES_KEY_BYTES)
    header = bytearray(_prefix(cfg.MULTI_FORMAT_VERSION, suite) + struct.pack(">H", count) + nonce)
    slots = []
    for index, (slot, secret) in enumerate(encapsulations):
        if len(slot.kem_ciphertext) != cfg.MLKEM768_CIPHERTEXT_BYTES:
            raise FileFormatError("Version 5 requires a standard ML-KEM-768 ciphertext.")
        wrapping_key = _wrapping_key(secret, nonce, count, index, slot)
        wrapped = aes_key_wrap(wrapping_key, file_key)
        slots.append(RecipientSlot(slot.kem_ciphertext, slot.ephemeral_public, wrapped))
        header.extend(slot.kem_ciphertext + slot.ephemeral_public + wrapped)
    return EncryptedFileHeader(cfg.MULTI_FORMAT_VERSION, suite, bytes(header), tuple(slots), nonce), file_key


class _BinaryReader(Protocol):
    def read(self, size: int = -1) -> bytes: ...


def read_header(source: _BinaryReader) -> EncryptedFileHeader:
    header = bytearray()

    def read_exact(size: int, label: str) -> bytes:
        data = bytearray()
        while len(data) < size:
            part = source.read(size - len(data))
            if not isinstance(part, bytes) or len(part) > size - len(data):
                raise OSError("Binary source returned invalid data.")
            if not part:
                raise FileFormatError(f"Truncated header ({label}).")
            data.extend(part)
        header.extend(data)
        return bytes(data)

    fixed = read_exact(struct.calcsize(cfg.HEADER_BASE_FORMAT), "fixed header")
    magic, version = struct.unpack(cfg.HEADER_BASE_FORMAT, fixed)
    if magic != cfg.MAGIC_BYTES:
        raise FileFormatError("Invalid magic bytes.")
    if version not in cfg.SUPPORTED_FORMAT_VERSIONS:
        raise FileFormatError("Unsupported encrypted-file format version.")
    alg_len = struct.unpack(">H", read_exact(2, "KEM algo len"))[0]
    if alg_len == 0 or alg_len > cfg.MAX_KEM_ALG_NAME_BYTES:
        raise FileFormatError("Implausible KEM algorithm length in header.")
    try:
        kem_alg = read_exact(alg_len, "KEM algo name").decode("utf-8")
    except UnicodeDecodeError as exc:
        raise FileFormatError("KEM algorithm name is not valid UTF-8.") from exc
    if version == cfg.MULTI_FORMAT_VERSION:
        if kem_alg != cfg.HYBRID_KEM_ALG:
            raise UnsupportedAlgorithmError("Version 5 requires the current hybrid suite.")
        count = struct.unpack(">H", read_exact(2, "recipient count"))[0]
        if not 2 <= count <= cfg.MAX_RECIPIENTS:
            raise FileFormatError("Invalid recipient count.")
        nonce = read_exact(cfg.AES_NONCE_BYTES, "nonce")
        slots = tuple(
            RecipientSlot(
                read_exact(cfg.MLKEM768_CIPHERTEXT_BYTES, "ML-KEM ciphertext"),
                read_exact(cfg.X25519_KEY_BYTES, "X25519 ephemeral public key"),
                read_exact(WRAPPED_KEY_BYTES, "wrapped file key"),
            )
            for _ in range(count)
        )
        if len(set(slots)) != count:
            raise FileFormatError("Repeated recipient slot.")
        return EncryptedFileHeader(version, kem_alg, bytes(header), slots, nonce)
    if version == cfg.FORMAT_VERSION:
        if kem_alg not in cfg.ALLOWED_HYBRID_KEM_ALGS:
            raise UnsupportedAlgorithmError("Version 4 requires a supported hybrid suite.")
    elif kem_alg not in cfg.ALLOWED_KEM_ALGS:
        raise UnsupportedAlgorithmError("Unsupported legacy KEM algorithm in encrypted file.")
    kem_ct_len = struct.unpack(">I", read_exact(4, "KEM CT len"))[0]
    if kem_ct_len == 0 or kem_ct_len > cfg.MAX_KEM_CIPHERTEXT_BYTES:
        raise FileFormatError("Implausible KEM ciphertext length.")
    ciphertext_kem = read_exact(kem_ct_len, "KEM CT")
    x25519_public = (
        read_exact(cfg.X25519_KEY_BYTES, "X25519 ephemeral public key") if version == cfg.FORMAT_VERSION else b""
    )
    nonce = read_exact(cfg.AES_NONCE_BYTES, "Nonce")
    return EncryptedFileHeader(version, kem_alg, bytes(header), (RecipientSlot(ciphertext_kem, x25519_public),), nonce)
