"""Bounded-memory processing of existing PQC containers.

Caller-owned streams remain open. Output streams must be private staging files and
must only be published after successful return. Temporary ciphertext snapshots are
owned by this module; Python-managed key/plaintext buffers cannot be securely erased.
"""

from __future__ import annotations

import os
import struct
import tempfile
from typing import BinaryIO, Callable, cast

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import (
    Cipher,
    algorithms,
    modes,
    AEADDecryptionContext,
    AEADEncryptionContext,
)

from crypto_config import cfg
from crypto_container import read_header
import crypto_core as core

Progress = Callable[[str, int, int], None]
Cancelled = Callable[[], bool]


class OperationCancelled(core.CryptoCoreError):
    """The caller cancelled before the operation could finish."""


def encrypted_size_limit(max_file_bytes: int = cfg.MAX_STREAM_FILE_BYTES) -> int:
    """Return the largest supported container size for a bounded plaintext limit."""
    if type(max_file_bytes) is not int or not 0 <= max_file_bytes <= cfg.MAX_STREAM_FILE_BYTES:
        raise ValueError("Streaming file limit must be between zero and the configured streaming maximum.")
    return (
        max_file_bytes
        + struct.calcsize(cfg.HEADER_BASE_FORMAT)
        + 2
        + cfg.MAX_KEM_ALG_NAME_BYTES
        + 4
        + cfg.MAX_KEM_CIPHERTEXT_BYTES
        + cfg.X25519_KEY_BYTES
        + cfg.AES_NONCE_BYTES
        + cfg.AES_TAG_BYTES
    )


def _checkpoint(cancelled: Cancelled | None) -> None:
    if cancelled is not None and cancelled():
        raise OperationCancelled("Cryptographic operation cancelled.")


def _report(progress: Progress | None, phase: str, processed: int, total: int) -> None:
    if progress is not None:
        progress(phase, processed, total)


def _remaining_size(source: BinaryIO) -> int | None:
    try:
        if not source.seekable():
            return None
    except (OSError, AttributeError):
        return None
    position = source.tell()
    try:
        source.seek(0, os.SEEK_END)
        return max(0, source.tell() - position)
    finally:
        source.seek(position)


class _Reader:
    def __init__(self, source: BinaryIO, limit: int, cancelled: Cancelled | None = None):
        _checkpoint(cancelled)
        self.source = source
        self.limit = limit
        self.cancelled = cancelled
        self.count = 0
        self.total = _remaining_size(source)
        if self.total is not None and self.total > limit:
            raise core.SizeLimitError("Input exceeds the configured streaming size limit.")

    def read(self, size: int = -1) -> bytes:
        _checkpoint(self.cancelled)
        size = min(cfg.STREAM_CHUNK_BYTES, self.limit - self.count + 1, size if size >= 0 else cfg.STREAM_CHUNK_BYTES)
        data = self.source.read(size)
        if not isinstance(data, bytes) or len(data) > size:
            raise OSError("Binary source returned invalid data.")
        self.count += len(data)
        if self.count > self.limit:
            raise core.SizeLimitError("Input exceeds the configured streaming size limit.")
        _checkpoint(self.cancelled)
        return data


def _write_all(sink: BinaryIO, data: bytes, cancelled: Cancelled | None) -> None:
    remaining = memoryview(data)
    while remaining:
        _checkpoint(cancelled)
        written = sink.write(remaining)
        if not isinstance(written, int) or written <= 0 or written > len(remaining):
            raise OSError("Binary sink did not accept the output.")
        remaining = remaining[written:]


def encrypt_stream(
    source: BinaryIO,
    sink: BinaryIO,
    public_key: bytes | tuple[bytes, ...],
    kem_alg: str = cfg.HYBRID_KEM_ALG,
    *,
    max_file_bytes: int = cfg.MAX_STREAM_FILE_BYTES,
    progress: Progress | None = None,
    cancelled: Cancelled | None = None,
) -> core.EncryptedFileMetadata:
    """Encrypt one staged payload for one recipient (v4) or multiple recipients (v5)."""
    encrypted_size_limit(max_file_bytes)
    reader = _Reader(source, max_file_bytes, cancelled)
    header, key = core.new_encryption_header(public_key, kem_alg)
    encryptor = cast(AEADEncryptionContext, Cipher(algorithms.AES(key), modes.GCM(header.nonce)).encryptor())
    encryptor.authenticate_additional_data(header.header_aad)
    del key
    _report(progress, "encrypting", 0, reader.total or 0)
    _write_all(sink, header.header_aad, cancelled)
    while data := reader.read():
        _write_all(sink, encryptor.update(data), cancelled)
        _report(progress, "encrypting", reader.count, reader.total or 0)
    _checkpoint(cancelled)
    _write_all(sink, encryptor.finalize(), cancelled)
    _write_all(sink, encryptor.tag, cancelled)
    _report(progress, "encrypting", reader.count, reader.count)
    _checkpoint(cancelled)
    return header.metadata(reader.count + cfg.AES_TAG_BYTES)


def _payload_count(reader: _Reader, max_file_bytes: int, snapshot: BinaryIO | None = None) -> int:
    _check_payload_size(reader, max_file_bytes)
    count = 0
    while data := reader.read():
        count += len(data)
        if count > max_file_bytes + cfg.AES_TAG_BYTES:
            raise core.SizeLimitError("Encrypted payload exceeds the configured streaming size limit.")
        if snapshot is not None:
            _write_all(snapshot, data, reader.cancelled)
    if count < cfg.AES_TAG_BYTES:
        raise core.FileFormatError("AES-GCM payload is shorter than the authentication tag.")
    return count


def _check_payload_size(reader: _Reader, max_file_bytes: int) -> None:
    if reader.total is not None:
        remaining = reader.total - reader.count
        if remaining < cfg.AES_TAG_BYTES:
            raise core.FileFormatError("AES-GCM payload is shorter than the authentication tag.")
        if remaining > max_file_bytes + cfg.AES_TAG_BYTES:
            raise core.SizeLimitError("Encrypted payload exceeds the configured streaming size limit.")


def inspect_stream(source: BinaryIO, *, max_file_bytes: int = cfg.MAX_STREAM_FILE_BYTES) -> core.EncryptedFileMetadata:
    """Consume a bounded container and return unauthenticated metadata without a KEM backend."""
    reader = _Reader(source, encrypted_size_limit(max_file_bytes))
    header = read_header(reader)
    return header.metadata(_payload_count(reader, max_file_bytes))


def _decryptor(key: bytes, header: core.EncryptedFileHeader) -> AEADDecryptionContext:
    context = cast(AEADDecryptionContext, Cipher(algorithms.AES(key), modes.GCM(header.nonce)).decryptor())
    context.authenticate_additional_data(header.header_aad)
    return context


def _process_payload(
    reader: _Reader,
    contexts: list[AEADDecryptionContext],
    max_file_bytes: int,
    progress: Progress | None,
    phase: str,
    sink: BinaryIO | None = None,
) -> tuple[int, bytes]:
    tail = b""
    processed = 0
    total = max(0, reader.total - reader.count - cfg.AES_TAG_BYTES) if reader.total is not None else 0
    _report(progress, phase, 0, total)
    while data := reader.read():
        combined = tail + data
        if len(combined) <= cfg.AES_TAG_BYTES:
            tail = combined
            continue
        payload, tail = combined[: -cfg.AES_TAG_BYTES], combined[-cfg.AES_TAG_BYTES :]
        processed += len(payload)
        if processed > max_file_bytes:
            raise core.SizeLimitError("Encrypted payload exceeds the configured streaming size limit.")
        for context in contexts:
            plaintext = context.update(payload)
            if sink is not None:
                _write_all(sink, plaintext, reader.cancelled)
            del plaintext
        _report(progress, phase, processed, total)
    if len(tail) != cfg.AES_TAG_BYTES:
        raise core.FileFormatError("AES-GCM payload is shorter than the authentication tag.")
    _checkpoint(reader.cancelled)
    return processed, tail


def _verify(
    source: BinaryIO,
    private_key: bytes,
    expected_kem_alg: str | None,
    max_file_bytes: int,
    progress: Progress | None,
    cancelled: Cancelled | None,
) -> tuple[core.EncryptedFileHeader, core.EncryptedFileMetadata, bytes]:
    reader = _Reader(source, encrypted_size_limit(max_file_bytes), cancelled)
    header = read_header(reader)
    _check_payload_size(reader, max_file_bytes)
    keys = list(core.candidate_keys(header, private_key, expected_kem_alg))
    contexts = [_decryptor(key, header) for key in keys]
    processed, tag = _process_payload(reader, contexts, max_file_bytes, progress, "verifying")
    for key, context in zip(keys, contexts):
        try:
            context.finalize_with_tag(tag)
        except InvalidTag:
            continue
        _report(progress, "verifying", processed, processed)
        _checkpoint(cancelled)
        return header, header.metadata(processed + cfg.AES_TAG_BYTES), key
    raise core.AuthenticationFailedError("Encrypted-file authentication failed.")


def verify_stream(
    source: BinaryIO,
    private_key: bytes,
    expected_kem_alg: str | None = None,
    *,
    max_file_bytes: int = cfg.MAX_STREAM_FILE_BYTES,
    progress: Progress | None = None,
    cancelled: Cancelled | None = None,
) -> core.EncryptedFileMetadata:
    """Authenticate while discarding each plaintext chunk; no plaintext is written."""
    _header, metadata, _key = _verify(source, private_key, expected_kem_alg, max_file_bytes, progress, cancelled)
    return metadata


def decrypt_stream(
    source: BinaryIO,
    sink: BinaryIO,
    private_key: bytes,
    expected_kem_alg: str | None = None,
    *,
    max_file_bytes: int = cfg.MAX_STREAM_FILE_BYTES,
    progress: Progress | None = None,
    cancelled: Cancelled | None = None,
) -> core.EncryptedFileMetadata:
    """Snapshot ciphertext, authenticate it, then decrypt into the caller's private staged sink."""
    reader = _Reader(source, encrypted_size_limit(max_file_bytes), cancelled)
    header = read_header(reader)
    # TemporaryFile is private and unlinked on POSIX, and delete-on-close elsewhere.
    with tempfile.TemporaryFile(mode="w+b") as snapshot:
        _write_all(snapshot, header.header_aad, cancelled)
        _payload_count(reader, max_file_bytes, snapshot)
        snapshot.seek(0)
        header, metadata, key = _verify(snapshot, private_key, expected_kem_alg, max_file_bytes, progress, cancelled)
        snapshot.seek(metadata.header_bytes)
        payload_reader = _Reader(snapshot, metadata.encrypted_payload_bytes, cancelled)
        context = _decryptor(key, header)
        del key
        processed, tag = _process_payload(payload_reader, [context], max_file_bytes, progress, "decrypting", sink)
        try:
            final = context.finalize_with_tag(tag)
        except InvalidTag as exc:
            raise core.AuthenticationFailedError("Encrypted snapshot authentication failed.") from exc
        _write_all(sink, final, cancelled)
        _report(progress, "decrypting", processed, processed)
        _checkpoint(cancelled)
        return metadata
