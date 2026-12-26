"""Shared recipient validation for in-memory and large-file encryption requests."""

from dataclasses import dataclass
from typing import Literal

from starlette.datastructures import FormData, UploadFile

from api_uploads import ApiError, form_upload, read_upload_text
from crypto_config import cfg
import crypto_core as core


@dataclass(frozen=True)
class MultiRecipients:
    """Keep each supplied PEM paired with its required fingerprint until worker validation."""

    entries: tuple[tuple[str, str], ...]


def recipient_metadata(metadata: core.EncryptedFileMetadata) -> dict[str, int]:
    if metadata.version == cfg.MULTI_FORMAT_VERSION:
        return {"recipientCount": metadata.recipient_count}
    return {}


async def read_recipients(
    form: FormData, single_field: Literal["public_key", "key"]
) -> tuple[str | MultiRecipients, str | None]:
    """Reject ambiguous requests before reading the payload or dispatching a job."""
    uploads = form.getlist("recipient_key")
    singular = form.getlist(single_field)
    allowed_fields = {single_field, "recipient_key", "expected_recipient_fingerprint"}
    allowed_fields.update({"file", "output_filename"} if single_field == "public_key" else {"password"})
    if set(form) - allowed_fields or len(singular) > 1 or (singular and uploads):
        raise ApiError(400, "invalid_recipients", "Choose either one public key or a recipient list.")
    if len(form.getlist("file")) > 1:
        raise ApiError(400, "invalid_form", "Choose one input file per request.")
    if uploads and not 2 <= len(uploads) <= cfg.MAX_RECIPIENTS:
        raise ApiError(400, "invalid_recipient_count", f"Choose between 2 and {cfg.MAX_RECIPIENTS} recipients.")

    pins = form.getlist("expected_recipient_fingerprint")
    if (uploads and len(pins) != len(uploads)) or (not uploads and len(pins) > 1):
        raise core.InvalidRecipientFingerprintError("Provide one fingerprint per recipient.")
    fingerprints = []
    for pin in pins:
        if not isinstance(pin, str):
            raise core.InvalidRecipientFingerprintError("Provide the complete canonical recipient fingerprint.")
        fingerprints.append(core.validate_recipient_fingerprint(pin))

    if not uploads:
        pem = await read_upload_text(form_upload(form, single_field), cfg.MAX_PEM_BYTES, "Public key file")
        return pem, fingerprints[0] if fingerprints else None

    # All public keys share the existing request's PEM budget, including job starts.
    remaining = cfg.MAX_PEM_BYTES
    entries = []
    for upload, fingerprint in zip(uploads, fingerprints, strict=True):
        if not isinstance(upload, UploadFile):
            raise ApiError(400, "invalid_public_key", "Provide a public key file for every recipient.")
        if upload.size is not None and upload.size > remaining:
            raise ApiError(413, "file_too_large", f"Public keys must total at most {cfg.MAX_PEM_BYTES} bytes.")
        pem = await read_upload_text(upload, remaining, "Additional public key data")
        remaining -= len(pem.encode("utf-8"))
        entries.append((pem, fingerprint))
    if len(set(fingerprints)) != len(entries) or len({pem for pem, _ in entries}) != len(entries):
        raise ApiError(400, "duplicate_recipient", "Choose a different public key for each recipient.")
    return MultiRecipients(tuple(entries)), None


def _load_public_key(pem: str, expected: str | None) -> bytes:
    public_key, algorithm, key_type = core.load_key_pem(pem)
    if not public_key or not algorithm or key_type != "public":
        raise ApiError(400, "invalid_public_key", "Upload a supported PQC public key PEM file.")
    if algorithm != cfg.HYBRID_KEM_ALG:
        raise ApiError(400, "legacy_public_key", "Generate a new ML-KEM-768+X25519-v2 public key for encryption.")
    if expected is not None:
        core.verify_recipient_fingerprint(public_key, algorithm, expected)
    return public_key


def load_recipients(pem: str | MultiRecipients, expected: str | None) -> bytes | tuple[bytes, ...]:
    """Verify all loaded keys on the admitted worker before creating encrypted output."""
    if isinstance(pem, str):
        return _load_public_key(pem, expected)
    if expected is not None or not 2 <= len(pem.entries) <= cfg.MAX_RECIPIENTS:
        raise ApiError(400, "invalid_recipients", "Provide a fingerprint for every recipient.")
    keys = tuple(_load_public_key(key, pin) for key, pin in pem.entries)
    if len(set(keys)) != len(keys):
        raise ApiError(400, "duplicate_recipient", "Choose a different public key for each recipient.")
    return keys
