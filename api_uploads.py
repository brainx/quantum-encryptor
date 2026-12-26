"""Bounded multipart input and safe request errors shared by the local API."""

from typing import Any

from starlette.datastructures import FormData, UploadFile
from starlette.requests import Request

from crypto_config import cfg

SMALL_FORM_MAX_BYTES = 64 * 1024


class RequestBodyTooLarge(Exception):
    """Raised when an API request body exceeds the configured pre-parse limit."""


class ApiError(Exception):
    """Safe API error that can be returned to the browser."""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


def format_size(byte_count: int) -> str:
    """Format a byte count for user-facing validation messages."""
    mib = byte_count / (1024 * 1024)
    return f"{mib:.1f} MiB"


async def parse_form(
    request: Request,
    max_files: int = 2,
    max_fields: int = 6,
    max_part_size: int = cfg.MAX_ENCRYPTED_FILE_BYTES,
) -> FormData:
    try:
        return await request.form(
            max_files=max_files,
            max_fields=max_fields,
            # Starlette limits text fields here. Uploaded files have separate byte limits.
            max_part_size=max_part_size,
        )
    except RequestBodyTooLarge as exc:
        raise ApiError(
            413,
            "request_too_large",
            "Request body exceeds the configured size limit.",
        ) from exc
    except Exception as exc:
        raise ApiError(400, "invalid_form", "Could not parse the submitted form data.") from exc


def form_text(form: Any, name: str, required: bool = True) -> str:
    value = form.get(name)
    if value is None:
        if required:
            raise ApiError(400, "missing_field", f"Missing required field: {name}.")
        return ""
    if isinstance(value, UploadFile):
        raise ApiError(400, "invalid_field", f"Field {name} must be text.")
    return str(value)


def form_upload(form: Any, name: str) -> UploadFile:
    value = form.get(name)
    if not isinstance(value, UploadFile):
        raise ApiError(400, "missing_file", f"Missing required file upload: {name}.")
    return value


async def read_upload_bytes(upload: UploadFile, max_bytes: int, label: str) -> bytes:
    try:
        data = await upload.read(max_bytes + 1)
    except Exception as exc:
        raise ApiError(400, "read_failed", f"Could not read {label}.") from exc
    finally:
        await upload.close()
    if len(data) > max_bytes:
        raise ApiError(
            413,
            "file_too_large",
            f"{label} exceeds the maximum supported size of {format_size(max_bytes)}.",
        )
    return data


async def read_upload_text(upload: UploadFile, max_bytes: int, label: str) -> str:
    data = await read_upload_bytes(upload, max_bytes, label)
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ApiError(400, "invalid_text", f"{label} must be a UTF-8 text file.") from exc
