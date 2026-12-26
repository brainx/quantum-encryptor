"""Argument definitions, exit codes and safe JSON responses for the local CLI."""

import argparse
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, NoReturn

from crypto_config import cfg
import crypto_core as core
import crypto_stream as streaming

EXIT_SUCCESS = 0
EXIT_UNEXPECTED = 1
EXIT_INVALID_INPUT = 2
EXIT_BACKEND_UNAVAILABLE = 3
EXIT_CRYPTO_FAILURE = 4
EXIT_PATH_VIOLATION = 5

# Environment variable name, not a password value.
DEFAULT_PASSWORD_ENV = "PQC_PRIVATE_KEY_PASSWORD"  # nosec B105


@dataclass
class AgentCommandError(Exception):
    error_code: str
    message: str
    exit_code: int
    operation: str = "parse"


class AgentArgumentParser(argparse.ArgumentParser):
    """argparse parser that reports failures through the agent JSON contract."""

    def error(self, message: str) -> NoReturn:
        raise AgentCommandError("invalid_args", message, EXIT_INVALID_INPUT)


def json_result(payload: dict[str, Any]) -> None:
    print(json.dumps(payload, sort_keys=True))


def success(operation: str, **fields: Any) -> int:
    payload: dict[str, Any] = {
        "ok": True,
        "operation": operation,
        "format_version": cfg.FORMAT_VERSION,
    }
    payload.update(fields)
    json_result(payload)
    return EXIT_SUCCESS


def failure(operation: str, error_code: str, message: str) -> None:
    json_result(
        {
            "ok": False,
            "operation": operation,
            "error_code": error_code,
            "message": message,
        }
    )


def agent_error_from_core(operation: str, exc: Exception) -> AgentCommandError:
    if isinstance(exc, streaming.OperationCancelled):
        return AgentCommandError("cancelled", "Operation cancelled.", EXIT_CRYPTO_FAILURE, operation)
    if isinstance(exc, core.InvalidRecipientFingerprintError):
        return AgentCommandError(
            "invalid_recipient_fingerprint",
            "Expected recipient fingerprint must be a complete QE1-SHA3-256 fingerprint.",
            EXIT_INVALID_INPUT,
            operation,
        )
    if isinstance(exc, core.RecipientFingerprintMismatchError):
        return AgentCommandError(
            "recipient_fingerprint_mismatch",
            "The public key does not match the expected recipient fingerprint. Encryption was not started.",
            EXIT_INVALID_INPUT,
            operation,
        )
    if isinstance(exc, core.AuthenticationFailedError):
        if operation in {"recover-public-key", "change-key-password"}:
            return AgentCommandError(
                "private_key_load_failed",
                "Could not unlock the private key. Check the password and key file.",
                EXIT_CRYPTO_FAILURE,
                operation,
            )
        return AgentCommandError(
            "verification_failed" if operation == "verify-file" else "decryption_failed",
            "Authentication failed. Check private key, password, and ciphertext integrity.",
            EXIT_CRYPTO_FAILURE,
            operation,
        )
    if isinstance(exc, core.PasswordRequiredError):
        return AgentCommandError(
            "password_required", "Private-key password is required.", EXIT_CRYPTO_FAILURE, operation
        )
    if isinstance(exc, core.WeakPasswordError):
        return AgentCommandError(
            "weak_password",
            str(exc),
            EXIT_CRYPTO_FAILURE,
            operation,
        )
    if isinstance(exc, core.UnencryptedPrivateKeyError):
        return AgentCommandError(
            "unencrypted_private_key",
            "Unencrypted private keys are rejected.",
            EXIT_CRYPTO_FAILURE,
            operation,
        )
    if isinstance(exc, core.UnsupportedKDFError):
        return AgentCommandError(
            "unsupported_kdf",
            "Private key uses missing, malformed, or unsupported KDF metadata.",
            EXIT_INVALID_INPUT,
            operation,
        )
    if isinstance(exc, core.InvalidKeyFormatError):
        return AgentCommandError(
            "invalid_key", "Key file is not a supported PQC PEM key.", EXIT_INVALID_INPUT, operation
        )
    if isinstance(exc, core.UnsupportedAlgorithmError):
        return AgentCommandError("unsupported_algorithm", str(exc), EXIT_INVALID_INPUT, operation)
    if isinstance(exc, core.SizeLimitError):
        return AgentCommandError(
            "file_too_large", "Input file exceeds the configured size limit.", EXIT_INVALID_INPUT, operation
        )
    if isinstance(exc, core.FileFormatError):
        return AgentCommandError(
            "invalid_file_format",
            "Input file is not a supported authenticated encrypted container.",
            EXIT_INVALID_INPUT,
            operation,
        )
    if isinstance(exc, core.CryptoDependencyError):
        return AgentCommandError("backend_unavailable", str(exc), EXIT_BACKEND_UNAVAILABLE, operation)
    return AgentCommandError("crypto_error", "Cryptographic operation failed.", EXIT_CRYPTO_FAILURE, operation)


def _stream_size_limit(value: str) -> int:
    try:
        limit = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer number of bytes") from exc
    if not 1 <= limit <= cfg.MAX_STREAM_FILE_BYTES:
        raise argparse.ArgumentTypeError(f"must be between 1 and {cfg.MAX_STREAM_FILE_BYTES} bytes")
    return limit


def _add_stream_limit_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--max-file-bytes",
        type=_stream_size_limit,
        default=cfg.MAX_STREAM_FILE_BYTES,
        help="Maximum plaintext size in bytes (may lower the streaming limit).",
    )


def _add_password_env_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--password-env",
        default=DEFAULT_PASSWORD_ENV,
        help="Environment variable containing the private-key password.",
    )


def _add_recipient_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--public-key",
        required=True,
        action="append",
        help=f"Recipient public PEM. Repeat for up to {cfg.MAX_RECIPIENTS} distinct recipients.",
    )
    parser.add_argument(
        "--expected-recipient-fingerprint",
        action="append",
        help="Require a complete fingerprint from a trusted source for each --public-key, in the same order.",
    )


def build_parser(handlers: Mapping[str, Callable[[argparse.Namespace, Path], int]]) -> AgentArgumentParser:
    parser = AgentArgumentParser(
        prog="quantum-encryptor-agent",
        description="Local JSON CLI for agentic Quantum Encryptor workflows.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    def command_parser(name: str, *, help: str) -> argparse.ArgumentParser:
        subparser = subparsers.add_parser(name, help=help)
        subparser.set_defaults(handler=handlers[name])
        return subparser

    health = command_parser("health", help="Report backend readiness.")
    health.add_argument("--json", action="store_true", help="Accepted for explicit agent JSON mode.")

    generate = command_parser("generate-keys", help="Generate a PQC key pair.")
    generate.add_argument("--public-out", required=True)
    generate.add_argument("--private-out", required=True)
    _add_password_env_argument(generate)
    generate.add_argument("--overwrite", action="store_true")

    encrypt = command_parser("encrypt", help="Encrypt a workspace file.")
    encrypt.add_argument("--input", required=True)
    _add_recipient_arguments(encrypt)
    encrypt.add_argument("--output", required=True)
    encrypt.add_argument("--overwrite", action="store_true")
    _add_stream_limit_argument(encrypt)

    backup = command_parser("backup-directory", help="Encrypt a directory tree as one authenticated backup.")
    backup.add_argument("--input", required=True, help="Directory of regular files and subdirectories.")
    _add_recipient_arguments(backup)
    backup.add_argument("--output", required=True, help="Encrypted backup path outside the source directory.")
    backup.add_argument("--overwrite", action="store_true")
    _add_stream_limit_argument(backup)

    restore = command_parser("restore-directory", help="Authenticate and restore a backup to a new directory.")
    restore.add_argument("--input", required=True)
    restore.add_argument("--private-key", required=True)
    restore.add_argument("--output", required=True, help="New directory; existing destinations are never replaced.")
    _add_password_env_argument(restore)
    _add_stream_limit_argument(restore)

    inspect_file = command_parser("inspect-file", help="Inspect an encrypted workspace file.")
    inspect_file.add_argument("--input", required=True)
    _add_stream_limit_argument(inspect_file)

    decrypt = command_parser("decrypt", help="Decrypt a workspace file.")
    decrypt.add_argument("--input", required=True)
    decrypt.add_argument("--private-key", required=True)
    decrypt.add_argument("--output", required=True)
    _add_password_env_argument(decrypt)
    decrypt.add_argument("--overwrite", action="store_true")
    _add_stream_limit_argument(decrypt)

    verify_file = command_parser("verify-file", help="Authenticate an encrypted workspace file without output.")
    verify_file.add_argument("--input", required=True)
    verify_file.add_argument("--private-key", required=True)
    _add_password_env_argument(verify_file)
    _add_stream_limit_argument(verify_file)

    inspect_key = command_parser("inspect-key", help="Inspect a PQC PEM key.")
    inspect_key.add_argument("--key", required=True)
    inspect_key.add_argument(
        "--password-env",
        help="Optional environment variable used to unlock a private key and derive its public fingerprint.",
    )

    recover = command_parser("recover-public-key", help="Recover a public key from its encrypted private key.")
    recover.add_argument("--private-key", required=True)
    recover.add_argument("--output", required=True, help="Separate output path for the recovered public key.")
    recover.add_argument("--compare-public-key", help="Optionally report whether this public key matches.")
    _add_password_env_argument(recover)
    recover.add_argument("--overwrite", action="store_true")

    change_password = command_parser("change-key-password", help="Re-encrypt a private key with a new password.")
    change_password.add_argument("--private-key", required=True)
    change_password.add_argument("--output", required=True, help="Separate output path for the updated private key.")
    _add_password_env_argument(change_password)
    change_password.add_argument(
        "--new-password-env", required=True, help="Environment variable containing the new password."
    )
    change_password.add_argument("--overwrite", action="store_true")

    return parser
