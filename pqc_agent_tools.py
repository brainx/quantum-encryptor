# pqc_agent_tools.py
import argparse
import contextlib
import io
import json
import os
import secrets
import stat
import sys
import tempfile
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, Callable, Iterator, NoReturn, Optional, Sequence, TypeVar

from crypto_config import cfg
import crypto_core as core
import crypto_stream as streaming
import crypto_archive as archives

EXIT_SUCCESS = 0
EXIT_UNEXPECTED = 1
EXIT_INVALID_INPUT = 2
EXIT_BACKEND_UNAVAILABLE = 3
EXIT_CRYPTO_FAILURE = 4
EXIT_PATH_VIOLATION = 5

# Environment variable name, not a password value.
DEFAULT_PASSWORD_ENV = "PQC_PRIVATE_KEY_PASSWORD"  # nosec B105
MAX_KEY_PASSWORD_BYTES = 4096
StreamResult = TypeVar("StreamResult")
_STREAM_ERRORS = (
    core.CryptoCoreError,
    core.FileFormatError,
    core.SizeLimitError,
    core.InvalidKeyFormatError,
    core.UnsupportedAlgorithmError,
)
_KEY_MAINTENANCE_ERRORS = (
    core.CryptoCoreError,
    core.InvalidKeyFormatError,
    core.UnsupportedAlgorithmError,
    core.WeakPasswordError,
    core.UnencryptedPrivateKeyError,
    core.UnsupportedKDFError,
)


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


@contextlib.contextmanager
def _suppress_library_output():
    """Keep stdout JSON-only even when native wrappers log during import/use."""
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        yield


def _json_result(payload: dict[str, Any]) -> None:
    print(json.dumps(payload, sort_keys=True))


def _success(operation: str, **fields: Any) -> int:
    payload: dict[str, Any] = {
        "ok": True,
        "operation": operation,
        "format_version": cfg.FORMAT_VERSION,
    }
    payload.update(fields)
    _json_result(payload)
    return EXIT_SUCCESS


def _failure(operation: str, error_code: str, message: str) -> None:
    _json_result(
        {
            "ok": False,
            "operation": operation,
            "error_code": error_code,
            "message": message,
        }
    )


def _workspace_root() -> Path:
    return Path.cwd().resolve()


def _relative_to_workspace(path: Path, workspace: Path) -> str:
    return path.relative_to(workspace).as_posix()


def _is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _inside_directory(path: Path, directory: Path) -> bool:
    """Include physical aliases on case-insensitive filesystems in exclusion checks."""
    if _is_relative_to(path, directory):
        return True
    try:
        return any(parent.samefile(directory) for parent in path.parents)
    except OSError as exc:
        raise AgentCommandError("invalid_path", "Could not inspect output ancestry.", EXIT_INVALID_INPUT) from exc


def _reject_unsafe_path_text(path_text: str) -> Path:
    path = Path(path_text)
    if not path_text.strip():
        raise AgentCommandError("invalid_path", "Path cannot be empty.", EXIT_PATH_VIOLATION)
    if path.is_absolute():
        raise AgentCommandError("path_outside_workspace", "Absolute paths are not allowed.", EXIT_PATH_VIOLATION)
    if ".." in path.parts:
        raise AgentCommandError(
            "path_outside_workspace", "Parent-directory traversal is not allowed.", EXIT_PATH_VIOLATION
        )
    return path


def _resolve_input_path(path_text: str, workspace: Path) -> Path:
    relative_path = _reject_unsafe_path_text(path_text)
    try:
        resolved = (workspace / relative_path).resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise AgentCommandError("invalid_path", "Input path could not be resolved.", EXIT_INVALID_INPUT) from exc
    if not _is_relative_to(resolved, workspace):
        raise AgentCommandError("path_outside_workspace", "Path escapes the workspace.", EXIT_PATH_VIOLATION)
    try:
        is_file = resolved.is_file()
    except OSError as exc:
        raise AgentCommandError("invalid_path", "Could not inspect input path.", EXIT_INVALID_INPUT) from exc
    if not is_file:
        raise AgentCommandError("invalid_path", "Input path must be a file.", EXIT_INVALID_INPUT)
    return resolved


def _resolve_output_path(path_text: str, workspace: Path, overwrite: bool) -> Path:
    relative_path = _reject_unsafe_path_text(path_text)
    try:
        parent = (workspace / relative_path).parent.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise AgentCommandError("invalid_path", "Output directory could not be resolved.", EXIT_INVALID_INPUT) from exc
    if not _is_relative_to(parent, workspace):
        raise AgentCommandError("path_outside_workspace", "Output path escapes the workspace.", EXIT_PATH_VIOLATION)

    resolved = parent / relative_path.name
    if resolved.exists():
        existing = resolved.resolve(strict=True)
        if not _is_relative_to(existing, workspace):
            raise AgentCommandError("path_outside_workspace", "Output path escapes the workspace.", EXIT_PATH_VIOLATION)
        if not overwrite:
            raise AgentCommandError(
                "output_exists",
                "Output file already exists. Pass --overwrite to replace it.",
                EXIT_INVALID_INPUT,
            )
        if not existing.is_file():
            raise AgentCommandError("invalid_path", "Output path must be a file.", EXIT_INVALID_INPUT)
        return existing

    return resolved


def _current_umask() -> int:
    current = os.umask(0)
    os.umask(current)
    return current


def _target_file_mode(path: Path, private_file: bool, directory_fd: Optional[int] = None) -> int:
    if private_file:
        return 0o600
    try:
        file_stat = (
            path.stat() if directory_fd is None else os.stat(path.name, dir_fd=directory_fd, follow_symlinks=False)
        )
        return file_stat.st_mode & 0o777
    except FileNotFoundError:
        return 0o666 & ~_current_umask()


def _fsync_parent_dir(path: Path, directory_fd: Optional[int] = None) -> None:
    if os.name == "nt":
        return
    if directory_fd is not None:
        os.fsync(directory_fd)
        return
    dir_fd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def _write_new_file_exclusive(path: Path, data: bytes, mode: int, directory_fd: Optional[int] = None) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    target = path.name if directory_fd is not None else path
    fd: Optional[int] = None
    created = False
    try:
        fd = os.open(target, flags, mode, dir_fd=directory_fd)
        created = True
        with os.fdopen(fd, "wb") as out:
            fd = None
            out.write(data)
            out.flush()
            if os.name != "nt":
                os.fchmod(out.fileno(), mode)
            os.fsync(out.fileno())
        if os.name == "nt":
            os.chmod(path, mode)
        _fsync_parent_dir(path, directory_fd)
    except Exception:
        if created:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(target, dir_fd=directory_fd)
        raise
    finally:
        if fd is not None:
            os.close(fd)


def _create_temporary_output(path: Path, directory_fd: Optional[int]) -> tuple[int, str]:
    if directory_fd is None:
        return tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    for _ in range(10):
        name = f".pqc-output.{secrets.token_hex(8)}.tmp"
        try:
            return os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory_fd), name
        except FileExistsError:
            continue
    raise FileExistsError("Could not create a unique temporary output file.")


def _replace_file_atomically(path: Path, data: bytes, mode: int, directory_fd: Optional[int] = None) -> None:
    tmp_name: Optional[str] = None
    fd: Optional[int] = None
    try:
        raw_fd, tmp_name = _create_temporary_output(path, directory_fd)
        fd = raw_fd
        with os.fdopen(raw_fd, "wb") as tmp_file:
            fd = None
            tmp_file.write(data)
            tmp_file.flush()
            if os.name != "nt":
                os.fchmod(tmp_file.fileno(), mode)
            os.fsync(tmp_file.fileno())
        if os.name == "nt":
            os.chmod(tmp_name, mode)
        target = path.name if directory_fd is not None else path
        os.replace(tmp_name, target, src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
        _fsync_parent_dir(path, directory_fd)
    finally:
        if fd is not None:
            os.close(fd)
        if tmp_name is not None:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp_name, dir_fd=directory_fd)


def _atomic_write_file(
    path: Path,
    data: bytes,
    overwrite: bool,
    private_file: bool,
    operation: str,
    directory_fd: Optional[int] = None,
) -> None:
    mode = _target_file_mode(path, private_file, directory_fd)
    if overwrite:
        _replace_file_atomically(path, data, mode, directory_fd)
        return
    try:
        _write_new_file_exclusive(path, data, mode, directory_fd)
    except FileExistsError as exc:
        raise AgentCommandError(
            "output_exists",
            "Output file already exists. Pass --overwrite to replace it.",
            EXIT_INVALID_INPUT,
            operation,
        ) from exc


def _atomic_write_stream(
    path: Path,
    write: Callable[[BinaryIO], StreamResult],
    overwrite: bool,
    private_file: bool,
    operation: str,
    directory_fd: Optional[int] = None,
) -> StreamResult:
    """Keep incomplete output private and publish only after the writer succeeds."""
    mode = _target_file_mode(path, private_file, directory_fd)
    tmp_name: Optional[str] = None
    fd: Optional[int] = None
    try:
        fd, tmp_name = _create_temporary_output(path, directory_fd)
        with os.fdopen(fd, "wb", buffering=0) as sink:
            fd = None
            result = write(sink)
            sink.flush()
            if os.name != "nt":
                os.fchmod(sink.fileno(), mode)
            os.fsync(sink.fileno())
        if os.name == "nt":
            os.chmod(tmp_name, mode)
        target = path.name if directory_fd is not None else path
        if overwrite:
            os.replace(tmp_name, target, src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
        else:
            try:
                # Link the finished inode without replacing a file created during encryption.
                os.link(tmp_name, target, src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
            except FileExistsError as exc:
                raise AgentCommandError(
                    "output_exists",
                    "Output file already exists. Pass --overwrite to replace it.",
                    EXIT_INVALID_INPUT,
                    operation,
                ) from exc
        try:
            _fsync_parent_dir(path, directory_fd)
        except OSError as exc:
            # Publication is the commit boundary; do not undo a visible, complete output.
            raise AgentCommandError(
                "output_durability_failed",
                "Output was published but directory durability could not be confirmed. "
                "Verify the output before retrying.",
                EXIT_UNEXPECTED,
                operation,
            ) from exc
        return result
    finally:
        if fd is not None:
            os.close(fd)
        if tmp_name is not None:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp_name, dir_fd=directory_fd)


def _open_workspace_directory(path: Path, workspace: Path) -> int:
    """Anchor POSIX file operations to a directory without following replacement symlinks."""
    relative_path = path.relative_to(workspace)
    directory_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    directory_fd = os.open(workspace, directory_flags)
    try:
        for part in relative_path.parts:
            next_fd = os.open(part, directory_flags | nofollow, dir_fd=directory_fd)
            os.close(directory_fd)
            directory_fd = next_fd
        return directory_fd
    except BaseException:
        os.close(directory_fd)
        raise


def _open_workspace_input(path: Path, workspace: Path) -> int:
    """Open a resolved workspace file without following replacement symlinks."""
    if os.name == "nt":
        return os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))

    directory_fd = _open_workspace_directory(path.parent, workspace)
    try:
        return os.open(
            path.name,
            os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0),
            dir_fd=directory_fd,
        )
    finally:
        os.close(directory_fd)


@contextlib.contextmanager
def _open_workspace_stream(path_text: str, workspace: Path, max_bytes: int) -> Iterator[tuple[Path, BinaryIO]]:
    path = _resolve_input_path(path_text, workspace)
    fd: Optional[int] = None
    try:
        fd = _open_workspace_input(path, workspace)
        file_stat = os.fstat(fd)
        if not stat.S_ISREG(file_stat.st_mode):
            raise AgentCommandError("invalid_path", "Input path must be a file.", EXIT_INVALID_INPUT)
        if file_stat.st_size > max_bytes:
            raise AgentCommandError(
                "file_too_large", "Input file exceeds the configured size limit.", EXIT_INVALID_INPUT
            )
        with os.fdopen(fd, "rb") as source:
            fd = None
            yield path, source
    except OSError as exc:
        raise AgentCommandError("invalid_path", "Could not read input path.", EXIT_INVALID_INPUT) from exc
    finally:
        if fd is not None:
            os.close(fd)


def _read_resolved_workspace_file_limited(
    path: Path,
    workspace: Path,
    max_bytes: int,
    too_large_message: str,
) -> bytes:
    fd: Optional[int] = None
    try:
        fd = _open_workspace_input(path, workspace)
        file_stat = os.fstat(fd)
        if not stat.S_ISREG(file_stat.st_mode):
            raise AgentCommandError("invalid_path", "Input path must be a file.", EXIT_INVALID_INPUT)
        if file_stat.st_size > max_bytes:
            raise AgentCommandError("file_too_large", too_large_message, EXIT_INVALID_INPUT)
        with os.fdopen(fd, "rb") as input_file:
            fd = None
            data = input_file.read(max_bytes + 1)
    except AgentCommandError:
        raise
    except OSError as exc:
        raise AgentCommandError("invalid_path", "Could not read input path.", EXIT_INVALID_INPUT) from exc
    finally:
        if fd is not None:
            os.close(fd)

    if len(data) > max_bytes:
        raise AgentCommandError("file_too_large", too_large_message, EXIT_INVALID_INPUT)
    return data


def _read_workspace_file_limited(path_text: str, workspace: Path, max_bytes: int) -> tuple[Path, bytes]:
    path = _resolve_input_path(path_text, workspace)
    data = _read_resolved_workspace_file_limited(
        path,
        workspace,
        max_bytes,
        "Input file exceeds the configured size limit.",
    )
    return path, data


def _read_workspace_text(path_text: str, workspace: Path, max_bytes: Optional[int] = None) -> tuple[Path, str]:
    path = _resolve_input_path(path_text, workspace)
    limit = cfg.MAX_PEM_BYTES if max_bytes is None else max_bytes
    data = _read_resolved_workspace_file_limited(
        path,
        workspace,
        limit,
        "Text input file exceeds the configured size limit.",
    )
    try:
        return path, data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AgentCommandError(
            "invalid_input",
            "File must be valid UTF-8 text.",
            EXIT_INVALID_INPUT,
        ) from exc


def _write_workspace_file(
    path_text: str,
    workspace: Path,
    data: bytes,
    overwrite: bool,
    operation: str,
    private_file: bool = False,
    protected_key: Optional[Path] = None,
) -> Path:
    path = _resolve_output_path(path_text, workspace, overwrite)
    if protected_key is not None:
        _require_separate_key_output(path, protected_key, operation)
    directory_fd: Optional[int] = None
    try:
        if os.name != "nt":
            directory_fd = _open_workspace_directory(path.parent, workspace)
        _atomic_write_file(path, data, overwrite, private_file, operation, directory_fd)
    except AgentCommandError:
        raise
    except OSError as exc:
        raise AgentCommandError("write_failed", "Could not write output file.", EXIT_INVALID_INPUT, operation) from exc
    finally:
        if directory_fd is not None:
            os.close(directory_fd)
    return path


def _write_workspace_stream(
    path_text: str,
    workspace: Path,
    write: Callable[[BinaryIO], StreamResult],
    overwrite: bool,
    operation: str,
    private_file: bool = False,
    protected_keys: tuple[Path, ...] = (),
    excluded_directory: Optional[Path] = None,
) -> tuple[Path, StreamResult]:
    path = _resolve_output_path(path_text, workspace, overwrite)
    for key_path in protected_keys:
        _require_separate_key_output(path, key_path, operation)
    if excluded_directory is not None and _inside_directory(path, excluded_directory):
        raise AgentCommandError(
            "invalid_path", "Backup output must be outside the source directory.", EXIT_INVALID_INPUT, operation
        )
    directory_fd: Optional[int] = None
    try:
        if os.name != "nt":
            directory_fd = _open_workspace_directory(path.parent, workspace)
        result = _atomic_write_stream(path, write, overwrite, private_file, operation, directory_fd)
        return path, result
    except OSError as exc:
        raise AgentCommandError("write_failed", "Could not write output file.", EXIT_INVALID_INPUT, operation) from exc
    finally:
        if directory_fd is not None:
            os.close(directory_fd)


def _password_from_env(env_name: str, operation: str, required: bool) -> Optional[str]:
    password = os.environ.get(env_name)
    if password:
        try:
            return core.validate_private_key_password(password)
        except (core.PasswordRequiredError, core.WeakPasswordError) as exc:
            raise AgentCommandError(
                "weak_password",
                f"Set {env_name} to a stronger private-key password: {exc}",
                EXIT_CRYPTO_FAILURE,
                operation,
            ) from exc
    if required:
        raise AgentCommandError(
            "password_required",
            f"Set {env_name} before running this command.",
            EXIT_CRYPTO_FAILURE,
            operation,
        )
    return None


def _key_password_from_env(env_name: str, operation: str) -> str:
    """Bound existing credentials without applying the policy for creating new passwords."""
    password = os.environ.get(env_name)
    if not password:
        raise AgentCommandError(
            "password_required", f"Set {env_name} before running this command.", EXIT_CRYPTO_FAILURE, operation
        )
    try:
        password_bytes = len(password.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise AgentCommandError(
            "invalid_password", "Private-key passwords must be valid UTF-8 text.", EXIT_INVALID_INPUT, operation
        ) from exc
    if password_bytes > MAX_KEY_PASSWORD_BYTES:
        raise AgentCommandError(
            "password_too_long",
            f"Private-key passwords must not exceed {MAX_KEY_PASSWORD_BYTES} UTF-8 bytes.",
            EXIT_INVALID_INPUT,
            operation,
        )
    return password


def _agent_error_from_core(operation: str, exc: Exception) -> AgentCommandError:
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


def _resolve_backend(operation: str, kem_alg: str = cfg.KEM_ALG) -> str:
    try:
        with _suppress_library_output():
            return core.resolve_kem_algorithm(kem_alg)
    except core.CryptoDependencyError as exc:
        raise AgentCommandError("backend_unavailable", str(exc), EXIT_BACKEND_UNAVAILABLE, operation) from exc
    except core.UnsupportedAlgorithmError as exc:
        raise AgentCommandError("unsupported_algorithm", str(exc), EXIT_INVALID_INPUT, operation) from exc


def _resolve_decryption_backends(operation: str, suite: str) -> tuple[str, ...]:
    """Preflight only the exact backend identities applicable to a decryption suite."""
    try:
        with _suppress_library_output():
            return core.resolve_decryption_kem_algorithms(suite)
    except core.CryptoDependencyError as exc:
        raise AgentCommandError("backend_unavailable", str(exc), EXIT_BACKEND_UNAVAILABLE, operation) from exc
    except core.UnsupportedAlgorithmError as exc:
        raise AgentCommandError("unsupported_algorithm", str(exc), EXIT_INVALID_INPUT, operation) from exc


def handle_health(_args: argparse.Namespace, workspace: Path) -> int:
    operation = "health"
    try:
        kem_component = _resolve_backend(operation)
        return _success(
            operation,
            backend_available=True,
            kem=cfg.HYBRID_KEM_ALG,
            kem_component=kem_component,
            workspace=workspace.name,
            max_stream_file_bytes=cfg.MAX_STREAM_FILE_BYTES,
            stream_chunk_bytes=cfg.STREAM_CHUNK_BYTES,
        )
    except AgentCommandError as exc:
        if exc.error_code == "backend_unavailable":
            _json_result(
                {
                    "ok": True,
                    "operation": operation,
                    "format_version": cfg.FORMAT_VERSION,
                    "backend_available": False,
                    "kem": cfg.HYBRID_KEM_ALG,
                    "kem_component": cfg.KEM_ALG,
                    "backend_error_code": exc.error_code,
                    "message": exc.message,
                    "workspace": workspace.name,
                    "max_stream_file_bytes": cfg.MAX_STREAM_FILE_BYTES,
                    "stream_chunk_bytes": cfg.STREAM_CHUNK_BYTES,
                }
            )
            return EXIT_SUCCESS
        raise


def handle_inspect_key(args: argparse.Namespace, workspace: Path) -> int:
    operation = "inspect-key"
    key_path, pem_content = _read_workspace_text(args.key, workspace)
    try:
        payload = core.inspect_key_pem_strict(pem_content)
    except Exception as exc:
        raise _agent_error_from_core(operation, exc) from exc

    if payload["key_type"] == "private" and args.password_env is not None:
        password = _password_from_env(args.password_env, operation, required=True)
        private_key, kem_alg, loaded_key_type = core.load_key_pem(pem_content, password=password)
        if not private_key or not kem_alg or loaded_key_type != "private":
            raise AgentCommandError(
                "private_key_load_failed",
                "Could not load private key.",
                EXIT_CRYPTO_FAILURE,
                operation,
            )
        try:
            payload["public_key_fingerprint"] = core.get_private_key_public_fingerprint(private_key, kem_alg)
        except Exception as exc:
            raise _agent_error_from_core(operation, exc) from exc
        finally:
            del private_key

    payload["key"] = _relative_to_workspace(key_path, workspace)
    return _success(operation, **payload)


def handle_generate_keys(args: argparse.Namespace, workspace: Path) -> int:
    operation = "generate-keys"
    kem_component = _resolve_backend(operation)
    password = _password_from_env(args.password_env, operation, required=True)

    public_out = _resolve_output_path(args.public_out, workspace, args.overwrite)
    private_out = _resolve_output_path(args.private_out, workspace, args.overwrite)
    _require_separate_key_output(public_out, private_out, operation)

    with _suppress_library_output():
        public_key, private_key = core.generate_hybrid_keys(kem_component)
    if not public_key or not private_key:
        raise AgentCommandError("key_generation_failed", "Key generation failed.", EXIT_BACKEND_UNAVAILABLE, operation)

    public_key_fingerprint = core.get_public_key_fingerprint(public_key, cfg.HYBRID_KEM_ALG)
    public_pem = core.save_key_pem(public_key, cfg.HYBRID_KEM_ALG, "public")
    private_pem = core.save_key_pem(private_key, cfg.HYBRID_KEM_ALG, "private", password=password)
    del public_key
    del private_key

    if not public_pem or not private_pem:
        raise AgentCommandError("key_format_failed", "Could not format generated keys.", EXIT_CRYPTO_FAILURE, operation)

    public_path = _write_workspace_file(
        args.public_out, workspace, public_pem.encode("ascii"), args.overwrite, operation, protected_key=private_out
    )
    private_path = _write_workspace_file(
        args.private_out,
        workspace,
        private_pem.encode("ascii"),
        args.overwrite,
        operation,
        private_file=True,
        protected_key=public_path,
    )
    return _success(
        operation,
        kem=cfg.HYBRID_KEM_ALG,
        kem_component=kem_component,
        public_key=_relative_to_workspace(public_path, workspace),
        private_key=_relative_to_workspace(private_path, workspace),
        public_key_fingerprint=public_key_fingerprint,
        private_key_encrypted=True,
        private_key_kdf=cfg.PRIVATE_KEY_KDF_ALG,
    )


def _require_separate_key_output(output_path: Path, key_path: Path, operation: str) -> None:
    try:
        # Compare portable names before generation, when neither file may exist yet.
        same_file = (
            output_path == key_path
            or (
                operation == "generate-keys"
                and unicodedata.normalize("NFC", output_path.name).casefold()
                == unicodedata.normalize("NFC", key_path.name).casefold()
                and output_path.parent.samefile(key_path.parent)
            )
            or output_path.samefile(key_path)
        )
    except FileNotFoundError:
        same_file = False
    except OSError as exc:
        raise AgentCommandError(
            "invalid_path", "Could not inspect output path.", EXIT_INVALID_INPUT, operation
        ) from exc
    if same_file:
        message = (
            "Public and private output paths must differ."
            if operation == "generate-keys"
            else "Output must differ from the input key."
        )
        raise AgentCommandError("invalid_path", message, EXIT_INVALID_INPUT, operation)


def _key_maintenance_source(args: argparse.Namespace, workspace: Path, operation: str) -> tuple[Path, str]:
    private_path, private_pem = _read_workspace_text(args.private_key, workspace)
    output_path = _resolve_output_path(args.output, workspace, args.overwrite)
    _require_separate_key_output(output_path, private_path, operation)
    return private_path, private_pem


def _publish_key_result(
    args: argparse.Namespace,
    workspace: Path,
    operation: str,
    protected_keys: tuple[Path, ...],
    pem: str,
    *,
    private_file: bool,
) -> Path:
    encoded = pem.encode("ascii")

    def write_key(sink: BinaryIO) -> None:
        # A short write must never publish a truncated key.
        if sink.write(encoded) != len(encoded):
            raise OSError("Could not write the complete key.")

    output_path, _ = _write_workspace_stream(
        args.output,
        workspace,
        write_key,
        args.overwrite,
        operation,
        private_file=private_file,
        protected_keys=protected_keys,
    )
    return output_path


def handle_recover_public_key(args: argparse.Namespace, workspace: Path) -> int:
    operation = "recover-public-key"
    private_path, private_pem = _key_maintenance_source(args, workspace, operation)
    protected_keys: tuple[Path, ...] = (private_path,)
    comparison_fingerprint = None
    password = _key_password_from_env(args.password_env, operation)
    try:
        with _suppress_library_output():
            if args.compare_public_key is not None:
                comparison_path, comparison_pem = _read_workspace_text(args.compare_public_key, workspace)
                _require_separate_key_output(
                    _resolve_output_path(args.output, workspace, args.overwrite), comparison_path, operation
                )
                protected_keys += (comparison_path,)
                public_key, kem, key_type = core.load_key_pem(comparison_pem)
                if public_key is None or kem is None or key_type != "public":
                    raise AgentCommandError(
                        "invalid_key",
                        "Comparison file must contain a supported public key.",
                        EXIT_INVALID_INPUT,
                        operation,
                    )
                comparison_fingerprint = core.get_public_key_fingerprint(public_key, kem)
            public_pem, kem, fingerprint = core.recover_public_key_pem(private_pem, password)
    except _KEY_MAINTENANCE_ERRORS as exc:
        raise _agent_error_from_core(operation, exc) from exc
    finally:
        del password
        del private_pem
    output_path = _publish_key_result(args, workspace, operation, protected_keys, public_pem, private_file=False)
    return _success(
        operation,
        kem=kem,
        private_key=_relative_to_workspace(private_path, workspace),
        output=_relative_to_workspace(output_path, workspace),
        public_key_fingerprint=fingerprint,
        matches_supplied_public_key=(
            None if comparison_fingerprint is None else secrets.compare_digest(fingerprint, comparison_fingerprint)
        ),
    )


def handle_change_key_password(args: argparse.Namespace, workspace: Path) -> int:
    operation = "change-key-password"
    private_path, private_pem = _key_maintenance_source(args, workspace, operation)
    password = _key_password_from_env(args.password_env, operation)
    new_password = _key_password_from_env(args.new_password_env, operation)
    try:
        with _suppress_library_output():
            updated_pem, kem, fingerprint = core.rewrap_private_key_pem(private_pem, password, new_password)
    except _KEY_MAINTENANCE_ERRORS as exc:
        raise _agent_error_from_core(operation, exc) from exc
    finally:
        del password
        del new_password
        del private_pem
    output_path = _publish_key_result(args, workspace, operation, (private_path,), updated_pem, private_file=True)
    return _success(
        operation,
        kem=kem,
        private_key=_relative_to_workspace(private_path, workspace),
        output=_relative_to_workspace(output_path, workspace),
        public_key_fingerprint=fingerprint,
        private_key_encrypted=True,
        private_key_kdf=cfg.PRIVATE_KEY_KDF_ALG,
    )


def handle_encrypt(args: argparse.Namespace, workspace: Path) -> int:
    operation = "encrypt"
    with _open_workspace_stream(args.input, workspace, args.max_file_bytes) as (input_path, source):
        public_key_path, public_key_pem = _read_workspace_text(args.public_key, workspace)
        output_path = _resolve_output_path(args.output, workspace, args.overwrite)
        _require_separate_key_output(output_path, public_key_path, operation)
        public_key, kem_alg, key_type = core.load_key_pem(public_key_pem)
        if not public_key or not kem_alg or key_type != "public":
            raise AgentCommandError(
                "invalid_key", "Public key file is invalid or has the wrong key type.", EXIT_INVALID_INPUT, operation
            )
        if kem_alg != cfg.HYBRID_KEM_ALG:
            raise AgentCommandError(
                "legacy_public_key",
                "Generate a new ML-KEM-768+X25519-v2 public key for encryption.",
                EXIT_INVALID_INPUT,
                operation,
            )
        try:
            public_key_fingerprint = core.verify_recipient_fingerprint(
                public_key, kem_alg, args.expected_recipient_fingerprint
            )
        except (
            core.InvalidRecipientFingerprintError,
            core.RecipientFingerprintMismatchError,
            core.InvalidKeyFormatError,
            core.UnsupportedAlgorithmError,
        ) as exc:
            raise _agent_error_from_core(operation, exc) from exc
        _resolve_backend(operation)

        def write_encrypted(sink: BinaryIO, key: bytes = public_key) -> core.EncryptedFileMetadata:
            return streaming.encrypt_stream(source, sink, key, cfg.HYBRID_KEM_ALG, max_file_bytes=args.max_file_bytes)

        try:
            with _suppress_library_output():
                output_path, metadata = _write_workspace_stream(
                    args.output,
                    workspace,
                    write_encrypted,
                    args.overwrite,
                    operation,
                    protected_keys=(public_key_path,),
                )
        except _STREAM_ERRORS as exc:
            raise _agent_error_from_core(operation, exc) from exc
        finally:
            del write_encrypted
            del public_key
    return _success(
        operation,
        kem=metadata.kem_alg,
        input=_relative_to_workspace(input_path, workspace),
        public_key=_relative_to_workspace(public_key_path, workspace),
        public_key_fingerprint=public_key_fingerprint,
        output=_relative_to_workspace(output_path, workspace),
        bytes_written=metadata.total_bytes,
    )


def handle_inspect_file(args: argparse.Namespace, workspace: Path) -> int:
    operation = "inspect-file"
    with _open_workspace_stream(args.input, workspace, streaming.encrypted_size_limit(args.max_file_bytes)) as (
        input_path,
        source,
    ):
        try:
            metadata = streaming.inspect_stream(source, max_file_bytes=args.max_file_bytes)
        except _STREAM_ERRORS as exc:
            raise _agent_error_from_core(operation, exc) from exc
    return _success(
        operation,
        input=_relative_to_workspace(input_path, workspace),
        encrypted_format_version=metadata.version,
        kem=metadata.kem_alg,
        header_bytes=metadata.header_bytes,
        kem_ciphertext_bytes=metadata.kem_ciphertext_bytes,
        x25519_ciphertext_bytes=metadata.x25519_ciphertext_bytes,
        encrypted_payload_bytes=metadata.encrypted_payload_bytes,
        total_bytes=metadata.total_bytes,
    )


def _directory_source_path(path_text: str, workspace: Path) -> Path:
    relative = _reject_unsafe_path_text(path_text)
    candidate = workspace / relative
    try:
        if candidate.is_symlink():
            raise AgentCommandError("invalid_path", "Source directory must not be a symlink.", EXIT_INVALID_INPUT)
        resolved = candidate.resolve(strict=True)
        if not _is_relative_to(resolved, workspace):
            raise AgentCommandError("path_outside_workspace", "Directory escapes the workspace.", EXIT_PATH_VIOLATION)
        if not resolved.is_dir():
            raise AgentCommandError("invalid_path", "Input must be a directory.", EXIT_INVALID_INPUT)
        return resolved
    except (OSError, RuntimeError) as exc:
        raise AgentCommandError("invalid_path", "Could not open source directory.", EXIT_INVALID_INPUT) from exc


def _new_directory_output(path_text: str, workspace: Path) -> Path:
    relative = _reject_unsafe_path_text(path_text)
    try:
        parent = (workspace / relative).parent.resolve(strict=True)
        if not _is_relative_to(parent, workspace):
            raise AgentCommandError("path_outside_workspace", "Output escapes the workspace.", EXIT_PATH_VIOLATION)
        destination = parent / relative.name
        if os.path.lexists(destination):
            raise AgentCommandError("output_exists", "Restore requires a new, absent directory.", EXIT_INVALID_INPUT)
        return destination
    except (OSError, RuntimeError) as exc:
        raise AgentCommandError("invalid_path", "Could not inspect output directory.", EXIT_INVALID_INPUT) from exc


def _archive_error(operation: str, exc: Exception) -> AgentCommandError:
    if isinstance(exc, archives.ArchiveDurabilityError):
        return AgentCommandError(
            "output_durability_failed",
            "Restored directory was published but durability was not confirmed. Verify it before retrying.",
            EXIT_UNEXPECTED,
            operation,
        )
    if isinstance(exc, archives.ArchiveCancelledError):
        return AgentCommandError("cancelled", "Operation cancelled.", EXIT_CRYPTO_FAILURE, operation)
    if isinstance(exc, FileExistsError):
        return AgentCommandError(
            "output_exists", "Restore requires a new, absent directory.", EXIT_INVALID_INPUT, operation
        )
    return AgentCommandError(
        "invalid_archive" if operation == "restore-directory" else "invalid_directory",
        "Directory backup could not be processed safely. Check entry types, names, limits, and destination.",
        EXIT_INVALID_INPUT,
        operation,
    )


def handle_backup_directory(args: argparse.Namespace, workspace: Path) -> int:
    operation = "backup-directory"
    input_path = _directory_source_path(args.input, workspace)
    output_path = _resolve_output_path(args.output, workspace, args.overwrite)
    if _inside_directory(output_path, input_path):
        raise AgentCommandError(
            "invalid_path", "Backup output must be outside the source directory.", EXIT_INVALID_INPUT, operation
        )
    public_path, public_pem = _read_workspace_text(args.public_key, workspace)
    _require_separate_key_output(output_path, public_path, operation)
    public_key, kem, key_type = core.load_key_pem(public_pem)
    if public_key is None or kem != cfg.HYBRID_KEM_ALG or key_type != "public":
        raise AgentCommandError(
            "invalid_key", "A current hybrid public key is required.", EXIT_INVALID_INPUT, operation
        )
    try:
        fingerprint = core.verify_recipient_fingerprint(public_key, kem, args.expected_recipient_fingerprint)
        _resolve_backend(operation)
        with _suppress_library_output(), tempfile.TemporaryFile(mode="w+b") as archive:
            summary = archives.pack_directory(input_path, archive, max_archive_bytes=args.max_file_bytes)
            archive.seek(0)

            def encrypt(sink: BinaryIO) -> core.EncryptedFileMetadata:
                return streaming.encrypt_stream(archive, sink, public_key, kem, max_file_bytes=args.max_file_bytes)

            output_path, metadata = _write_workspace_stream(
                args.output,
                workspace,
                encrypt,
                args.overwrite,
                operation,
                protected_keys=(public_path,),
                excluded_directory=input_path,
            )
    except (archives.ArchiveError, OSError) as exc:
        raise _archive_error(operation, exc) from exc
    except _STREAM_ERRORS + (core.InvalidRecipientFingerprintError, core.RecipientFingerprintMismatchError) as exc:
        raise _agent_error_from_core(operation, exc) from exc
    return _success(
        operation,
        input=_relative_to_workspace(input_path, workspace),
        output=_relative_to_workspace(output_path, workspace),
        public_key=_relative_to_workspace(public_path, workspace),
        kem=metadata.kem_alg,
        public_key_fingerprint=fingerprint,
        archive_format="zip-stored",
        files=summary.files,
        directories=summary.directories,
        source_bytes=summary.bytes,
        bytes_written=metadata.total_bytes,
    )


def handle_restore_directory(args: argparse.Namespace, workspace: Path) -> int:
    operation = "restore-directory"
    output_path = _new_directory_output(args.output, workspace)
    with _open_workspace_stream(args.input, workspace, streaming.encrypted_size_limit(args.max_file_bytes)) as (
        input_path,
        source,
    ):
        private_path, private_key, kem = _load_required_private_key(
            args.private_key, args.password_env, workspace, operation
        )
        try:
            _resolve_decryption_backends(operation, kem)
            with _suppress_library_output(), tempfile.TemporaryFile(mode="w+b") as archive:
                metadata = streaming.decrypt_stream(
                    source, archive, private_key, expected_kem_alg=kem, max_file_bytes=args.max_file_bytes
                )
                archive.seek(0)
                # Nothing is extracted until the complete PQC container has authenticated.
                output_path = _new_directory_output(args.output, workspace)
                summary = archives.extract_archive(archive, output_path, max_archive_bytes=args.max_file_bytes)
        except (archives.ArchiveError, OSError) as exc:
            raise _archive_error(operation, exc) from exc
        except _STREAM_ERRORS as exc:
            raise _agent_error_from_core(operation, exc) from exc
        finally:
            del private_key
    return _success(
        operation,
        input=_relative_to_workspace(input_path, workspace),
        output=_relative_to_workspace(output_path, workspace),
        private_key=_relative_to_workspace(private_path, workspace),
        kem=metadata.kem_alg,
        archive_format="zip-stored",
        files=summary.files,
        directories=summary.directories,
        restored_bytes=summary.bytes,
    )


def _load_required_private_key(
    private_key_path_text: str,
    password_env: str,
    workspace: Path,
    operation: str,
    *,
    output_path: Optional[Path] = None,
) -> tuple[Path, bytes, str]:
    private_key_path, private_key_pem = _read_workspace_text(private_key_path_text, workspace)
    if output_path is not None:
        _require_separate_key_output(output_path, private_key_path, operation)
    try:
        key_info = core.inspect_key_pem_strict(private_key_pem)
    except Exception as exc:
        raise _agent_error_from_core(operation, exc) from exc

    if key_info["key_type"] != "private":
        raise AgentCommandError("invalid_key", "Private key is required.", EXIT_INVALID_INPUT, operation)

    password = _password_from_env(password_env, operation, required=True)
    private_key, kem_alg, loaded_key_type = core.load_key_pem(private_key_pem, password=password)
    if not private_key or not kem_alg or loaded_key_type != "private":
        raise AgentCommandError(
            "private_key_load_failed", "Could not load private key.", EXIT_CRYPTO_FAILURE, operation
        )
    return private_key_path, private_key, kem_alg


def handle_decrypt(args: argparse.Namespace, workspace: Path) -> int:
    operation = "decrypt"
    with _open_workspace_stream(args.input, workspace, streaming.encrypted_size_limit(args.max_file_bytes)) as (
        encrypted_path,
        source,
    ):
        if os.fstat(source.fileno()).st_size == 0:
            raise AgentCommandError("invalid_input", "Encrypted input file is empty.", EXIT_INVALID_INPUT, operation)
        output_path = _resolve_output_path(args.output, workspace, args.overwrite)
        private_key_path, private_key, kem_alg = _load_required_private_key(
            args.private_key,
            args.password_env,
            workspace,
            operation,
            output_path=output_path,
        )

        def write_decrypted(sink: BinaryIO, key: bytes = private_key) -> core.EncryptedFileMetadata:
            return streaming.decrypt_stream(
                source, sink, key, expected_kem_alg=kem_alg, max_file_bytes=args.max_file_bytes
            )

        try:
            _resolve_decryption_backends(operation, kem_alg)
            with _suppress_library_output():
                output_path, metadata = _write_workspace_stream(
                    args.output,
                    workspace,
                    write_decrypted,
                    args.overwrite,
                    operation,
                    private_file=True,
                    protected_keys=(private_key_path,),
                )
        except _STREAM_ERRORS as exc:
            raise _agent_error_from_core(operation, exc) from exc
        finally:
            del write_decrypted
            del private_key
    return _success(
        operation,
        kem=metadata.kem_alg,
        input=_relative_to_workspace(encrypted_path, workspace),
        private_key=_relative_to_workspace(private_key_path, workspace),
        output=_relative_to_workspace(output_path, workspace),
        bytes_written=metadata.encrypted_payload_bytes - cfg.AES_TAG_BYTES,
    )


def handle_verify_file(args: argparse.Namespace, workspace: Path) -> int:
    operation = "verify-file"
    with _open_workspace_stream(args.input, workspace, streaming.encrypted_size_limit(args.max_file_bytes)) as (
        encrypted_path,
        source,
    ):
        try:
            streaming.inspect_stream(source, max_file_bytes=args.max_file_bytes)
            source.seek(0)
        except _STREAM_ERRORS as exc:
            raise _agent_error_from_core(operation, exc) from exc
        private_key_path, private_key, kem_alg = _load_required_private_key(
            args.private_key,
            args.password_env,
            workspace,
            operation,
        )
        try:
            _resolve_decryption_backends(operation, kem_alg)
            with _suppress_library_output():
                metadata = streaming.verify_stream(
                    source, private_key, expected_kem_alg=kem_alg, max_file_bytes=args.max_file_bytes
                )
        except _STREAM_ERRORS as exc:
            raise _agent_error_from_core(operation, exc) from exc
        finally:
            del private_key
    return _success(
        operation,
        kem=metadata.kem_alg,
        input=_relative_to_workspace(encrypted_path, workspace),
        private_key=_relative_to_workspace(private_key_path, workspace),
        bytes_verified=metadata.encrypted_payload_bytes - cfg.AES_TAG_BYTES,
    )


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


def build_parser() -> argparse.ArgumentParser:
    parser = AgentArgumentParser(
        prog="quantum-encryptor-agent",
        description="Local JSON CLI for agentic Quantum Encryptor workflows.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    health = subparsers.add_parser("health", help="Report backend readiness.")
    health.add_argument("--json", action="store_true", help="Accepted for explicit agent JSON mode.")
    health.set_defaults(handler=handle_health)

    generate = subparsers.add_parser("generate-keys", help="Generate a PQC key pair.")
    generate.add_argument("--public-out", required=True)
    generate.add_argument("--private-out", required=True)
    _add_password_env_argument(generate)
    generate.add_argument("--overwrite", action="store_true")
    generate.set_defaults(handler=handle_generate_keys)

    encrypt = subparsers.add_parser("encrypt", help="Encrypt a workspace file.")
    encrypt.add_argument("--input", required=True)
    encrypt.add_argument("--public-key", required=True)
    encrypt.add_argument(
        "--expected-recipient-fingerprint",
        default=None,
        help="Require the public key to match this complete fingerprint from a separately trusted source.",
    )
    encrypt.add_argument("--output", required=True)
    encrypt.add_argument("--overwrite", action="store_true")
    _add_stream_limit_argument(encrypt)
    encrypt.set_defaults(handler=handle_encrypt)

    backup = subparsers.add_parser("backup-directory", help="Encrypt a directory tree as one authenticated backup.")
    backup.add_argument("--input", required=True, help="Directory of regular files and subdirectories.")
    backup.add_argument("--public-key", required=True)
    backup.add_argument("--output", required=True, help="Encrypted backup path outside the source directory.")
    backup.add_argument("--expected-recipient-fingerprint", default=None)
    backup.add_argument("--overwrite", action="store_true")
    _add_stream_limit_argument(backup)
    backup.set_defaults(handler=handle_backup_directory)

    restore = subparsers.add_parser("restore-directory", help="Authenticate and restore a backup to a new directory.")
    restore.add_argument("--input", required=True)
    restore.add_argument("--private-key", required=True)
    restore.add_argument("--output", required=True, help="New directory; existing destinations are never replaced.")
    _add_password_env_argument(restore)
    _add_stream_limit_argument(restore)
    restore.set_defaults(handler=handle_restore_directory)

    inspect_file = subparsers.add_parser("inspect-file", help="Inspect an encrypted workspace file.")
    inspect_file.add_argument("--input", required=True)
    _add_stream_limit_argument(inspect_file)
    inspect_file.set_defaults(handler=handle_inspect_file)

    decrypt = subparsers.add_parser("decrypt", help="Decrypt a workspace file.")
    decrypt.add_argument("--input", required=True)
    decrypt.add_argument("--private-key", required=True)
    decrypt.add_argument("--output", required=True)
    _add_password_env_argument(decrypt)
    decrypt.add_argument("--overwrite", action="store_true")
    _add_stream_limit_argument(decrypt)
    decrypt.set_defaults(handler=handle_decrypt)

    verify_file = subparsers.add_parser("verify-file", help="Authenticate an encrypted workspace file without output.")
    verify_file.add_argument("--input", required=True)
    verify_file.add_argument("--private-key", required=True)
    _add_password_env_argument(verify_file)
    _add_stream_limit_argument(verify_file)
    verify_file.set_defaults(handler=handle_verify_file)

    inspect_key = subparsers.add_parser("inspect-key", help="Inspect a PQC PEM key.")
    inspect_key.add_argument("--key", required=True)
    inspect_key.add_argument(
        "--password-env",
        help="Optional environment variable used to unlock a private key and derive its public fingerprint.",
    )
    inspect_key.set_defaults(handler=handle_inspect_key)

    recover = subparsers.add_parser("recover-public-key", help="Recover a public key from its encrypted private key.")
    recover.add_argument("--private-key", required=True)
    recover.add_argument("--output", required=True, help="Separate output path for the recovered public key.")
    recover.add_argument("--compare-public-key", help="Optionally report whether this public key matches.")
    _add_password_env_argument(recover)
    recover.add_argument("--overwrite", action="store_true")
    recover.set_defaults(handler=handle_recover_public_key)

    change_password = subparsers.add_parser("change-key-password", help="Re-encrypt a private key with a new password.")
    change_password.add_argument("--private-key", required=True)
    change_password.add_argument("--output", required=True, help="Separate output path for the updated private key.")
    _add_password_env_argument(change_password)
    change_password.add_argument(
        "--new-password-env", required=True, help="Environment variable containing the new password."
    )
    change_password.add_argument("--overwrite", action="store_true")
    change_password.set_defaults(handler=handle_change_key_password)

    return parser


def run(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    workspace = _workspace_root()
    args: Optional[argparse.Namespace] = None
    try:
        args = parser.parse_args(argv)
        handler: Callable[[argparse.Namespace, Path], int] = args.handler
        return handler(args, workspace)
    except AgentCommandError as exc:
        operation = exc.operation
        if operation == "parse" and args is not None and getattr(args, "command", None):
            operation = args.command
        _failure(operation, exc.error_code, exc.message)
        return exc.exit_code
    except KeyboardInterrupt:
        operation = args.command if args is not None else "parse"
        _failure(operation, "cancelled", "Operation cancelled.")
        return EXIT_CRYPTO_FAILURE
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else EXIT_UNEXPECTED
    except Exception:
        _failure("unknown", "unexpected_error", "Unexpected error while running agent command.")
        return EXIT_UNEXPECTED


def main() -> None:
    sys.exit(run())


if __name__ == "__main__":
    main()
