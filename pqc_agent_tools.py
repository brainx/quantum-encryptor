# pqc_agent_tools.py
import argparse
import contextlib
import io
import os
import secrets
import stat
import sys
import tempfile
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, Callable, Iterator, Optional, Sequence, TypeVar

from crypto_config import cfg
import crypto_core as core
import crypto_stream as streaming
import crypto_archive as archives
import pqc_agent_cli as cli
from pqc_agent_cli import (
    EXIT_UNEXPECTED,
    EXIT_INVALID_INPUT,
    EXIT_BACKEND_UNAVAILABLE,
    EXIT_CRYPTO_FAILURE,
    EXIT_PATH_VIOLATION,
    AgentArgumentParser,
    AgentCommandError,
    agent_error_from_core as _agent_error_from_core,
    failure as _failure,
    success as _success,
)

DEFAULT_PASSWORD_ENV = cli.DEFAULT_PASSWORD_ENV
EXIT_SUCCESS = cli.EXIT_SUCCESS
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


@contextlib.contextmanager
def _suppress_library_output():
    """Keep stdout JSON-only even when native wrappers log during import/use."""
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        yield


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
    fields: dict[str, Any] = {
        "kem": cfg.HYBRID_KEM_ALG,
        "workspace": workspace.name,
        "max_stream_file_bytes": cfg.MAX_STREAM_FILE_BYTES,
        "stream_chunk_bytes": cfg.STREAM_CHUNK_BYTES,
        "max_recipients": cfg.MAX_RECIPIENTS,
        "multi_recipient_format_version": cfg.MULTI_FORMAT_VERSION,
    }
    try:
        kem_component = _resolve_backend(operation)
    except AgentCommandError as exc:
        if exc.error_code != "backend_unavailable":
            raise
        return _success(
            operation,
            backend_available=False,
            kem_component=cfg.KEM_ALG,
            backend_error_code=exc.error_code,
            message=exc.message,
            **fields,
        )
    return _success(operation, backend_available=True, kem_component=kem_component, **fields)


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


@dataclass(frozen=True)
class _Recipient:
    path: Path
    key: bytes
    fingerprint: str


def _load_recipients(
    args: argparse.Namespace, workspace: Path, output_path: Path, operation: str
) -> tuple[_Recipient, ...]:
    paths = args.public_key
    expected = args.expected_recipient_fingerprint
    if not 1 <= len(paths) <= cfg.MAX_RECIPIENTS:
        raise AgentCommandError(
            "invalid_recipient_count",
            f"Provide between 1 and {cfg.MAX_RECIPIENTS} public keys.",
            EXIT_INVALID_INPUT,
            operation,
        )
    if expected is not None and len(expected) != len(paths):
        raise AgentCommandError(
            "invalid_recipient_fingerprint",
            "Provide one expected fingerprint per public key in the same order, or omit all fingerprints.",
            EXIT_INVALID_INPUT,
            operation,
        )

    recipients: list[_Recipient] = []
    for index, name in enumerate(paths):
        path, pem = _read_workspace_text(name, workspace)
        _require_separate_key_output(output_path, path, operation)
        with _suppress_library_output():
            public_key, kem, key_type = core.load_key_pem(pem)
        if not public_key or not kem or key_type != "public":
            raise AgentCommandError(
                "invalid_key", "Public key file is invalid or has the wrong key type.", EXIT_INVALID_INPUT, operation
            )
        if kem != cfg.HYBRID_KEM_ALG:
            raise AgentCommandError(
                "legacy_public_key" if operation == "encrypt" else "invalid_key",
                "Generate a new ML-KEM-768+X25519-v2 public key for encryption.",
                EXIT_INVALID_INPUT,
                operation,
            )
        try:
            fingerprint = core.verify_recipient_fingerprint(
                public_key, kem, expected[index] if expected is not None else None
            )
        except (
            core.InvalidRecipientFingerprintError,
            core.RecipientFingerprintMismatchError,
            core.InvalidKeyFormatError,
            core.UnsupportedAlgorithmError,
        ) as exc:
            raise _agent_error_from_core(operation, exc) from exc
        if any(recipient.fingerprint == fingerprint for recipient in recipients):
            raise AgentCommandError(
                "duplicate_recipient", "Each recipient must have a distinct public key.", EXIT_INVALID_INPUT, operation
            )
        recipients.append(_Recipient(path, public_key, fingerprint))
    return tuple(recipients)


def _encrypt_to_workspace(
    args: argparse.Namespace,
    workspace: Path,
    source: BinaryIO,
    recipients: tuple[_Recipient, ...],
    operation: str,
    *,
    excluded_directory: Path | None = None,
) -> tuple[Path, core.EncryptedFileMetadata]:
    keys = tuple(recipient.key for recipient in recipients)

    def encrypt(sink: BinaryIO) -> core.EncryptedFileMetadata:
        metadata = streaming.encrypt_stream(
            source, sink, keys[0] if len(keys) == 1 else keys, cfg.HYBRID_KEM_ALG, max_file_bytes=args.max_file_bytes
        )
        if len(keys) > 1 and (metadata.version != cfg.MULTI_FORMAT_VERSION or metadata.recipient_count != len(keys)):
            raise core.CryptoCoreError("The encrypted output does not cover the requested recipients.")
        return metadata

    try:
        with _suppress_library_output():
            return _write_workspace_stream(
                args.output,
                workspace,
                encrypt,
                args.overwrite,
                operation,
                protected_keys=tuple(recipient.path for recipient in recipients),
                excluded_directory=excluded_directory,
            )
    except _STREAM_ERRORS as exc:
        raise _agent_error_from_core(operation, exc) from exc


def _recipient_fields(recipients: tuple[_Recipient, ...], workspace: Path) -> dict[str, Any]:
    paths = [_relative_to_workspace(recipient.path, workspace) for recipient in recipients]
    if len(recipients) == 1:
        return {"public_key": paths[0], "public_key_fingerprint": recipients[0].fingerprint}
    return {"public_keys": paths, "public_key_fingerprints": [recipient.fingerprint for recipient in recipients]}


def _multi_fields(metadata: core.EncryptedFileMetadata) -> dict[str, int]:
    if metadata.version == cfg.MULTI_FORMAT_VERSION:
        return {"format_version": metadata.version, "recipient_count": metadata.recipient_count}
    return {}


def handle_encrypt(args: argparse.Namespace, workspace: Path) -> int:
    operation = "encrypt"
    with _open_workspace_stream(args.input, workspace, args.max_file_bytes) as (input_path, source):
        output_path = _resolve_output_path(args.output, workspace, args.overwrite)
        recipients = _load_recipients(args, workspace, output_path, operation)
        _resolve_backend(operation)
        output_path, metadata = _encrypt_to_workspace(args, workspace, source, recipients, operation)
    return _success(
        operation,
        kem=metadata.kem_alg,
        input=_relative_to_workspace(input_path, workspace),
        output=_relative_to_workspace(output_path, workspace),
        bytes_written=metadata.total_bytes,
        **_recipient_fields(recipients, workspace),
        **_multi_fields(metadata),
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
        **_multi_fields(metadata),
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
    recipients = _load_recipients(args, workspace, output_path, operation)
    _resolve_backend(operation)
    try:
        with _suppress_library_output(), tempfile.TemporaryFile(mode="w+b") as archive:
            summary = archives.pack_directory(input_path, archive, max_archive_bytes=args.max_file_bytes)
            archive.seek(0)
            output_path, metadata = _encrypt_to_workspace(
                args, workspace, archive, recipients, operation, excluded_directory=input_path
            )
    except (archives.ArchiveError, OSError) as exc:
        raise _archive_error(operation, exc) from exc
    return _success(
        operation,
        input=_relative_to_workspace(input_path, workspace),
        output=_relative_to_workspace(output_path, workspace),
        kem=metadata.kem_alg,
        archive_format="zip-stored",
        files=summary.files,
        directories=summary.directories,
        source_bytes=summary.bytes,
        bytes_written=metadata.total_bytes,
        **_recipient_fields(recipients, workspace),
        **_multi_fields(metadata),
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
        **_multi_fields(metadata),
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
        **_multi_fields(metadata),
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
        **_multi_fields(metadata),
    )


def build_parser() -> AgentArgumentParser:
    return cli.build_parser(
        {
            "health": handle_health,
            "generate-keys": handle_generate_keys,
            "encrypt": handle_encrypt,
            "backup-directory": handle_backup_directory,
            "restore-directory": handle_restore_directory,
            "inspect-file": handle_inspect_file,
            "decrypt": handle_decrypt,
            "verify-file": handle_verify_file,
            "inspect-key": handle_inspect_key,
            "recover-public-key": handle_recover_public_key,
            "change-key-password": handle_change_key_password,
        }
    )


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
