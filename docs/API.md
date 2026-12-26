# API Documentation

This document provides API notes for the core cryptographic functions in the Quantum Encryptor application.

## crypto_core Module

The `crypto_core` module provides the main cryptographic operations used by the application.

## Agent CLI

The `pqc_agent_tools` module exposes local JSON commands for automation agents. It does not start a network service and it does not print raw file bytes, plaintext, passwords, private keys, or absolute local paths.

```bash
mkdir -p keys data

python -m pqc_agent_tools health --json
export PQC_PRIVATE_KEY_PASSWORD='<strong-private-key-password>'
python -m pqc_agent_tools generate-keys --public-out keys/public.pem --private-out keys/private.pem
python -m pqc_agent_tools inspect-key --key keys/public.pem
python -m pqc_agent_tools inspect-key --key keys/private.pem
python -m pqc_agent_tools inspect-key --key keys/private.pem --password-env PQC_PRIVATE_KEY_PASSWORD
python -m pqc_agent_tools encrypt --input data/plain.txt --public-key keys/public.pem --output data/plain.pqc
python -m pqc_agent_tools inspect-file --input data/plain.pqc
python -m pqc_agent_tools verify-file --input data/plain.pqc --private-key keys/private.pem
python -m pqc_agent_tools decrypt --input data/plain.pqc --private-key keys/private.pem --output data/plain.out.txt
python -m pqc_agent_tools recover-public-key --private-key keys/private.pem --output keys/recovered.pem
export PQC_NEW_PRIVATE_KEY_PASSWORD='<different-strong-private-key-password>'
python -m pqc_agent_tools change-key-password --private-key keys/private.pem --output keys/updated-private.pem --new-password-env PQC_NEW_PRIVATE_KEY_PASSWORD
```

The installed console script is:

```bash
quantum-encryptor-agent health --json
```

Agent commands must use workspace-relative paths. Absolute paths, `..` traversal, and symlink escapes are rejected. Existing output files require `--overwrite`. An output that aliases any input key (including `--compare-public-key`) is rejected even with that flag. Generated key paths in the same directory must also differ after Unicode NFC normalization and case folding. Private-key and decrypted plaintext outputs are written with owner-only permissions on POSIX systems.

`recover-public-key` and `change-key-password` authenticate the encrypted input using the environment variable named by `--password-env` (default `PQC_PRIVATE_KEY_PASSWORD`). They require `--output` to differ from the input key, even with `--overwrite`, and publish using the staged atomic workspace writer. Neither command requires native liboqs. Successful JSON includes the preserved `kem`, canonical `public_key_fingerprint`, and workspace-relative paths; PEM contents and passwords are never printed. Recovery optionally accepts `--compare-public-key PATH` and returns `matches_supplied_public_key` as `true`, `false`, or `null` when no comparison was requested. A mismatch is informational and does not suppress the recovered output. Password changes require `--new-password-env NAME`; the new password must differ and meet the creation policy, while an authenticated legacy password need not meet today's strength policy. Old key copies are not revoked.

File commands use the `crypto_stream` module with 1 MiB payload blocks and a default 1 GiB plaintext limit. `--max-file-bytes BYTES` can lower that limit on `encrypt`, `decrypt`, `inspect-file`, and `verify-file`. The bytes-based `crypto_core` functions and standard web routes keep their 100 MiB limit. Streaming and in-memory operations share the same [container formats](#encrypted-file-formats).

`crypto_stream.encrypt_stream`, `decrypt_stream`, `inspect_stream`, and `verify_stream` operate on binary file objects and return `EncryptedFileMetadata`. `max_file_bytes` bounds plaintext plus separately bounded container overhead. Progress reports identify the phase and byte counts; an optional cancellation callback is checked between chunks. Callers must keep encryption and decryption sinks private and publish them only after successful return. Decryption owns a private ciphertext snapshot, authenticates it in a discard pass, and then decrypts the same snapshot into the caller's staged sink before final authentication. Verification never writes plaintext to an output sink. Temporary storage and Python-managed memory do not provide secure-erasure guarantees.

Private-key generation, decryption, and verification read passwords from an environment variable. The default variable is `PQC_PRIVATE_KEY_PASSWORD`; override it with `--password-env NAME`. `inspect-key` does not unlock an encrypted private key by default. Supplying `--password-env NAME` explicitly requests an authenticated unlock and adds the corresponding `public_key_fingerprint` only when the password and private-key structure validate.

### Encrypting for multiple recipients

Before repeating `--public-key`, check `python -m pqc_agent_tools health --json` for `backend_available: true`, `multi_recipient_format_version: 5` and a sufficient `max_recipients` (currently 16). **Older CLI versions silently use only the last repeated key.** Recipients also need a v5 reader.

Both `encrypt` and `backup-directory` accept 1–16 distinct current-suite keys. Supply one complete `--expected-recipient-fingerprint` per key in the same order, or omit all expectations. For this example, obtain both fingerprints independently from the key owners and set the corresponding shell variables first.

```bash
python -m pqc_agent_tools encrypt --input data/plain.txt --output data/shared.pqc \
  --public-key keys/alice.pem --public-key keys/bob.pem \
  --expected-recipient-fingerprint "$ALICE_FINGERPRINT" \
  --expected-recipient-fingerprint "$BOB_FINGERPRINT"
```

One key produces v4 and the usual `public_key` and `public_key_fingerprint` fields. Multiple keys produce v5 and ordered `public_keys` and `public_key_fingerprints` arrays. Confirm `format_version: 5` and the requested `recipient_count` before sharing. Invalid or mismatched expectations return `invalid_recipient_fingerprint` or `recipient_fingerprint_mismatch` and leave existing outputs untouched.

Each recipient can independently use their own private key and password with the usual `verify-file`, `decrypt` or `restore-directory` command. Include your own public key if you need access. These commands and `inspect-file` include `recipient_count` for v5. Inspection alone cannot authenticate that count.

## Local Web API

The custom web UI is served by `api_app.py` at exactly `http://127.0.0.1:<PORT>` (`http://127.0.0.1:4000` by default). `PORT` determines the sole trusted UI/API authority: `localhost`, IPv6 and other loopback addresses, and sibling ports are not aliases. Setting `QUANTUM_ENCRYPTOR_ENABLE_VITE_DEV=1` on both the API and Vite processes adds only `http://127.0.0.1:4001` for Vite development and its `/api` proxy; every other value leaves that exception disabled.

`GET /api/health` sets the per-process local API token as an `HttpOnly`, `SameSite=Strict` cookie only when the direct `Host` is an allowed authority and, if an `Origin` header is present, it exactly matches that Host. The token is never disclosed in API response bodies, and forwarding headers are not trusted. For a state-changing `/api/*` request, cookie authentication requires an allowed, exactly parsed `Origin` equal to the direct allowed `Host`. Clients without an `Origin` header must present the token in `X-Quantum-Encryptor-Token` (for programmatic clients configured with `QUANTUM_ENCRYPTOR_API_TOKEN`); if that header is present but invalid, the request is rejected rather than falling back to the cookie. Requests without a valid token are rejected before route handlers parse uploaded files or form data. All responses include a restrictive `Content-Security-Policy` (including `frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`. The app HTML document uses `Referrer-Policy: same-origin` so browser form downloads carry the exact Origin required for authorization; cross-origin referrers remain suppressed.

### Health capability contract

`GET /api/health` includes additive, operation-specific readiness information. New clients should use these capabilities to decide whether to enable each workflow:

```
{
  "capabilities": {
    "inspect": { "available": true, "reason": "" },
    "generate": { "available": true, "reason": "" },
    "encrypt": { "available": true, "reason": "" },
    "decrypt": { "available": true, "reason": "" }
  }
}
```

`backendReady` and `backendMessage` remain in the response for compatibility, while new clients use operation-specific capabilities. A capability `reason` is a safe user-facing summary of an unavailable operation; it is not a raw backend exception.

`supportsRecipientFingerprint: true` advertises server enforcement of optional expected-recipient fingerprints on single-file encryption and encrypt-mode job starts. Clients offering this check must fetch current health and require this flag before submitting an expectation, including after an authentication refresh before retrying. Older servers may ignore unknown form fields; a stale UI capability is insufficient. The web client rejects unsupported protected requests with `recipient_fingerprint_unsupported`.

Multi-recipient requests additionally require `multiRecipientFormatVersion: 5` and an integer `maxRecipients` at least as large as the selected group. The web client caps groups at 16 and rejects unsupported groups with `multi_recipient_unsupported`. Never silently reduce a group to one key.

### Response caching and generated-key custody

Every HTTP response under `/api/*` carries `Cache-Control: no-store` and `Pragma: no-cache`, including JSON successes and errors, authorization or body-limit middleware rejections, unmatched API routes, framework-generated 500 responses, and file downloads. The policy is applied centrally so new API handlers inherit it; static UI responses outside `/api/*` keep their own cache behavior. These directives reduce retention by conforming HTTP caches but do not securely erase browser or process memory.

Key generation returns the public and encrypted private PEM directly in one response. The server does not retain a temporary downloadable key pair or provide a recovery endpoint; save both values immediately because explicit clearing removes the app's references and browser lifecycle transitions may lose the tab state. Browser history may also preserve and later restore a suspended document's state.

### Large-file jobs

Health additionally advertises `largeFiles: {available, maxPlaintextBytes, maxEncryptedBytes, resultTtlSeconds}`. Operation-specific crypto capabilities still apply. Plaintext is capped at 1 GiB, container overhead is separately bounded, and the job deadline is 900 seconds from reservation.

All job routes require the existing local authentication and origin checks. IDs are resource identifiers, not bearer credentials. Every route below uses `POST`, except raw upload, which uses `PUT`.

| Route | Request | Response |
| --- | --- | --- |
| `/api/jobs` | Multipart `mode` (`encrypt`, `decrypt`, `verify`), `filename`, decimal `size` | `{ok: true, job}` reservation |
| `/api/jobs/{id}/upload` | Raw `application/octet-stream`, exactly the reserved size | `{ok: true, job}` |
| `/api/jobs/{id}/start` | Multipart `key` and `password` for private-key operations, or [encryption fields](#expected-recipient-encryption) | `{ok: true, job}` |
| `/api/jobs/{id}/status` | Empty body | `{ok: true, job}` |
| `/api/jobs/{id}/cancel` | Empty body | `{ok: true, job}`; active work may remain `cancelling` |
| `/api/jobs/{id}/abandon` | Empty body | `{ok: true}` acknowledges disposal. The job becomes unavailable immediately. Files close after active work or an existing download finishes. |
| `/api/jobs/{id}/clear` | Empty body | `{ok: true}` after cleanup; `409` while work/download owns files |
| `/api/jobs/{id}/download` | Browser form POST with matching allowed Origin and HttpOnly session cookie | Streaming attachment; header-token-only clients are rejected |

Snapshots contain `id`, `mode`, `state`, `phase`, `processedBytes`, `totalBytes`, and ISO `expiresAt`. States are `awaiting_upload`, `uploading`, `ready`, `running`, `cancelling`, `complete`, `failed`, and `cancelled`. Only complete jobs expose `result: {filename, bytes}` or the existing verification report under `verification`; failures expose a safe `error: {code, message}`. Phase counters can reset between authentication and decryption passes. No password, key, payload, or temporary path appears in status.

The service reserves one worker slot and checks temporary disk capacity before receiving file bytes. A completed job releases the worker but retains its result until clear/expiry. A second reservation returns `429 server_busy` with `Retry-After: 1`. Unknown, expired, abandoned, or cleared IDs return `410 job_expired` for status and work requests. Clear and abandon are idempotent for unknown IDs. Do not automatically replay reservation, upload, or start after an uncertain response. Retain a known ID and poll status; abandoned jobs expire automatically.

The browser offers opt-in refresh recovery using these existing routes. Recovery is off by default. Leaving the workflow without a saved recovery ID sends a best-effort abandon request for a known job. If the browser loses the reservation response or cannot deliver cleanup, normal expiry still applies. When enabled, a versioned `sessionStorage` key holds only the validated 32-character lowercase hexadecimal job ID, saved after reservation. No filename, mode, expiry, key, password, fingerprint, or result is stored. A failed storage write leaves default cleanup enabled. Recovery renews the existing local session through health and reads authenticated status for that exact ID before displaying recovered results or enabling their download. The status response, not browser storage, determines mode, progress, result availability, and expiry. Storage is not an authorization boundary: copied tabs can control the same job through the existing cookie and Origin checks.

Recovery does not resume interrupted uploads or replay reservation/start requests. A known ID with an uncertain start response is resolved through status; an unstarted job requires explicit cleanup and a new operation. Transient status failures retain the recovery reference for retry, while confirmed clearing or `410 job_expired` removes it and resets the opt-in for the next job. Only read-only status retries once after renewing the health cookie on `403 missing_api_token`; other authorization failures are not retried. Polling, recovery, and downloads do not renew the fixed deadline. Closing a tab can lose the reference, browser session restoration can restore it, and restarting the service makes previous IDs unavailable.

Cancellation is cooperative. File handles and worker admission remain owned until actual I/O/native work finishes. Downloads retain ownership through the final response send, so cancellation/expiry closes their files only after readers stop. Shutdown cancels work, waits for ownership to settle, and closes private temporary files. Storage is process-local and not restart-resumable; deletion and reference clearing do not guarantee secure erasure.

### Public-key fingerprint contract

Fingerprints are calculated only from canonically validated public-key bytes. The SHA3-256 preimage is the following exact byte sequence, where both lengths are unsigned big-endian integers:

```
b"QuantumEncryptor-PublicKey-Fingerprint-v1\x00"
|| uint16_be(len(algorithm_ascii))
|| algorithm_ascii
|| uint32_be(len(canonical_public_key))
|| canonical_public_key
```

The external representation is `QE1-SHA3-256:<64 lowercase hexadecimal characters>`. The exact ASCII algorithm label is covered, so relabeling the same bytes produces a different fingerprint. `QE1` versions this fingerprint construction independently; it does not change the encrypted-file format, PEM headers, or either existing format-version field.

`POST /api/keys/inspect` returns `keyInfo.public_key_fingerprint` for a validated public PEM and includes the same value under the display label `Public Key Fingerprint`. Metadata-only encrypted private-key inspection omits the field. `POST /api/keys/generate` returns the new pair's fingerprint as `publicKeyFingerprint`. The web UI shows the complete value in Generate, validated public-key inspection, and the compatible-recipient review before encryption.

The agent `generate-keys` and public `inspect-key` results use the JSON field `public_key_fingerprint`. For an encrypted private key, `inspect-key` omits it unless `--password-env NAME` is explicitly supplied; only a successful AES-GCM password authentication followed by canonical private-key validation permits derivation of the corresponding public key and fingerprint. No fingerprint is stored in or trusted from visible encrypted private-key metadata.

Compare the complete fingerprint over an independently authenticated channel separate from key delivery. Equality identifies the same validated algorithm label and canonical public bytes, but it is not a certificate, signature, trust chain, proof of identity, proof of private-key control, or protection against a channel that substitutes both the key and comparison value.

### Expected-recipient encryption

`POST /api/files/encrypt` accepts a multipart `file` and optional `output_filename`. Encrypt-mode `POST /api/jobs/{id}/start` uses the previously uploaded file. Choose one of these key layouts for either request.

| Recipients | PEM file fields | `expected_recipient_fingerprint` text fields |
| --- | --- | --- |
| 1 (v4) | One `public_key` for a file or one `key` for a job | Zero or one |
| 2–16 (v5) | Repeat `recipient_key` once per distinct public key | Required once per key, in matching order |

Send all keys first, then all fingerprints. The combined PEM budget is 128 KiB. Mixed layouts, repeated recipients and legacy keys are rejected. Each fingerprint must be complete and canonical. Missing required values, extra values, malformed text or file parts in place of text fail with `400 invalid_recipient_fingerprint`. Decrypt and verify jobs reject recipient fields.

The service recomputes every expected fingerprint from the key used for encryption. A mismatch returns `400 recipient_fingerprint_mismatch` for a file or fails the job with `error.code: recipient_fingerprint_mismatch`. No encrypted output is published. For groups, the browser sends the inspected fingerprint when an optional comparison field is blank. This binds the submitted key to the selection but cannot establish its owner's identity. Compare each value independently. Batch encryption uses the same captured selection for every file.

For v5, `POST /api/files/inspect` includes the unauthenticated `metadata.recipientCount`. Successful `POST /api/files/verify` responses and large-file verification reports include an authenticated `recipientCount`. The reported `publicKeyFingerprint` identifies only the key used to verify.

### Batch verification reports

The browser's **Batch verify** workflow sends one existing `POST /api/files/verify` request per file, sequentially, after checking `supportsFileVerification` and decryption readiness. It limits selection to 25 files and the advertised aggregate encrypted-file size. Server authentication, size bounds, worker admission, and verification remain authoritative; there is no new batch endpoint or automatic retry.

After the batch settles, an explicit download exports `verification-report.json` with `schemaVersion: 1`, `reportType: "batch-file-verification"`, an unsigned-report notice, `totals` (`files`, `authenticated`, `failed`, `cancelled`), and ordered `files`. Each entry contains `index`, `filename`, `encryptedBytes`, and `status`. Only authenticated entries contain `verification` with `kem`, `formatVersion`, `bytesVerified`, `publicKeyFingerprint` and, for v5, `recipientCount`. Failures include a safe `error`. The report includes no PEM, password, or plaintext and does not establish sender identity or authenticate later changes to a file.

### Agent JSON Contract

The macOS/Linux directory commands extend the same JSON-only CLI contract:

- `backup-directory --input DIR --public-key PEM --output FILE.pqc` creates an encrypted directory archive. It accepts the same [recipient options](#encrypting-for-multiple-recipients) as `encrypt`, plus `--max-file-bytes` and `--overwrite`. Output must be outside the input tree. Success includes `files`, `directories`, `source_bytes`, `bytes_written`, `archive_format: "zip-stored"`, recipient fingerprints, algorithm, and workspace-relative paths.
- `restore-directory --input FILE.pqc --private-key PEM --output NEW_DIR` authenticates and validates before publishing a new directory. It accepts `--password-env` and `--max-file-bytes`; it has no overwrite option. Success includes `files`, `directories`, `restored_bytes`, archive format, algorithm, and workspace-relative paths. No plaintext, file-name inventory, PEM, or password is printed.

The limit covers the complete plaintext ZIP, including directory metadata. The strict profile rejects compressed/encrypted ZIP members, ZIP64, comments, extra fields, data descriptors, links, ambiguous names, collisions, and path traversal. Central-directory allocation is bounded to 4 MiB before the ZIP reader is constructed. The profile is an application backup format, not a general ZIP extraction service. Wrong keys or corrupted containers report authentication failure before extraction. `output_exists` never authorizes replacement. `output_durability_failed` means the restore was published but an interruption or sync failure prevented confirmation of durability. Inspect the destination before retrying.

Successful command output:

```json
{
  "ok": true,
  "operation": "encrypt",
  "format_version": 4,
  "kem": "ML-KEM-768+X25519-v2",
  "output": "data/plain.pqc"
}
```

Failure output:

```json
{
  "ok": false,
  "operation": "decrypt",
  "error_code": "decryption_failed",
  "message": "Decryption failed. Check private key, password, and ciphertext integrity."
}
```

Exit codes:

- `0`: success
- `1`: unexpected error
- `2`: invalid input
- `3`: backend unavailable
- `4`: cryptographic or authentication failure
- `5`: workspace path boundary violation

### Key Generation

New application keys are composite payloads with fixed-width X25519 material followed by ML-KEM material. The component key pairs are generated independently.

```python
def generate_hybrid_keys(kem_alg: str = cfg.KEM_ALG) -> Tuple[Optional[bytes], Optional[bytes]]:
    """Generate independent X25519 and ML-KEM key pairs and return composite key payloads."""
```

`generate_oqs_keys` remains the low-level ML-KEM component generator used by `generate_hybrid_keys` and legacy compatibility code.

```python
def generate_oqs_keys(kem_alg: str = cfg.KEM_ALG) -> Tuple[Optional[bytes], Optional[bytes]]:
    """
    Generates raw PQC public/private key pair bytes using OQS.
    
    Args:
        kem_alg: The KEM algorithm to use, defaults to the one specified in config.
        
    Returns:
        Tuple containing (public_key, secret_key) as raw bytes, or (None, None) on error.
    """
```

The backend is loaded lazily. If native `liboqs` is unavailable, this returns `(None, None)` instead of terminating the process.

### Backend Availability

```python
def resolve_kem_algorithm(kem_alg: Optional[str] = None) -> str:
    """
    Validates the requested KEM and resolves it to an enabled OQS backend mechanism.
    """
```

The core defines typed exceptions for backend, unsupported-algorithm, key-policy, KDF, size-limit, authentication, and file-format failures. Public UI-facing helpers still return `None` on many failures for UI compatibility, while the UI converts those failures into safe user-facing messages.

```python
class CryptoCoreError(RuntimeError): ...
class CryptoDependencyError(CryptoCoreError): ...
class UnsupportedAlgorithmError(ValueError): ...
class FileFormatError(ValueError): ...
class PasswordRequiredError(CryptoCoreError): ...
class WeakPasswordError(ValueError): ...
class UnencryptedPrivateKeyError(ValueError): ...
class UnsupportedKDFError(ValueError): ...
class AuthenticationFailedError(CryptoCoreError): ...
class SizeLimitError(ValueError): ...
class InvalidKeyFormatError(ValueError): ...
```

```python
def is_kem_available(kem_alg: Optional[str] = None) -> bool:
    """
    Returns whether the requested KEM is available in the native OQS backend.
    """
```

### Key Derivation

```python
def derive_hybrid_symmetric_key(
    mlkem_shared_secret: bytes,
    x25519_shared_secret: bytes,
    x25519_ephemeral_public: bytes,
    x25519_recipient_public: bytes,
    suite: str = cfg.HYBRID_KEM_ALG,
) -> bytes:
    """Combine ML-KEM and X25519 shares using an RFC 9980-inspired binding pattern."""
```

The SHA3-256 input binds both shared secrets, the ephemeral and recipient X25519 public keys, the suite identifier, and the `QuantumEncryptorCompositeKDFv1` domain separator.

```python
def derive_symmetric_key_hkdf(shared_secret: bytes) -> bytes:
    """
    Derives AES key from KEM shared secret using HKDF-SHA256.
    
    Args:
        shared_secret: The shared secret established via the KEM protocol.
        
    Returns:
        Derived AES key as bytes.
    """
```

```python
def derive_key_from_password(password: str, salt: bytes) -> bytes:
    """
    Derives a private-key encryption key from a password using scrypt.
    
    Args:
        password: User-provided password.
        salt: Random salt bytes.
        
    Returns:
        Derived key suitable for AES-256.
        
    Raises:
        PasswordRequiredError: If password is empty.
        WeakPasswordError: If password fails the configured length, variety, or known-weak-password policy.
    """
```

### Private Key Encryption/Decryption

New encrypted private-key PEM files use format version 3 metadata. The AES-GCM tag authenticates the private-key format version, hybrid suite, scrypt KDF name and parameters, salt, and nonce as associated data. Authenticated format-v2 ML-KEM private keys remain loadable for legacy v3 decryption. Salt and nonce are serialized as base64 in the PEM text but represented as bytes in `PrivateKeyPemMetadata`.

```python
@dataclass(frozen=True)
class PrivateKeyPemMetadata:
    """Authenticated metadata for encrypted private-key PEM files."""

    format_version: int
    kem_alg: str
    kdf_name: str
    kdf_n: int
    kdf_r: int
    kdf_p: int
    salt: bytes
    nonce: bytes
```

```python
def encrypt_private_key(
    raw_private_key: bytes,
    password: str,
    kem_alg: str,
) -> Tuple[Optional[PrivateKeyPemMetadata], Optional[bytes]]:
    """
    Encrypts raw private key bytes using AES-GCM with a key derived from password.
    
    Args:
        raw_private_key: The raw private key bytes to encrypt.
        password: The password to derive the encryption key from.
        kem_alg: The private key KEM algorithm to authenticate in PEM metadata.
        
    Returns:
        Tuple containing (metadata, encrypted_key), or (None, None) on error.
    """
```

```python
def decrypt_private_key(encrypted_key_data: Dict[str, Any], password: str) -> Optional[bytes]:
    """
    Decrypts private key bytes using AES-GCM with a key derived from password.
    
    Args:
        encrypted_key_data: Dictionary containing encrypted key bytes plus format version,
            KEM algorithm, salt, nonce, and required scrypt KDF metadata.
        password: The password for key derivation.
        
    Returns:
        Decrypted private key bytes, or None on error or wrong password.
    """
```

### PEM Key Handling

```python
def save_key_pem(
    key_bytes: bytes,
    kem_alg: str,
    key_type: str,
    password: Optional[str] = None
) -> Optional[str]:
    """
    Saves key data (raw bytes) in PEM format. Private keys require password protection
    and include PQC-Key-Format: 3 metadata.
    
    Args:
        key_bytes: Raw key bytes to save.
        kem_alg: The KEM algorithm identifier.
        key_type: Either "public" or "private".
        password: Required password for private key encryption.
        
    Returns:
        PEM formatted string, or None on error.
    """
```

```python
def load_key_pem(
    pem_content: str,
    password: Optional[str] = None
) -> Tuple[Optional[bytes], Optional[str], Optional[str]]:
    """
    Loads key data from PEM string. Private-key PEMs must be encrypted with
    PQC-Key-Format: 3 or authenticated legacy version 2 and the required scrypt metadata.
    
    Args:
        pem_content: The PEM-formatted key data.
        password: Required password for private key decryption.
        
    Returns:
        Tuple (raw_key_bytes, kem_algorithm, key_type), or (None, None, None) on error.
        key_type is 'public' or 'private'.
    """
```

```python
def get_public_key_fingerprint(key_bytes: bytes, kem_alg: str) -> str:
    """Validate canonical public-key bytes and return their versioned SHA3-256 fingerprint."""

def verify_recipient_fingerprint(
    public_key: bytes, kem_alg: str, expected_fingerprint: str | None = None
) -> str:
    """Return the actual fingerprint; reject a malformed or mismatching supplied expectation."""

def get_private_key_public_fingerprint(private_key_bytes: bytes, kem_alg: str) -> str:
    """Derive and fingerprint the public key from already authenticated private-key bytes."""
```

Callers must not pass encrypted PEM payload bytes or unauthenticated private-key metadata to either function. Public-key fingerprinting validates the supplied canonical key material; private-key fingerprinting additionally validates the private structure and its embedded ML-KEM public-key hash before deriving the public key.

### File Encryption/Decryption

```python
def encrypt_file_pro(
    input_data: bytes,
    public_key_bytes: bytes | tuple[bytes, ...],
    kem_alg: str = cfg.HYBRID_KEM_ALG
) -> Optional[bytes]:
    """
    Encrypts file data using ML-KEM-768 + X25519 and AES-256-GCM.
    
    Args:
        input_data: Raw file bytes to encrypt.
        public_key_bytes: One public key as bytes or a tuple of 2–16 distinct public keys.
        kem_alg: Must be the configured hybrid suite.
        
    Returns:
        Encrypted file bytes, or None on error.
    """
```

`encrypt_file_pro` rejects plaintext inputs larger than `cfg.MAX_FILE_BYTES` and refuses legacy public keys. Both this function and `crypto_stream.encrypt_stream` select v4 for a single key and v5 for a tuple.

```python
def decrypt_file_pro(
    encrypted_blob: bytes,
    secret_key_bytes: bytes,
    expected_kem_alg: Optional[str] = None,
) -> Tuple[Optional[bytes], Optional[str]]:
    """
    Decrypts hybrid v5 and v4 files and authenticated legacy v3 files.
    
    Args:
        encrypted_blob: Encrypted file bytes.
        secret_key_bytes: One recipient's private key bytes.
        expected_kem_alg: Optional suite/KEM identity from the private key. If
            provided, it must exactly match the encrypted-container metadata.
        
    Returns:
        Tuple (decrypted_data, kem_algorithm), or (None, detected_suite) on error.
        The detected suite may be None and is untrusted on failure.
    """
```

```python
def inspect_encrypted_file_strict(encrypted_blob: bytes) -> EncryptedFileMetadata:
    """
    Parses non-secret encrypted-container metadata without using the native backend.
    """
```

### Encrypted file formats

New files use `ML-KEM-768+X25519-v2` with the existing v4 layout for one recipient or v5 for 2–16 recipients. The ambiguous legacy `ML-KEM-768+X25519` suite and authenticated v3 files remain decrypt-only. Older formats are rejected. Legacy hybrid decryption tries only enabled ML-KEM-768/Kyber768 candidates and accepts one only after AES-GCM authentication succeeds. Key PEM formats are unchanged.

`crypto_container` defines the v5 byte layout below. Integers are unsigned and big-endian. The prefix ends immediately after the suite name.

| Field | Bytes | Contents |
| --- | ---: | --- |
| Prefix | 30 | ASCII `PQCENC`, uint16 version 5, uint16 suite length 20, ASCII `ML-KEM-768+X25519-v2` |
| Recipient count | 2 | uint16 N, 2–16 |
| Nonce | 12 | Random AES-GCM nonce |
| Ordered recipient slots | 1,160 × N | Each contains a 1,088-byte ML-KEM-768 ciphertext, a 32-byte ephemeral X25519 public key and a 40-byte wrapped file key |
| Payload | plaintext length | One AES-256-GCM ciphertext |
| Tag | 16 | AES-GCM authentication tag |

Each slot uses a separate hybrid encapsulation. [HKDF-SHA256](https://www.rfc-editor.org/rfc/rfc5869.html) derives a 32-byte wrapping key from its hybrid secret with the nonce as salt. The `info` input concatenates ASCII `QuantumEncryptor-v5-AES256KW`, one NUL byte, the prefix, uint16 N, uint16 zero-based slot index, the slot's ML-KEM ciphertext and its ephemeral public key. [AES Key Wrap](https://www.rfc-editor.org/rfc/rfc3394.html) wraps the same random 32-byte file key in every slot.

The entire header (44 + 1,160 × N bytes) is AES-GCM associated data. It exposes the count and contains no recipient names or fingerprints. Readers scan the bounded slots, require exactly one successful unwrap for the supplied private key, and authenticate the header and payload before releasing plaintext. Inspection alone cannot verify either. In v5 metadata, the ML-KEM and X25519 byte counts are totals across all slots.

## crypto_config Module

The `crypto_config` module provides configuration constants used by the cryptographic operations.

### Important Constants

- `KEM_ALG`: The post-quantum KEM algorithm used (default: "ML-KEM-768")
- `HYBRID_KEM_ALG`: The required new key/encryption suite (`ML-KEM-768+X25519-v2`)
- `LEGACY_HYBRID_KEM_ALG`: The decrypt-only ambiguous hybrid suite (`ML-KEM-768+X25519`)
- `ALLOWED_KEM_ALGS`: Exact KEM identifiers (`ML-KEM-768` and decrypt-only migration support for legacy `Kyber768`)
- `AES_KEY_BYTES`: Size of AES key in bytes (32 for AES-256)
- `PRIVATE_KEY_MIN_PASSWORD_CHARS`: Minimum private-key password length
- `PRIVATE_KEY_MIN_UNIQUE_CHARS`: Minimum private-key password character variety
- `PRIVATE_KEY_KDF_ALG`: Required private-key KDF (`scrypt`)
- `SCRYPT_N`, `SCRYPT_R`, `SCRYPT_P`: Required scrypt private-key KDF parameters
- `PEM_PRIVATE_KEY_FORMAT_VERSION`: Required encrypted private-key PEM metadata version
- `MAX_PEM_BYTES`: Maximum PEM/key bytes accepted before parsing
- `MAX_RAW_KEY_BYTES`: Maximum raw key payload accepted inside PEM
- `FORMAT_VERSION`: Single-recipient file version (4)
- `MULTI_FORMAT_VERSION`: Multi-recipient file version (5)
- `MAX_RECIPIENTS`: Maximum number of distinct public keys per file (16)
- `MAX_FILE_BYTES`: Maximum in-memory file size accepted by the UI and core encryption path
- `MAX_ENCRYPTED_FILE_BYTES`: Maximum encrypted-container size accepted by decryption, including bounded header and authentication overhead

## Example Usage

### Generate and Save Keys

```python
from crypto_config import cfg
import crypto_core as core

# Generate independent composite key pair
kem_alg = core.resolve_kem_algorithm(cfg.KEM_ALG)
public_key, private_key = core.generate_hybrid_keys(kem_alg)

# Save keys in PEM format
public_pem = core.save_key_pem(public_key, cfg.HYBRID_KEM_ALG, "public")
private_pem = core.save_key_pem(
    private_key,
    cfg.HYBRID_KEM_ALG,
    "private",
    password="river-metal-orbit-cactus-47",
)

# Write PEM files
with open("public_key.pem", "w") as f:
    f.write(public_pem)
    
with open("private_key.pem", "w") as f:
    f.write(private_pem)
```

### Encrypt and Decrypt a File

```python
from crypto_config import cfg
import crypto_core as core

# Load public key for encryption
with open("public_key.pem", "r") as f:
    pub_pem = f.read()
    
pub_key, kem_alg, key_type = core.load_key_pem(pub_pem)

# Encrypt a file
with open("secret_document.pdf", "rb") as f:
    file_data = f.read()
    
encrypted_data = core.encrypt_file_pro(file_data, pub_key, kem_alg)

with open("encrypted_document.pqc", "wb") as f:
    f.write(encrypted_data)

# Load private key for decryption
with open("private_key.pem", "r") as f:
    priv_pem = f.read()
    
priv_key, priv_kem_alg, _ = core.load_key_pem(priv_pem, password="river-metal-orbit-cactus-47")

# Decrypt the file
with open("encrypted_document.pqc", "rb") as f:
    encrypted_data = f.read()
    
decrypted_data, _ = core.decrypt_file_pro(encrypted_data, priv_key, expected_kem_alg=priv_kem_alg)

with open("decrypted_document.pdf", "wb") as f:
    f.write(decrypted_data)
```
