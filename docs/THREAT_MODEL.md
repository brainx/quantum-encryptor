# Threat Model

## Security Goals

Quantum Encryptor protects local files with post-quantum key encapsulation and authenticated symmetric encryption. The security goal is to keep plaintext and private keys confidential, detect encrypted-container tampering, and fail closed for malformed keys, malformed encrypted files, weak passwords, and unavailable native cryptography backends.

## Assets

- Private-key PEM files and their passwords.
- Encrypted private-key PEM metadata, including KEM algorithm, KDF parameters, salt, and nonce.
- ML-KEM and X25519 shared secrets and derived AES keys.
- Plaintext input files and decrypted output files.
- Encrypted `.pqc` containers and their authenticated metadata.
- Local workspace file paths used by the agent CLI.
- Generated public-key and encrypted private-key PEM strings while returned by the API and held by the current browser tab.
- The binding between a validated public key and a fingerprint obtained through an independently authenticated channel.

## Trust Boundaries

- Browser uploads to the local web API are untrusted user-controlled files.
- Agent CLI arguments and environment variables are untrusted automation inputs.
- Public/private PEM files and `.pqc` files are attacker-controlled until parsed and authenticated.
- Native `liboqs` and Python `cryptography` are trusted dependencies but may be unavailable or misconfigured.
- The local filesystem is trusted only inside the current workspace for agent CLI operations.
- Sensitive `/api/*` responses cross into browser, client, and intermediary HTTP-cache behavior; static assets remain a separate response class.
- Generated PEMs cross from the local API into one tab's JavaScript state and then into browser/operating-system download handling, none of which provides application-controlled zeroization or file permissions.
- Opt-in large-file recovery stores only an opaque job ID in tab-scoped `sessionStorage`. The reference is untrusted client state, not a credential or separate ownership boundary; all job access still requires the existing local session and Origin checks.
- Public keys and fingerprints may arrive through different channels. The application can calculate and display a fingerprint but cannot establish whether the comparison channel authenticates the claimed key owner.

## Abuse Cases

- Supplying malformed or legacy private-key PEM files to bypass password protection.
- Tampering with encrypted private-key PEM metadata to downgrade KDF parameters or confuse the KEM algorithm.
- Combining a private key for one suite label with an encrypted container carrying a different suite label.
- Substituting either the ML-KEM or X25519 component of a composite key.
- Relabeling a hybrid container as a legacy single-KEM container to force a downgrade.
- Adding, omitting, reordering or substituting a recipient during selection, request submission or delivery.
- Sending repeated key options to an older CLI that silently keeps only the last key.
- Supplying weak, missing, or reused private-key passwords.
- Tampering with encrypted-file headers, KEM ciphertext, nonce, AES ciphertext, or authentication tag.
- Feeding oversized PEM, plaintext, or encrypted-container inputs to exhaust process memory.
- Exhausting temporary disk space or interrupting a streaming operation before output publication.
- Using absolute paths, parent traversal, or symlinks to make the agent CLI read or write outside the workspace.
- Triggering native backend failures during import, key generation, encryption, or decryption.
- Leaking plaintext, private keys, passwords, raw bytes, or absolute local paths through JSON output or logs.
- Retaining generated PEMs, plaintext downloads, or safe API error data in an HTTP cache.
- Reloading, closing, or navigating away before both generated PEMs are saved.
- Treating navigation as erasure even though browser history may suspend and restore the document's generated PEM state.
- Registering an unconditional or stale leave-page warning after generated PEMs have been cleared.
- Causing malformed, truncated, or non-canonical public-key bytes to receive a fingerprint.
- Substituting both a public key and its fingerprint on the same untrusted channel, or treating a matching fingerprint as proof of identity or private-key control.

## Required Invariants

- Private keys are never saved or accepted unless encrypted with the required scrypt KDF metadata.
- New encrypted private-key PEM files must include `PQC-Key-Format: 3`, and private-key metadata must be authenticated as AES-GCM associated data.
- New encryption must require a composite `ML-KEM-768+X25519-v2` public key backed by exact ML-KEM-768 and must never fall back to Kyber or legacy single-KEM encryption.
- File decryption must reject a private-key suite label that does not exactly match the encrypted-container suite label.
- The ambiguous legacy `ML-KEM-768+X25519` suite is decrypt-only; ML-KEM/Kyber fallback is bounded and a candidate is accepted only after AES-GCM authentication succeeds.
- Versions 4 and 5 and decrypt-only version 3 must authenticate the complete header as AES-GCM associated data. For v5 this includes all slots, even those intended for other recipients.
- The v4 payload key and each v5 hybrid secret must bind both key shares, both X25519 public values, the suite identifier and the application domain separator.
- Multi-recipient encryption must use 2–16 distinct public keys. Each slot independently wraps one shared file key. A reader must recover it from exactly one slot and verify the full AES-GCM tag before releasing plaintext.
- PEM, plaintext, and encrypted-container inputs must be bounded before expensive parsing or cryptographic work.
- Decryption failures do not produce plaintext output files.
- Streaming decryption authenticates an owned ciphertext snapshot before writing any plaintext to a private staging file, and authenticates again before publishing the requested destination. It never authenticates one pathname and then reopens a potentially replaced source for output.
- Streaming CLI outputs are staged in the validated destination directory and published atomically, preserving existing destinations on pre-publication errors and exclusive non-overwrite behavior. A directory-sync failure after publication reports `output_durability_failed` without rolling back the published output.
- Large-file web jobs reserve one worker slot before upload, enforce exact upload size, bound temporary disk demand, and use private anonymous temporary files. Plaintext downloads are available only after authentication completes, require the local browser session and exact Origin, and keep file ownership through response completion. Cancellation and expiry wait for actual file I/O and native work before releasing resources.
- Large-file refresh recovery defaults off and preserves jobs only after successfully saving a canonical ID under a versioned storage key. It persists no job metadata, keys, passwords, fingerprints, or results. Recovery requires live status for the exact ID before offering a download, never replays reservation/upload/start, and cannot extend the server deadline.
- Agent CLI paths stay workspace-relative and cannot escape through symlinks.
- Agent CLI JSON output never includes secret material or absolute local paths.
- Encrypted directory backups reuse the existing streaming cryptography and place names/content inside authenticated encryption. Possession of a recipient public key lets an attacker create authenticated malicious archives, so restore independently rejects traversal, link/special entries, ambiguous or colliding names, compressed/ZIP64 records, and excessive metadata before writing a private staging tree. POSIX descriptor traversal rejects replacement symlinks; platform-specific atomic no-replace publication protects existing destinations. Limits cover 10,000 entries, 4 MiB central metadata, 32 path levels, and 1 GiB of complete archive data. Failures before publication clean only the owned staging tree; a final sync failure reports that the complete destination already exists.
- CLI key maintenance authenticates the original encrypted PEM, preserves key identity, and publishes a separate output using the existing staged workspace writer. Private output remains owner-only; overwrites require explicit opt-in and cannot target the input key. Existing passwords can be upgraded without applying the new-password strength policy to the old password.
- Private-key files and decrypted plaintext outputs are written with owner-only permissions on POSIX systems.
- A public-key fingerprint is emitted only after canonical key validation and covers the NUL-terminated `QuantumEncryptor-PublicKey-Fingerprint-v1` domain, the two-byte unsigned big-endian length of the ASCII algorithm label, the label bytes, the four-byte unsigned big-endian canonical-key length, and the canonical public-key bytes.
- Hybrid public-key validation rejects alternate X25519 encodings and low-order or otherwise unusable public coordinates before fingerprinting, serialization, or encryption.
- Fingerprints use the complete `QE1-SHA3-256:<64 lowercase hexadecimal characters>` representation; the exact algorithm label prevents relabeling from preserving the fingerprint.
- Metadata-only encrypted private-key inspection never emits a fingerprint. Deriving the corresponding public fingerprint from a private key requires an explicit CLI password unlock, successful AES-GCM authentication, and canonical private-key validation.

## Current Mitigations

- Strict PEM base64, KDF, salt, nonce, format-version, KEM, and key-type validation.
- Mandatory private-key password policy with a minimum length of 16 characters, at least 5 unique characters, and known weak password rejection.
- scrypt private-key password derivation with fixed required parameters.
- Encrypted private-key PEM v3 metadata authenticated as AES-GCM associated data; authenticated v2 ML-KEM keys are accepted only for legacy v3 decryption.
- Private-key suite metadata checked against encrypted-container suite metadata before backend decapsulation.
- PEM/key, plaintext, and encrypted-container size checks before parsing or decrypting.
- Shared container parsing bounds v4 fields and v5 recipient counts, rejects repeated v5 slots and preserves authenticated v3 decryption. Each v5 wrapping key binds the nonce, format, suite, count, slot index and encapsulation.
- The web client checks current service capabilities before group submission. It sends all selected keys followed by one fingerprint per key. The API rejects mixed key layouts, duplicate recipients and mismatches before encryption. CLI callers must check v5 support before repeating `--public-key` and supply either a complete ordered set of expected fingerprints or none.
- Application-specific SHA3-256 combiner inspired by RFC 9980's component binding, with domain separation and full-header AES-GCM authentication.
- AES-256-GCM with full encrypted-file header as associated data.
- Lazy native `liboqs` loading with dependency failures reported as unavailable backend state.
- Workspace-only agent CLI path validation, exclusive non-overwrite creation, atomic replacement on explicit overwrite, and JSON-only responses.
- The local web API trusts only the exact `http://127.0.0.1:<PORT>` authority, plus `http://127.0.0.1:4001` only when `QUANTUM_ENCRYPTOR_ENABLE_VITE_DEV=1` enables the Vite development proxy. Cookie-authenticated state-changing requests require an allowed parsed `Origin` exactly equal to the direct allowed `Host`; Origin-less clients must use the explicit token header, and an invalid supplied header cannot fall back to the cookie. `GET /api/health` issues its `HttpOnly` cookie only for an allowed direct Host and a matching Origin when present, without trusting forwarding headers. `SameSite=Strict` helps with cross-site cookie delivery but does not isolate loopback ports; exact authority validation provides that boundary, while page JavaScript still cannot read the cookie.
- All local web responses include a restrictive Content Security Policy with `frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`, blocking clickjacking of the local UI. App HTML uses `same-origin` to preserve the authenticated download form Origin while suppressing cross-origin referrers.
- Every `/api/*` response replaces its cache policy with `Cache-Control: no-store` and `Pragma: no-cache`; static responses retain their own policy.
- The Generate workflow keeps its in-app PEM references in current-tab state, provides explicit clearing and in-app navigation confirmation, and requests a browser leave-page warning only while both references remain; downloaded files are separate browser/operating-system copies.
- Batch encryption accepts at most 25 files whose combined plaintext size fits the configured file limit. One request runs at a time in that workflow, and failed requests are not automatically retried. Completed ciphertexts stay in tab memory for explicit downloads; clearing or leaving releases the application's references without guaranteeing zeroization. These client-side limits do not replace server-side request limits or provide a global concurrency limit across tabs.
- Batch decryption applies a 25-file and aggregate encrypted-size limit, reuses the authenticated decryption API, and exposes each plaintext only after that file succeeds. The entered password is removed from editable state on submission and retained only by active work. Completed plaintext stays in the current tab for explicit downloads; clear and navigation controls release references without guaranteeing zeroization or affecting downloaded copies. Failures do not automatically retry or discard other completed results.
- Batch verification uses the existing authenticated verification API sequentially, with the same 25-file and aggregate encrypted-size limits. It retains validated public reports rather than plaintext, drops the password field on submission, and releases the operation closure on cancellation or completion. Exported JSON includes filenames, sizes, and recipient fingerprints; it is an unsigned local record, not a certificate or proof against later file changes.
- Private-key password changes authenticate and validate an existing encrypted PEM before wrapping the same raw key and algorithm in the existing authenticated scrypt/AES-GCM envelope with fresh salt and nonce. Raw key material never enters the browser. The local route has the existing token/origin protection, no-store responses, upload/field bounds, and a separate one-operation admission limit whose worker retains ownership until completion even if the request is cancelled. This updates a downloaded copy; it does not revoke original key copies or their passwords.
- The API, web UI, and agent CLI expose the same versioned public fingerprint from the core implementation. Generate shows it for a new pair, validated public inspection returns it, and Encrypt shows it in the compatible-recipient review before encryption.

## Limitations

- Existing web and bytes-based APIs retain a 100 MiB in-memory limit. CLI file commands use bounded buffers up to 1 GiB, with temporary disk space for ciphertext snapshots and staged output. Abrupt termination can leave staged output; deletion is not secure erasure.
- Python cannot guarantee secure zeroization of immutable secret byte strings.
- The loopback API trusts the local machine: malicious local software can use the allowed authority to obtain and send the auth cookie, so this protection does not defend against a malicious local process. Keep the server bound to `127.0.0.1`; never expose it on a network interface.
- The local web API does not rate-limit private-key password attempts. Each attempt costs a full scrypt derivation, and an attacker holding the encrypted PEM would brute force offline instead, so online throttling adds little.
- No independent cryptographic audit or formal verification has been performed.
- Each recipient has independent access to the full payload. A recipient can redistribute it, and encrypting a replacement cannot revoke existing copies. A valid tag does not establish sender identity or prove that every intended person received a usable key.
- The v5 header exposes the number of slots. Omission of names and fingerprints does not guarantee recipient anonymity. Reports, filenames and delivery channels can disclose identities.
- The application-specific file and key formats are not interoperable with OpenPGP or another standardized container format.
- The hybrid construction has not undergone an independent cryptographic audit.
- Private-key recovery is impossible if the private-key password is lost.
- `no-store` is an HTTP retention directive, not secure deletion, and does not prevent capture by developer tools, extensions, malicious local software, or a compromised browser or operating system.
- The leave-page prompt is best effort and browser controlled; crashes, forced termination, and some lifecycle paths may provide no warning.
- Explicit clearing drops React's references but does not guarantee JavaScript or Python memory zeroization.
- Browser back/forward cache may preserve and later restore a document's generated PEM state after navigation; leave, reload, and close must not be described as reliable clearing events.
- Opt-in recovery retains temporary plaintext across navigation. Closing/restoring or duplicating a tab can lose or copy its reference; clearing a shared job affects all tabs referencing it. Recovery cannot resume uploads or survive service restart, and removing a reference does not erase server files.
- Generated PEMs are returned directly to the tab; there is no server-side temporary key vault or recovery protocol.
- Browser and operating-system settings determine downloaded file permissions; the web flow cannot guarantee the agent CLI's POSIX `0600` private-key mode.
- Fingerprint comparison supplies no trust by itself. A match identifies the same validated algorithm label and canonical public bytes, but does not certify identity, ownership, private-key control, or a comparison channel that substituted both values.
