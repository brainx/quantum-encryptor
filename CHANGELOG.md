# Changelog

All notable changes to this project will be documented here.

This project follows a practical semantic-versioning style.

## [Unreleased]

## [1.1.0] - 2026-12-26

### Fixed

- Preserve autofilled passwords and confirmations when using Show and Hide. Recheck changes before submission and keep password entry locked while inspecting a replacement key.
- Clear the previous password when replacing the private key for single-file decryption. Require confirmation from key inspection that the private key is encrypted.
- Keep the current mode when selecting the active sidebar item and warn before abandoning a running batch.
- Allow cancellation while a large-file job is waiting for the local service. Drain a cancelled download’s in-flight read once before releasing the file.

- Prevent CLI outputs from replacing input keys and reject colliding key-pair filenames.
- Preserve restored folders if an interruption lands just after publication.
- Release abandoned large-file jobs after active work or downloads finish and reset refresh recovery for the next job.
- Keep POSIX CLI output writes anchored to the validated directory when a parent path changes during a write.
- Report missing output directories as invalid input and support overwriting long filenames.
- Close all parsed API uploads when a request fails validation.
- Allow selecting a file again after replacing it through drag and drop.
- Count Unicode password characters consistently between the browser and Python API.

### Added

- Encrypt a file once for up to 16 recipients through the web app, local API or CLI, including batch encryption, large-file jobs and CLI directory backups. Multi-recipient files require a version 5 reader. Single-recipient writes stay on version 4.
- Large-file web jobs with upload and processing progress, cancellation, expiring private temporary results, direct streaming downloads, and shared background-worker admission for cryptographic operations.
- Bounded-memory CLI encryption, decryption, inspection, and verification up to 1 GiB, with two-pass authenticated decryption, atomic output publication, and a configurable lower size limit.
- Batch decryption with a shared private key, independent authentication errors, explicit plaintext downloads, cancellation, and clear-result controls.
- Private-key password changes that preserve key identity and existing ciphertext compatibility, with authenticated local API access and a retained download of the updated encrypted key.
- Batch file encryption for the same set of recipients, a 25-file and aggregate-size limit, sequential requests, per-file downloads and errors, cancellation, and warnings before leaving undownloaded results.
- ML-KEM-768 + X25519 composite key generation and format-v4 encrypted containers.
- SHA3-256 hybrid key combiner binding both key shares, X25519 context, suite identifier, and application domain.
- Responsive desktop and mobile workspaces with Single, Batch and Large file modes, a dedicated key management screen and a review before each file operation.
- Tab-only recipient address book with manual fingerprint verification, groups, explicit key replacement and optional QR image import in supported browsers.
- Native browser checks for selecting a group, reviewing its keys on mobile and independently decrypting the same file with both private keys.
- Versioned full-length SHA3-256 public-key fingerprints in key generation,
  canonical public-key inspection, recipient review, and agent JSON output.

### Changed

- Consolidated Python, web and GitHub Actions updates, paired native liboqs with its 0.17.0 wrapper, and grouped routine Dependabot updates by ecosystem.
- Retired the Streamlit application, temporary startup fallback, packaging
  surface, and superseded reference screenshots. `./start.sh` now serves the
  React/Vite interface through the loopback-only Python API as the sole GUI.
- Preserved decrypt-only compatibility for authenticated earlier containers and
  private-key formats, including the bounded ML-KEM/Kyber migration path.

### Security

- Updated development dependencies to pip 26.3.1 and pip-tools 7.7.0 to address GHSA-qwm4-qh6w-59xr, with matching dependency floors and generated hashes.
- Updated the locked Nano ID and PostCSS transitive dependencies to releases that address their current security advisories.
- Raised the minimum `cryptography` version to 50.0.0 and refreshed the hash-locked runtime and development dependency sets to exclude the vulnerable 49.0.0 release.
- New encryption requires composite public keys and cannot silently downgrade to the legacy single-KEM format.
- Authenticated format-v3 containers and v2 ML-KEM private keys remain decrypt-only for migration.
- New keys and ciphertexts use the unambiguous `ML-KEM-768+X25519-v2` suite and require exact ML-KEM-768 support; Kyber768 is no longer treated as an interchangeable alias.
- Legacy hybrid archives remain recoverable through a bounded ML-KEM/Kyber fallback whose result is accepted only after AES-GCM authentication; legacy hybrid public keys are rejected for new encryption.
- The per-process local API token is no longer disclosed in the `GET /api/health` response body; it is delivered only as an `HttpOnly`, `SameSite=Strict` cookie, with the `X-Quantum-Encryptor-Token` header retained for programmatic clients configured via `QUANTUM_ENCRYPTOR_API_TOKEN`.
- State-changing browser requests now require exact allowed Host/Origin equality. Origin-less state-changing requests cannot authenticate with the cookie and must use the explicit token header. Vite development is an explicit `QUANTUM_ENCRYPTOR_ENABLE_VITE_DEV=1` exception for `http://127.0.0.1:4001` only.
- All local web responses now include a restrictive Content Security Policy (including `frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`.
- All local `/api/*` responses now opt out of HTTP caching, and the key-generation UI requests a browser page-leave warning only while its in-app PEM references remain, with explicit guidance about browser-memory limitations.
- Public-key fingerprints bind the exact algorithm label and canonically validated public bytes. Encrypted private-key inspection omits a fingerprint until an explicit CLI password unlock authenticates and validates the private key; no PEM or encrypted-file format version changed.
- Release publishing now fails closed unless the stable tag, all maintained
  version fields, populated changelog section, checked-out main-line commit, and
  GitHub-verified signed annotated tag agree. The live tag identity is checked
  again after draft artifact upload and before publication, and build tooling
  and wheel smoke-test dependencies install from hash-locked requirements.
  Release workflow actions are pinned to immutable commits.

## [1.0.1] - 2026-06-21

### Added

- Custom local web UI backed by a Python ASGI API.
- Browser smoke testing for the custom web UI.
- Frontend build and type-check CI job.
- API request body size limiting before multipart parsing.
- Safer download filename handling.

### Security

- Native `liboqs` readiness is handled without crashing imports.
- API errors avoid exposing internal stack traces.
- Encrypted-file and private-key parsing continue to fail closed for malformed inputs.

## [1.0.0] - Initial stable release

### Added

- ML-KEM-768 file encryption with AES-256-GCM.
- Password-protected private-key PEM files using scrypt.
- Authenticated encrypted-file format metadata.
- Local JSON CLI for agent workflows.
- Threat model and security documentation.
