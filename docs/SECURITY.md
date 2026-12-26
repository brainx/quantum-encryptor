# Security Considerations

This document outlines the security considerations for the Quantum Encryptor application, including the cryptographic primitives used, potential threats, and best practices.

## Cryptographic Design

The application uses post-quantum/traditional hybrid key establishment followed by authenticated symmetric encryption:

1. **Post-Quantum Component**: ML-KEM-768
   - NIST-selected post-quantum cryptographic algorithm
   - `Kyber768` is a distinct legacy algorithm accepted only where authenticated archive migration requires it
   - Designed to resist attacks from both classical and quantum computers

2. **Traditional Key-Establishment Component**: X25519
   - A fresh ephemeral X25519 key is generated for each recipient of each encrypted file
   - The recipient's X25519 public key is stored alongside the ML-KEM public key
   - The ephemeral public key is authenticated as part of the encrypted-file header

3. **Hybrid Combiner**: SHA3-256
   - Uses an application-specific construction inspired by the component-binding pattern in RFC 9980
   - Binds both shared secrets, both X25519 public values, and the hybrid suite identifier
   - Produces a 256-bit secret used directly as the v4 payload key or as input to v5 wrapping-key derivation

4. **Data Encryption Mechanism (DEM)**: AES-256-GCM
   - Authenticated encryption with associated data (AEAD)
   - Provides confidentiality, integrity, and authenticity
   - 256-bit key length provides sufficient security margin
   - Authenticates the complete file header as associated data, including every v5 recipient slot

5. **Key derivation and wrapping**
   - Each v5 recipient gets a separate hybrid encapsulation. HKDF-SHA256 binds its wrapping key to the nonce, format, suite, recipient count, slot position and encapsulation
   - AES Key Wrap protects the same random 256-bit file key for each recipient. The payload is encrypted once. See the [v5 byte layout](API.md#encrypted-file-formats)
   - Legacy single-KEM v3 decryption also uses HKDF-SHA256 with its original parameters

6. **Password-based Key Derivation**: scrypt
   - Used for deriving keys from passwords for private key protection
   - Required parameters: `n=32768`, `r=8`, `p=1`
   - Salt size: 16 bytes (128 bits)
   - New encrypted private-key PEM format version 3 authenticates the hybrid suite, KDF metadata, salt, and nonce as AES-GCM associated data

7. **Public-Key Fingerprints**: SHA3-256
   - Uses the domain `QuantumEncryptor-PublicKey-Fingerprint-v1` followed by a NUL byte, then the two-byte unsigned big-endian length of the ASCII algorithm label, the label bytes, the four-byte unsigned big-endian public-key length, and the canonically validated public-key bytes
   - Encodes the digest as the complete `QE1-SHA3-256:<64 lowercase hexadecimal characters>` value
   - Versions fingerprinting independently and does not alter PEM headers, PEM format versions, or the encrypted-file format

## Threat Model

The application is designed to protect against the following threats:

1. **Quantum Computing Attacks**
   - Shor's algorithm breaking RSA/ECC-based encryption
   - Grover's algorithm reducing symmetric encryption strength

2. **Classical Cryptographic Attacks**
   - Brute force attacks on encryption keys
   - Side-channel attacks on implementation

3. **Password-related Threats**
   - Weak passwords used for private key protection
   - Brute force attacks on password-protected keys

4. **Implementation Vulnerabilities**
   - Memory leaks exposing sensitive information
   - Improper key management
   - Malformed or tampered encrypted-file headers
   - Malformed or tampered encrypted private-key PEM metadata
   - Hybrid-suite confusion between a private key and an encrypted container
   - Single-component substitution or version-downgrade attempts
   - Oversized PEM/key inputs causing avoidable memory pressure before parsing
   - Unexpected native backend failures during import/startup

## Current Mitigations

- Native `liboqs` is loaded lazily and missing backend support is treated as an unavailable dependency, not a process exit during import.
- New files require exact ML-KEM-768 support and the `ML-KEM-768+X25519-v2` suite. One recipient uses v4. Two to sixteen distinct recipients use v5. Authenticated v3 remains decrypt-only and older formats are rejected.
- The parser bounds header fields and rejects invalid v5 counts, truncated slots and repeated slot bytes. A v5 reader requires exactly one successful key unwrap and a valid AES-GCM tag covering the full header and payload.
- For multiple recipients, the API requires one matching fingerprint per public key in order and limits all PEM uploads together to 128 KiB. The browser supplies inspected fingerprints for any blank comparison fields. Verify each value independently before sharing.
- New encrypted private-key PEM parsing requires `PQC-Key-Format: 3`; authenticated v2 ML-KEM keys remain decrypt-only for migration.
- PEM private-key encryption authenticates the private-key format version, suite, KDF parameters, salt, and nonce as AES-GCM associated data.
- PEM parsing uses strict base64 decoding and validates encrypted private-key salt, nonce, scrypt KDF metadata, maximum PEM size, and maximum raw key payload size.
- Public fingerprints are produced only after exact length checks, canonical and usable X25519 public-coordinate validation for hybrid keys, and canonical ML-KEM encoding validation; the exact algorithm label is included in the fingerprint preimage.
- Public inspection and generation expose the full fingerprint in the API, web UI, and agent JSON. Metadata-only encrypted private-key inspection omits it; the CLI derives it only after an explicit `--password-env NAME` unlock authenticates the PEM and the decrypted private-key structure validates.
- File decryption requires an exact private-key/container suite label match. The legacy `ML-KEM-768+X25519` label is decrypt-only; its bounded ML-KEM/Kyber migration fallback accepts a candidate only after AES-GCM authentication succeeds. Format-v3 containers use their exact stored KEM identity.
- Legacy hybrid public keys are rejected for encryption and must be regenerated under the current suite.
- The UI and core encryption path enforce a 100 MiB plaintext in-memory file limit; decryption accepts only the bounded encrypted-container size needed for header, KEM ciphertext, nonce, and tag overhead.
- The local web API has one exact `http://127.0.0.1:<PORT>` authority, with `http://127.0.0.1:4001` added only when `QUANTUM_ENCRYPTOR_ENABLE_VITE_DEV=1` is set for Vite development. State-changing cookie requests require a parsed allowed `Origin` exactly equal to the direct allowed `Host`; Origin-less clients must use `X-Quantum-Encryptor-Token`, and an invalid supplied header cannot fall back to the cookie. `GET /api/health` issues the `HttpOnly`, `SameSite=Strict` cookie only for an allowed Host and matching Origin when present; forwarding headers are not trusted and the token never appears in response bodies. All responses carry a restrictive Content Security Policy with `frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`. App HTML uses `same-origin` to preserve the authenticated download form Origin while suppressing cross-origin referrers.
- Every `/api/*` response replaces its cache policy with `Cache-Control: no-store` and `Pragma: no-cache`, while static responses remain outside that policy.
- The Generate workflow retains its in-app PEM references in current-tab React state, provides explicit clearing, confirms in-app navigation, and conditionally requests a browser leave-page warning while those references remain; downloaded files are separate browser/operating-system copies.
- Download filenames are reduced to local filenames before the API returns them to the browser.
- Private-key password protection requires at least 16 characters, at least 5 unique characters, and rejects known weak values in the core, UI, and agent CLI.
- Unencrypted private keys are rejected in the core, UI, and agent CLI.
- The core module defines its own logger but leaves root logging configuration to application entry points.
- The local agent CLI is not a network service, accepts only workspace-relative paths, rejects symlink escapes, creates non-overwrite outputs with exclusive file creation, stores private keys and decrypted plaintext with owner-only permissions on POSIX systems, and reads passwords from environment variables instead of command-line arguments.
- CLI public-key recovery and password changes use the existing authenticated core helpers without native liboqs. They require separate output paths and stage publication atomically; changing a password preserves the key pair and does not revoke older copies. Current legacy passwords can be authenticated for migration, while new passwords must meet the current strength policy.
- Batch verification returns no plaintext to the browser. Its explicit JSON download is an unsigned report containing filenames, sizes, statuses, and authenticated metadata for successful files. Treat filenames and recipient fingerprints as potentially sensitive; the report does not establish sender identity or authenticate a subsequently changed file.
- CI runs static checks, tests without native `liboqs`, and a native `liboqs` integration test job.
- Directory backups place a strict uncompressed ZIP inside the existing authenticated PQC container. Names and hierarchy are encrypted. Restore validates authentication, bounded ZIP metadata, every path, and every payload before staging a new private directory; atomic publication cannot replace an existing destination. It does not restore ownership, permissions, links, timestamps, or extended metadata. Temporary archive data may contain plaintext; cleanup is not secure erasure.

## Security Best Practices

To maximize the security of the application, follow these best practices:

### Key Management

1. **Private Key Protection**
   - Always use strong, unique passwords for private key encryption
   - Store private keys securely, ideally offline or in hardware security modules
   - Limit access to private key files using OS-level permissions

2. **Key Rotation**
   - Periodically generate new key pairs
   - Re-encrypt sensitive files with new keys

3. **Backup Management**
   - Securely back up private keys
   - Consider key recovery mechanisms for organizational use

### Usage Recommendations

1. **File Encryption**
   - Encrypt files before transferring them over untrusted networks
   - Compare the complete public-key fingerprint with the key owner over an independently authenticated channel before use
   - Do not treat a fingerprint received with the key as independent verification

2. **Password Selection**
   - Use high-entropy passwords (at least 16 characters)
   - Consider using password managers to generate and store strong passwords

3. **Secure Environment**
   - Run the application on trusted, up-to-date systems
   - Be aware of physical security (shoulder surfing, etc.)

## Limitations

The application has the following security limitations:

1. **Cryptographic Algorithm Status**
   - ML-KEM is relatively new, and cryptanalysis is ongoing
   - Future discoveries might reveal weaknesses

2. **Implementation Considerations**
   - The application relies on the security of underlying libraries (liboqs, cryptography)
   - No formal verification or independent security audit has been performed
   - The file and key formats are application-specific and are not OpenPGP-compatible

3. **Side-Channel Resistance**
   - The implementation does not provide explicit protections against timing attacks or other side channels
   - Hardware-level attacks (cache timing, power analysis) are not mitigated

4. **In-Memory Processing**
   - Existing web and bytes-based APIs process files in memory with a 100 MiB limit; CLI file commands use bounded buffers up to 1 GiB
   - CLI streaming decryption authenticates a private ciphertext snapshot before writing a staged plaintext result, and publishes only after final authentication. Temporary snapshots and staged outputs require disk capacity; abrupt termination can leave a staged output, and deleting it does not guarantee secure erasure
   - The separate Large files web workflow uses bounded buffers and private temporary disk storage up to 1 GiB. Jobs expire 15 minutes after reservation; plaintext results remain on disk until clear/expiry even after downloading. Upload, worker, and download ownership must finish before cleanup closes their files. The service retains only one large-file job and checks disk capacity before upload
   - Large-file refresh recovery defaults off. Successful opt-in stores only a validated job ID in `sessionStorage` and retains server files across navigation until explicit cleanup, the original deadline, or shutdown. Storage-write failure preserves default cleanup. Recovered results require fresh authenticated status. IDs are not credentials, copied tabs are not separate owners, and closing/restoring a tab is neither reliable recovery nor erasure
   - Sensitive data may remain in Python-managed memory until garbage collection
   - Local reference deletion in the implementation must not be treated as secure memory zeroization
   - Explicitly clearing generated keys drops React's application references but does not guarantee JavaScript or Python memory zeroization; garbage collection and process-memory reuse are outside application control
   - Browser leave-page prompts are best effort and browser controlled. They may be suppressed and do not protect against crashes, forced termination, developer tools, extensions, malicious local software, or a compromised browser or operating system
   - Browser history may preserve a document and its JavaScript heap in the back/forward cache and later restore the generated PEM state; browser lifecycle behavior varies and is not an erasure control
   - Generated PEMs are returned directly to the tab; there is no server-side temporary key vault or recovery protocol
   - Browser downloads inherit filesystem permissions from the browser, operating system, and destination; the web flow cannot guarantee the agent CLI's POSIX `0600` private-key mode

5. **Fingerprint Trust**
   - A matching fingerprint identifies the same validated algorithm label and canonical public-key bytes; it is not a certificate, signature, trust chain, proof of identity, or proof of private-key control
   - Fingerprints do not prevent an attacker from substituting both a public key and its displayed fingerprint on the same compromised channel

6. **Shared access**
   - Each listed recipient can read and redistribute the entire file. Compromise of any one recipient's private key and password puts that file at risk. There is no quorum or sender signature
   - To change the group, encrypt a new copy for the intended keys. Previously distributed copies remain readable by their original recipients
   - The v5 header reveals the recipient count and payload size. It omits recipient names and fingerprints, but provides no anonymity guarantee. CLI results and verification reports can identify keys

## Reporting Security Issues

If you discover a security vulnerability in the application, report it privately through the maintainer's configured security contact or repository security advisory flow. Include reproduction steps, affected versions, and impact details.

## References

1. NIST Post-Quantum Cryptography Standardization: https://csrc.nist.gov/Projects/post-quantum-cryptography
2. Kyber Algorithm Specification: https://pq-crystals.org/kyber/
3. OWASP Cryptographic Storage Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html
4. RFC 9980, Post-Quantum Cryptography in OpenPGP: https://www.rfc-editor.org/rfc/rfc9980.html
