# Quantum Encryptor

A post-quantum cryptography tool for file encryption. New files combine ML-KEM-768 and X25519 key establishment with AES-256-GCM so confidentiality does not depend on either key-establishment component alone.

![Quantum Encryption](https://img.shields.io/badge/Encryption-Post--Quantum-blue)
![Python Version](https://img.shields.io/badge/Python-3.10--3.13-green)
![CI](https://github.com/brainx/Quantum-Encryptor/actions/workflows/ci.yml/badge.svg)

<p align="center">
  <a href="docs/SCREENSHOTS.md">
    <img
      src="docs/screenshots/custom-web-address-book.png"
      alt="Quantum Encryptor ready to review two verified recipients and the output filename"
      width="900"
    >
  </a>
</p>

<p align="center">
  <strong>Local file encryption with recipient groups, fingerprint checks, and a review before each job.</strong>
</p>

## Features

- **Post-Quantum/Traditional Security**: Combines ML-KEM-768 with X25519 so confidentiality does not depend on one key-establishment algorithm
- **Authenticated File Encryption**: Derives AES-256-GCM keys from both ML-KEM and X25519 shared secrets
- **Password-Protected Keys**: Private keys are always encrypted with scrypt-derived AES-256-GCM keys
- **Public-Key Fingerprints**: Full versioned SHA3-256 identifiers support independent public-key comparison
- **Expected Recipient Checks**: Optionally require an independently obtained fingerprint before single-file, batch, large-file, or CLI encryption; the backend rejects a different public key
- **File review** shows the selected files, output names and recipient fingerprints or private-key filename before you confirm
- **Recipient address book** lets you reuse public keys and groups in one tab after checking fingerprints with their owners
- **Multi-recipient encryption** lets up to 16 recipients open the same encrypted file independently
- **Batch encryption** processes up to 25 files for the same recipients with per-file results, cancellation, and explicit downloads
- **Batch Decryption**: Restore up to 25 encrypted files with one private key and password, retaining successful results when another file fails
- **Private-Key Password Changes**: Download a newly password-protected copy of the same private key without replacing your public key or re-encrypting existing files
- **Public-Key Recovery**: Recover the public PEM from an unlocked private key and check whether a supplied public key matches
- **File Verification**: Inspect encrypted-file metadata and authenticate an entire file without downloading its plaintext
- **Batch Verification**: Authenticate up to 25 encrypted files with one key, retain individual results, and explicitly download an unsigned JSON report without plaintext
- **CLI Key Maintenance**: Recover a public key or change a private-key password with environment-based passwords and atomic workspace output
- **Encrypted Folder Backups**: Protect a directory tree in one authenticated backup and restore it into a new folder, preserving file contents, relative paths, and empty directories
- **Large-file CLI**: Encrypt, decrypt, inspect, and verify files up to 1 GiB using bounded buffers and authenticated, atomic output
- **Large-file Web Jobs**: Encrypt, decrypt, and verify up to 1 GiB with upload progress, cancellation, expiring temporary results, and explicit downloads
- **PEM Key Format**: Keys stored in PEM-like format with quantum algorithm extensions

## Screenshots

The [screenshot gallery](docs/SCREENSHOTS.md) shows single and multi-recipient encryption, a completed large-file job, and mobile key inspection using sample files and disposable keys.

<p>
  <a href="docs/SCREENSHOTS.md#custom-web-encrypt-workflow">
    <img src="docs/screenshots/custom-web-encrypt-workflow.png" alt="Custom web encrypt workflow" width="64%">
  </a>
  <a href="docs/SCREENSHOTS.md#custom-web-mobile-inspect">
    <img src="docs/screenshots/custom-web-mobile-inspect.png" alt="Custom web mobile key inspection workflow" width="32%">
  </a>
</p>

![Completed large-file encryption with an explicit result download](docs/screenshots/custom-web-large-file-result.png)

See [docs/SCREENSHOTS.md](docs/SCREENSHOTS.md) for the dedicated screenshot page.

## Project Documentation

- [Security policy](SECURITY.md)
- [Security design notes](docs/SECURITY.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Release checklist](docs/RELEASE_CHECKLIST.md)
- [Changelog](CHANGELOG.md)

## Requirements

- Python 3.10 through 3.13
- Open Quantum Safe native `liboqs` shared library
- Open Quantum Safe `liboqs-python` wrapper, which imports as `oqs`
- Python dependencies listed in `requirements.txt`
- Node.js 22.22.2+, 24.15.0+, or 26+ and npm for building and testing the custom web UI
- Optional hash-locked installs from `requirements-lock.txt` or `requirements-dev-lock.txt`

## Installation

1. Clone the repository:
   ```bash
   git clone https://github.com/brainx/Quantum-Encryptor.git
   cd Quantum-Encryptor
   ```

2. Create a virtual environment (recommended):
   ```bash
   python -m venv venv
   source venv/bin/activate  # On Windows: venv\Scripts\activate
   ```

3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   npm ci
   ```

   For a reproducible runtime install with pinned hashes:
   ```bash
   pip install --require-hashes -r requirements-lock.txt
   ```

4. Install or expose native `liboqs`.

   The app checks for a native `liboqs` shared library before importing `liboqs-python`, so startup and tests do not trigger wrapper auto-install side effects. If `liboqs` is not installed in a standard library path, set `OQS_INSTALL_PATH` to the install prefix that contains `lib/`, `lib64/`, or `bin/`.

   ```bash
   export OQS_INSTALL_PATH=/path/to/liboqs/install
   ```

## Usage

1. Start the application:
   ```bash
   ./start.sh
   ```

   The custom web app builds the frontend and serves its UI and API at exactly `http://127.0.0.1:4000` by default. `PORT` selects the one trusted local UI/API authority; `localhost`, IPv6 and other loopback addresses, and sibling ports are not aliases for it. Set `PORT` to choose a different local development authority:
   ```bash
   PORT=4001 ./start.sh
   ```

   Set `PYTHON` if you want the wrapper scripts to use a specific interpreter:
   ```bash
   PYTHON=.venv/bin/python ./start.sh
   PYTHON=.venv/bin/python ./test.sh
   ```

   Keep `./start.sh` as the normal path. For frontend development, explicitly opt both processes into the one additional Vite authority, `http://127.0.0.1:4001`, and its `/api` proxy:
   ```bash
   QUANTUM_ENCRYPTOR_ENABLE_VITE_DEV=1 SKIP_WEB_BUILD=1 ./start.sh
   QUANTUM_ENCRYPTOR_ENABLE_VITE_DEV=1 npm run dev
   ```

   The switch must be set to exactly `1` for both processes; any other value leaves the Vite authority and proxy disabled.

2. Open the local web interface. On a narrow screen, open the navigation menu first.
   - **Encrypt**, **Decrypt** and **Verify** each offer **Single**, **Batch** (up to 25 files) and **Large file** (one file up to 1 GiB).
   - **My keys** lets you generate a key pair, inspect a key, recover a public key or change a private-key password.
   - **Recipients** lets you [check public keys and create groups](#recipient-address-book) for reuse in this tab.

3. For file operations, select the files and keys, then choose **Review encryption**, **Review decryption** or **Review verification**. Check the filenames and every recipient fingerprint or the private-key filename. Use **Edit selection** to go back, or confirm to start. The local service may already have inspected the selected keys or encrypted file before review.

### Local-only interface privacy

The custom interface processes selected files through the local Python service at `127.0.0.1`. It does not write generated keys to persistent web storage, collect telemetry, or load remote fonts or remote application assets. The UI does not display plaintext previews, passwords, private-key content, or the local API token.

Every `/api/*` response, including generated-key JSON, errors, middleware rejections, framework-generated 500 responses, and file downloads, is marked `Cache-Control: no-store` and `Pragma: no-cache`; static application assets keep their normal cache policy. These directives ask conforming HTTP caches not to retain API responses, but they are not secure deletion.

The web app keeps its generated-result references in the current tab's in-memory UI state. Save both files before clearing the result or leaving, reloading, or closing the page because those actions may lose the in-app result. Downloaded files are separate copies controlled by the browser, operating system, and destination. While the PEMs remain in the app, it requests the browser's standard leave-page warning. The browser controls whether that warning appears and its wording. Explicit clearing drops the app's React references but cannot zeroize managed memory. Browser history may instead suspend the document in the back/forward cache and later restore the same tab state.

### Public-key fingerprints

Successful key generation and validated public-key inspection return a complete fingerprint in the form `QE1-SHA3-256:<64 lowercase hexadecimal characters>`. Under **My keys**, **Generate keys** shows the fingerprint for a new pair and **Inspect key** shows it for a validated public key. **Encrypt** shows each recipient's fingerprint before encryption. Compare the entire value with the key owner over an independently authenticated channel, separate from the channel that delivered the key.

For a public key you select directly in any **Encrypt** mode, paste the independently obtained value into **Expected recipient fingerprint (optional)**. A malformed or different value blocks submission. The local service checks the supplied fingerprint against the actual key before encryption. Changing the selected key file keeps your expectation. With multiple recipients, the app fills any missing expectations from key inspection when submitting the request. This catches changes after inspection but cannot replace an independent comparison. Expected fingerprints and address book selection require a local service that supports fingerprint checks.

For the CLI, add `--expected-recipient-fingerprint "$RECIPIENT_FINGERPRINT"` to `encrypt`, where `RECIPIENT_FINGERPRINT` contains the independently obtained complete value. A malformed or mismatching expectation fails before creating an output or replacing an existing destination.

A matching fingerprint identifies the same validated algorithm label and canonical public-key bytes. It does not prove the owner's identity or control of the private key, certify that the key is trustworthy, or protect a comparison performed through the same compromised channel. Fingerprints are public identifiers and do not change the PEM or encrypted-file formats. Metadata-only inspection of an encrypted private key omits the fingerprint because deriving it requires an authenticated password unlock.

### Recipient address book

The address book keeps public keys, names, verification choices and groups in memory in the current tab. **Keep the original public PEM files.** The app does not save the address book across reloads or tab closures, even when large-file refresh recovery is enabled.

1. Open **Recipients → People → Add key**. Select a public PEM file and enter a display name. If your browser supports QR decoding, **QR image** also accepts a PNG or JPEG containing one QR code with the full public PEM. The app reads the image locally without requesting camera access or opening links.
2. Compare the full fingerprint with the owner over a separate trusted channel, such as a call to a known number. Confirm the comparison and choose **Save recipient**. If you save without checking, the entry stays unavailable for selection. Open it later, complete the check and choose **Mark as verified**.
3. To reuse a set of people, choose **Groups → New group**, give it a name, select verified members and choose **Save group**.
4. In any **Encrypt** mode, open **Address book**, choose people or groups and select **Use selection**. The app keeps manually selected keys and checks each saved key against the fingerprint you confirmed. Review the final list before encrypting.

**Verified** records your own comparison. If a recipient changes keys, open their entry under **Recipients** and choose **Replace key**. Compare the new fingerprint with the owner before choosing **Accept replacement**. This updates their key in every group in this tab.

### Sharing a file with multiple recipients

Each recipient generates a key pair, keeps their private key and password, and sends you only their public PEM. Confirm each fingerprint with its owner over a separate trusted channel. In **Encrypt**, choose a group from **Address book**, select multiple public PEM files together or choose [**Add recipient**](docs/SCREENSHOTS.md#multiple-recipients). Review the list, encrypt and send the same downloaded file to everyone. The app does not distribute keys or files.

Each recipient can open the same `.pqc` file with their own private key and password. **Include your own public key if you need access.** Everyone gets the whole file. Removing someone from a future encryption cannot revoke their access to an existing copy.

One public key still produces a version 4 file. Two to sixteen distinct keys produce version 5, which encrypts the data once and protects the file key separately for each recipient. The header reveals the recipient count and omits names and public-key fingerprints. Every recipient needs a version 5 reader. Decrypt and verify work as usual.

For the CLI, first check that `python -m pqc_agent_tools health --json` reports `multi_recipient_format_version` of `5`. **Older CLIs can silently keep only the last repeated key.** Repeat `--public-key` for `encrypt` or `backup-directory`. If supplying trusted fingerprints, give one per key in the same order.

```sh
python -m pqc_agent_tools encrypt --input data/message.txt \
  --public-key keys/alex.pem --public-key keys/sam.pem \
  --expected-recipient-fingerprint "$ALEX_FINGERPRINT" \
  --expected-recipient-fingerprint "$SAM_FINGERPRINT" \
  --output data/shared.pqc
```

Confirm that the JSON result reports `format_version` of `5` and the intended `recipient_count` before sharing the file. See [the API reference](docs/API.md) for request fields and format details.

## Verification

Run the Python test suite:

```bash
./test.sh
```

Run the custom frontend checks:

```bash
npm run test:unit
npm run check
npm run build
```

With the app already running on `127.0.0.1:4000`, run the browser smoke test:

```bash
npm run ui-smoke
```

The UI smoke test writes ignored screenshots under `tmp/ui-smoke/`.

When a native `liboqs` installation is available to the running app, also run the real browser encryption round trip:

```bash
npm run ui-native
```

Do not treat the browser smoke test as proof that the native cryptographic backend is installed; it verifies the built interface against the local API contract. `npm run ui-native` verifies key generation, recipient checks, encryption/decryption, key recovery/password changes, file verification, and large-file jobs through the available native backend. To refresh the committed screenshots during that same run, use `npm run ui-native -- --screenshots`. See [the screenshot capture notes](docs/SCREENSHOTS.md#refreshing-the-images).

### Key Generation

1. Choose **My keys → Generate keys**.
2. Enter and confirm a strong private-key password, then choose **Generate key pair**.
3. Download both files before clearing the result or leaving the page.
4. Share your public key and confirm its complete fingerprint through a separate trusted channel.

### File Encryption

1. Choose **Encrypt → Single** and select the file to protect.
2. Choose recipients from the [address book](#recipient-address-book) or select their public PEM files and [check their fingerprints](#public-key-fingerprints).
3. Keep or change the output filename and choose **Review encryption**.
4. Check the output name and every recipient, then choose **Encrypt file**. On success, the browser starts downloading the encrypted file.

### File Decryption

1. Choose **Decrypt → Single** and select the encrypted `.pqc` file.
2. Select your encrypted private PEM file and enter its password.
3. Keep or change the output filename and choose **Review decryption**.
4. Check the filenames and choose **Decrypt file**. On success, the browser starts downloading the plaintext.

### Batch Encryption

1. Choose **Encrypt → Batch** and select or drop up to 25 files. Their combined plaintext size must fit the displayed file limit (100 MiB by default).
2. Choose **Address book** or select public PEM files and check their fingerprints. Every recipient can open every file in the batch.
3. Choose **Review encryption**, check the files and recipients, then choose **Encrypt batch**. Files run one at a time, with separate progress and error states. A failed file does not discard successful results or automatically retry the failed request.
4. Download each completed result. Batch output names retain the original extension, such as `report.pdf.pqc`; duplicate names receive a numeric suffix.
5. Choose **Clear batch** when finished. Results live only in the current tab; there is no persistent batch history or server-side recovery.

**Cancel batch** stops scheduling further files and aborts the active browser request. Native work already running may still finish on the server. Completed results remain available for download. If starting a download fails, retry that download without re-encrypting the file. The interface reports when a download starts; the browser determines whether it finishes. Navigation and page-leave warnings help protect results whose downloads have not been started, but browser-controlled warnings cannot guarantee recovery after a crash or forced close.

### Batch Decryption

Choose **Decrypt → Batch**, select up to 25 encrypted files within the displayed combined-size limit, and supply the encrypted private key and its password. Choose **Review decryption**, check the list, then choose **Decrypt batch**. The app inspects key metadata before starting. Only authenticated decryption confirms a match to each file. Compatible legacy decryption keys remain supported.

Files are processed sequentially. A corrupt file or a file for another recipient shows its own error while successful results remain available. Download each result explicitly, then choose **Clear batch** to release the tab's plaintext references. Downloads can be retried without decrypting again. The password field is cleared when the batch starts; the active operation retains the password until it finishes or cancellation settles. Cancellation stops queued files and aborts the active browser request, but native work already running may still finish.

Decrypted files are sensitive plaintext. The app warns before navigating away while any plaintext result is retained, even if its download has started. Clearing results cannot guarantee memory zeroization or remove copies already downloaded by the browser.

### Change a Private-Key Password

1. Choose **My keys → Change password** and upload your encrypted private PEM key.
2. Enter its current password, then enter and confirm a different new password that meets the displayed policy.
3. Choose **Change key password** and download the updated encrypted private key. The displayed public-key fingerprint identifies the same key pair; existing ciphertext and the public key remain compatible.
4. Test the downloaded key with the new password before replacing any original copies. Choose **Clear updated key** to release the result from the tab.

This uses the existing scrypt/AES-GCM private-key format with fresh salt and nonce, and does not require a native post-quantum backend. It creates a separate download and does not overwrite the uploaded file. Copies protected with the old password still work with that password; this operation does not revoke old copies or recover a lost password.

The local API exposes `POST /api/keys/change-password` with multipart fields `private_key`, `current_password`, and `new_password`. Its JSON response contains the updated encrypted `privatePem`, `privateFilename`, `kem`, and authenticated `publicKeyFingerprint`. Health advertises support through `supportsKeyPasswordChange`.

### Public-Key Recovery and Pair Checking

Choose **My keys → Recover public key**, upload the encrypted private PEM, and enter its password. Optionally select a public PEM to compare. Recovery authenticates the private-key envelope, reconstructs its embedded or derived public key, and offers an explicit public-key download. The exact algorithm label and canonical public-key bytes are preserved, including compatible legacy key formats. A comparison reports whether both keys represent the same algorithm and public material. It does not certify their owner's identity. Compare the displayed fingerprint through a trusted channel when sharing the recovered key.

Recovery does not require the native post-quantum backend, change the private key, or recover a forgotten password. The password field is cleared when the request starts. `POST /api/keys/recover-public` accepts multipart `private_key`, `password`, and optional `public_key`; it returns `publicPem`, `publicFilename`, `kem`, `publicKeyFingerprint`, and `matchesSuppliedPublicKey` (`null` when no comparison was requested). Health advertises `supportsPublicKeyRecovery`.

### Encrypted-File Inspection and Verification

Choose **Verify → Single** and select an encrypted file. Inspection reads its format version, algorithm, and container sizes without a private key or native backend. These values remain unauthenticated until verification succeeds. To verify, select the matching encrypted private PEM, enter its password, choose **Review verification** and confirm with **Verify file**. Success reports the authenticated byte count and recipient fingerprint. Corruption, a different key or an incorrect password produces an error. Empty files are valid. Changing an input clears the previous result.

Verification requires the native backend and decrypts the bounded file in local service memory before discarding plaintext references. It returns no plaintext to the browser and initiates no download. It does not identify the sender or guarantee secure erasure of process memory. The password field is cleared when the request starts. Leaving the workflow aborts the browser request, although work already running in the local service may finish.

`POST /api/files/inspect` accepts multipart `file` and returns `authenticated: false` with a `metadata` object. `POST /api/files/verify` accepts `file`, `private_key`, and `password`; a successful report contains `verified: true`, `kem`, `formatVersion`, `bytesVerified`, and `publicKeyFingerprint`. Health advertises `supportsFileVerification`. Both use the existing encrypted-file size limit.

These endpoints follow the existing local API authentication, exact-origin, no-store, and upload-cleanup rules. Password changes, public-key recovery, file inspection, and file verification share one worker admission slot, retained until the operation finishes even if its HTTP request is cancelled. Busy requests receive `429` with `Retry-After: 1`; passwords are bounded to 4096 UTF-8 bytes and PEM files to the advertised limit.

### Batch Verification

Choose **Verify → Batch**, select up to 25 encrypted files within the displayed combined-size limit, then supply one encrypted private key and its password. Choose **Review verification**, check the filenames and choose **Verify batch**. The service authenticates files sequentially without returning plaintext. Each file receives its own result. A damaged file or one encrypted for another key does not discard successful checks or automatically retry a request. The password field clears when the batch starts.

**Cancel batch** stops queued files and aborts the active browser request; native work already running may still finish. Once requests settle, **Download verification report** exports the successful, failed, and cancelled results as JSON. The report includes filenames, sizes, and authenticated metadata for successful files. It contains no file contents, keys, or passwords, but filenames and recipient fingerprints may still be sensitive. Reports are unsigned local records, not portable proofs of authenticity or sender identity. There is no saved history: download the report or choose **Clear batch** before leaving.

## Encrypted folder backups (macOS and Linux)

The CLI can protect a whole directory tree as one `.pqc` file using the existing hybrid encryption format. File names and the directory structure are inside the encrypted payload. Recovery authenticates the entire container and validates the archive before creating a private staging directory; the finished tree becomes visible at the destination in one atomic operation.

```bash
python -m pqc_agent_tools backup-directory \
  --input documents --public-key keys/recipient-public.pem \
  --output backups/documents.pqc

export PQC_PRIVATE_KEY_PASSWORD='<private-key-password>'
python -m pqc_agent_tools restore-directory \
  --input backups/documents.pqc --private-key keys/recipient-private.pem \
  --output restored-documents
```

All paths are workspace-relative. Create the output's parent directory first. The backup must be outside its source directory; an existing backup requires `--overwrite`. Restoration always requires a new, absent destination: it never merges with or overwrites an existing folder. Add `--expected-recipient-fingerprint "$RECIPIENT_FINGERPRINT"` to require an independently verified recipient before backup work starts.

Backups support regular files and directories, including empty ones, with at most 10,000 entries and a 1 GiB uncompressed ZIP archive including metadata. `--max-file-bytes` lowers that limit. Paths are normalized to NFC Unicode and must fit 1,024 UTF-8 bytes, 32 levels, and 255 bytes per component. Case/normalization collisions, traversal, symbolic links, special files, and unsupported ZIP features are rejected. Restored directories are owner-only (`0700`) and files are `0600`; original permissions, timestamps, ownership, ACLs, extended attributes, and hard-link relationships are not restored.

The implementation uses a strict, uncompressed ZIP profile inside the unchanged PQC container. Existing `verify-file` can authenticate the encrypted backup; `restore-directory` additionally checks its archive structure. Keep source applications quiet while making a backup; this is not a filesystem snapshot. Packing and recovery use bounded buffers and private temporary files, which require additional disk space and may contain plaintext. Cleanup releases those files but does not securely erase storage. A failed authentication, invalid archive, or interruption before publication leaves the destination absent. If an interruption or sync failure occurs just after publication, the CLI preserves the restored folder and reports `output_durability_failed`. Verify the folder before retrying. Atomic folder restoration is supported on macOS and Linux and fails closed on other platforms.

## Large files

Choose **Encrypt**, **Decrypt** or **Verify**, then **Large file** for one file up to 1 GiB. Select the file and recipients for encryption, or the encrypted file, private key and password for decryption or verification. Review the selection and confirm the operation. The app shows upload and processing progress and clears the password field when you start. For encryption and decryption, choose **Download result** to stream the output from the local service. Verification returns an authentication report without a plaintext download.

One large-file job can be retained at a time. **Cancel operation** requests cancellation; wait for cleanup to finish before choosing **Clear temporary files**. Completed results remain downloadable until cleared or until the 15-minute deadline measured from reservation. Expiry also cancels unfinished jobs. Closing or losing the tab may leave a job until automatic expiry. Temporary files use private, automatically removed storage; decrypted results occupy disk until cleared or expired, including after a download. Allow roughly three times the selected file size plus a small reserve in the system temporary directory. Deleting files is not secure erasure.

Refresh recovery is optional and off by default. Without it, leaving the workflow asks the service to cancel the job and release the slot when active processing or downloads finish. Enable recovery before starting to retain that job across refreshes and navigation. Clearing the job or confirming its expiry resets the choice. Only its opaque ID is saved under a versioned `sessionStorage` key; filenames, keys, passwords, and results are never stored there. If saving fails, default cleanup remains enabled. Returning checks live status before offering a download. Interrupted uploads and unstarted operations require cleanup and reselected inputs; recovery never automatically repeats them.

Recovery does not extend the deadline or survive a service restart. Closing a tab may lose its reference, while browser session restoration may restore it. Duplicated tabs may share one job; clearing it affects both. Use **Clear temporary files** when finished, especially after decryption. Recovery is not a backup or secure-erasure control.

Cryptographic work runs on a single background worker. Other expensive operations return a retryable busy response while a job is reserved or running; health and key inspection remain available. A completed retained result releases the cryptographic worker, although it must be cleared before reserving another large-file job. Jobs are local, process-owned, and are not resumable across service restarts.

## Automation Usage

The CLI file commands process payloads in 1 MiB blocks with a 1 GiB plaintext limit. Use `--max-file-bytes BYTES` on `encrypt`, `decrypt`, `inspect-file`, or `verify-file` to enforce a smaller limit. The existing web workflows and bytes-based Python APIs retain their 100 MiB limit. Encrypted-container limits additionally allow bounded header and authentication overhead; older clients still reject files above their own size limit even though the file format is unchanged.

Streaming decryption first snapshots ciphertext into private temporary storage and authenticates the complete snapshot while discarding plaintext. Only then does it decrypt the same snapshot into a private staged output. The requested destination is published atomically after finalization; failures before publication leave any existing destination unchanged. A directory-sync failure after publication returns `output_durability_failed`: the output exists, but its crash durability could not be confirmed, so verify it before retrying. Decrypted output uses POSIX mode `0600`. Ciphertext snapshots and staged plaintext consume temporary disk space; cleanup releases files but cannot guarantee secure erasure, and a forced termination can leave a staged output file. Allow free disk space for the snapshot and output in addition to the source file.

Automation tools can use the deterministic JSON CLI instead of driving the browser interface. Run commands from the repository workspace and pass only workspace-relative paths. Absolute paths, `..` traversal, symlink escapes, and accidental output overwrites are rejected. Even with `--overwrite`, an output cannot replace a key supplied to that command, including a comparison key. Use distinct names for generated public and private keys, even on case-sensitive systems.

```bash
mkdir -p keys data

python -m pqc_agent_tools health --json

export PQC_PRIVATE_KEY_PASSWORD='<strong-private-key-password>'
python -m pqc_agent_tools generate-keys \
  --public-out keys/agent-public.pem \
  --private-out keys/agent-private.pem

python -m pqc_agent_tools inspect-key --key keys/agent-public.pem
python -m pqc_agent_tools inspect-key --key keys/agent-private.pem
python -m pqc_agent_tools inspect-key \
  --key keys/agent-private.pem \
  --password-env PQC_PRIVATE_KEY_PASSWORD

python -m pqc_agent_tools encrypt \
  --input data/message.txt \
  --public-key keys/agent-public.pem \
  --output data/message.pqc

python -m pqc_agent_tools inspect-file --input data/message.pqc
python -m pqc_agent_tools verify-file \
  --input data/message.pqc \
  --private-key keys/agent-private.pem

python -m pqc_agent_tools decrypt \
  --input data/message.pqc \
  --private-key keys/agent-private.pem \
  --output data/message.decrypted.txt

python -m pqc_agent_tools recover-public-key \
  --private-key keys/agent-private.pem \
  --compare-public-key keys/agent-public.pem \
  --output keys/recovered-public.pem

export PQC_NEW_PRIVATE_KEY_PASSWORD='<different-strong-private-key-password>'
python -m pqc_agent_tools change-key-password \
  --private-key keys/agent-private.pem \
  --new-password-env PQC_NEW_PRIVATE_KEY_PASSWORD \
  --output keys/updated-private.pem
```

The installed console entry point is equivalent:

```bash
quantum-encryptor-agent health --json
```

The CLI prints JSON only and never includes plaintext, private keys, passwords, raw file bytes, or absolute local paths in its output. Private-key generation, decryption, and verification read passwords from the environment variable named by `--password-env`, defaulting to `PQC_PRIVATE_KEY_PASSWORD`. `inspect-key` remains metadata-only for an encrypted private key unless `--password-env NAME` is explicitly supplied; after a successful authenticated unlock it returns the corresponding `public_key_fingerprint`.

`recover-public-key` and `change-key-password` also read the current password through `--password-env`, and work without native liboqs. Recovery optionally compares the supplied public key and reports `matches_supplied_public_key`; a mismatch does not prevent recovering the correct public key. Password changes preserve the key pair and fingerprint, accept authenticated older passwords for migration, and require a different new password meeting the current strength policy. Both commands require a separate output path, even with `--overwrite`, and publish output atomically. Updated private keys use POSIX mode `0600`. Test the new copy before replacing an original: changing a password does not revoke old copies or recover a forgotten password.

## Security Considerations

- New files use version 4 for one recipient and version 5 for multiple recipients. Both use `ML-KEM-768+X25519-v2` and authenticate the complete header as AES-GCM associated data
- New encrypted private-key PEM files require `PQC-Key-Format: 3`; private-key metadata, hybrid suite, KDF parameters, salt, and nonce are authenticated as AES-GCM associated data
- Authenticated format-v3 files and `PQC-Key-Format: 2` ML-KEM private keys remain decrypt-only for migration; encryption never silently downgrades
- Private keys must be password protected with scrypt-derived AES-256-GCM keys; unencrypted private keys and legacy encrypted private-key PEM metadata are rejected by default
- Private-key passwords require at least 16 characters, at least 5 unique characters, and must not match known weak values
- Decryption requires an exact private-key/container suite match. The ambiguous legacy `ML-KEM-768+X25519` suite is decrypt-only and selects ML-KEM or Kyber only after AES-GCM authentication succeeds; v3 uses its exact stored KEM identity
- Existing v2 ML-KEM private keys can decrypt authenticated v3 files, but creating new encrypted files requires generating a new composite key pair; re-encrypt migrated data with that new public key
- Legacy hybrid public keys must be regenerated before encryption; they are never relabeled or reused as current-suite keys
- Public-key fingerprints cover the exact algorithm label and canonically validated public-key bytes. Compare the complete value over an independently authenticated channel; a fingerprint is not a certificate, signature, or proof of key ownership
- Encrypted private-key metadata never claims a fingerprint before password authentication. The CLI derives the corresponding public fingerprint only after a successful opt-in unlock and canonical private-key validation
- PEM/key reads are capped at 128 KiB before parsing; POSIX workspace inputs use descriptor-anchored, no-follow reads, and reads remain bounded even if a file changes during the operation
- **Single** and **Batch** process up to 100 MiB of plaintext in memory by default, with additional space for encrypted container overhead. **Large file** uses temporary disk storage and supports up to 1 GiB
- State-changing local web API requests require a per-process API token. Browser cookie requests require an exact allowed `Origin` that equals the direct `Host`; clients without an `Origin` header must send `X-Quantum-Encryptor-Token`, and an invalid header never falls back to the cookie. `GET /api/health` issues the cookie only for an allowed direct `Host` and, when present, a matching `Origin`; forwarding headers are not trusted
- Generated-key cache and leave-page guards reduce accidental retention or loss but do not protect against developer tools, browser extensions, or malicious local software. Browser and operating-system settings determine downloaded private-key file permissions; the web app cannot guarantee POSIX mode `0600`.
- The local agent CLI accepts only workspace-relative paths, returns machine-readable JSON without secret material, and writes private keys plus decrypted outputs with owner-only permissions on POSIX systems; non-overwrite output creation uses exclusive file creation
- Native `liboqs` is loaded lazily and missing backend support disables key generation/encryption instead of crashing the app
- CI runs Python formatting, linting, type checks, unit tests, custom web UI build/type checks, API client tests, browser UI smoke, isolated installed-wheel checks, Python/npm dependency audits, locked runtime install, and a native `liboqs` integration test job pinned to the matching 0.17.0 release commit. The CodeQL workflow scans every PR to `main`, including dependency-only changes.
- See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for repository trust boundaries, assets, abuse cases, and invariants
- **Disclaimer**: This software has not undergone an independent security audit and should be reviewed before production use

## Project Structure

- `crypto_config.py` - Configuration parameters for cryptographic operations
- `crypto_core.py` handles key generation, hybrid key operations and in-memory encryption
- `crypto_container.py` handles shared file headers and recipient key wrapping for both in-memory and streaming operations
- `crypto_stream.py` and `crypto_archive.py` handle bounded file processing and directory backups
- `api_app.py` serves the local API and web UI. `api_uploads.py` bounds multipart input and `api_recipients.py` validates recipient keys for uploads and jobs
- `pqc_agent_cli.py` handles command parsing and JSON output for the operations in `pqc_agent_tools.py`
- `web/src/app/` separates engine status, navigation warnings and the active workflow
- `web/src/components/ReviewForm.tsx` shows the files and keys for confirmation across all file modes
- `web/src/features/recipients/` manages the current tab's address book, public-key checks and group selection
- `web/src/components/RecipientFields.tsx` and `web/src/hooks/useRecipients.ts` share key selection and fingerprint checks across encryption screens
- `package.json` / `vite.config.ts` - Frontend build configuration
- `ui_helpers.py` - UI-safe filename helpers
- `start.sh` - Local application startup script
- `test.sh` - Test runner
- `requirements-lock.txt` / `requirements-dev-lock.txt` - Hash-locked runtime and development dependency sets
- `pyproject.toml` / `setup.py` - Packaging metadata

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Acknowledgments

- [Open Quantum Safe](https://openquantumsafe.org/) for liboqs implementation
- [NIST](https://www.nist.gov/pqcrypto) for leading the post-quantum cryptography standardization effort
