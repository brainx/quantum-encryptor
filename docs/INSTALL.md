# Detailed Installation Guide

This guide covers local installation for the Quantum Encryptor application.

## Prerequisites

- Python 3.10 through 3.13
- pip
- Native Open Quantum Safe `liboqs`
- `liboqs-python`, installed from `requirements.txt`
- C/C++ build tools and CMake if you build `liboqs` from source

The application checks for a native `liboqs` shared library before importing the Python wrapper. This prevents startup, tests, and imports from unexpectedly cloning or building native code.

## Python Environment

Create and activate a virtual environment from the project root:

```bash
python3.13 -m venv .venv
. .venv/bin/activate
```

Install runtime dependencies:

```bash
pip install -r requirements.txt
```

For a reproducible runtime install with package hashes:

```bash
pip install --require-hashes -r requirements-lock.txt
```

For development and verification:

```bash
pip install -r requirements-dev.txt
```

The test and quality checks support Python 3.10 through 3.13. Use Python 3.11 or newer for `pip-audit` and Python 3.13 for the Sphinx documentation tools. The development requirements omit these tools on older interpreters to keep their dependencies compatible with the patched versions of filelock and docutils.

For reproducible development installs on Python 3.13:

```bash
pip install --require-hashes -r requirements-dev-lock.txt
```

Regenerate the lock files only after intentionally changing dependency inputs. Lock generation is canonical on Ubuntu 24.04 x86-64 with Python 3.13.15, pip 26.2.2, pip-tools 7.6.2, packaging 26.4, build 1.6.1, click 8.5.1, pyproject-hooks 1.2.0, setuptools 84.2.1, wheel 0.48.0, Node 22.23.1, and npm 10.9.8. Use an isolated environment with those exact versions, then run:

```bash
CUSTOM_COMPILE_COMMAND='pip-compile --generate-hashes --output-file=requirements-lock.txt requirements.txt' \
  PIP_TOOLS_CACHE_DIR=.cache/pip-tools \
  python -m piptools compile --generate-hashes --output-file=requirements-lock.txt requirements.txt

CUSTOM_COMPILE_COMMAND='pip-compile --allow-unsafe --generate-hashes --output-file=requirements-dev-lock.txt requirements-dev.txt' \
  PIP_TOOLS_CACHE_DIR=.cache/pip-tools \
  python -m piptools compile --allow-unsafe --generate-hashes --output-file=requirements-dev-lock.txt requirements-dev.txt

npm install --package-lock-only --ignore-scripts --no-audit --no-fund
python scripts/check_dependency_locks.py
```

The checker regenerates temporary copies and fails if any committed lock differs; it never rewrites repository files. The development lock uses `--allow-unsafe` so build tooling dependencies such as `pip` and `setuptools` are pinned when they are part of the resolved toolchain.

Review Flake8, pycodestyle, Pyflakes, and mccabe updates together. Dependabot groups this family across major, minor, and patch releases because a Flake8 minor release can require a Pyflakes major release. Regenerate the development lock with the canonical toolchain and keep the lock consistency check passing before merging; grouping alone does not guarantee compatible versions.

## Native liboqs

Install `liboqs` separately and make sure the shared library is visible to the dynamic linker. If it is not installed in a standard library path, set `OQS_INSTALL_PATH` to the install prefix:

```bash
export OQS_INSTALL_PATH=/path/to/liboqs/install
```

The prefix should contain one of these shared-library locations:

- `lib/liboqs.so` or `lib/liboqs.dylib`
- `lib64/liboqs.so`
- `bin/oqs.dll` or `bin/liboqs.dll`

### Build From Source

Use the current Open Quantum Safe `liboqs` build instructions for your platform. A typical Unix-like source build is:

```bash
git clone --depth=1 https://github.com/open-quantum-safe/liboqs.git
cd liboqs
cmake -S . -B build -DBUILD_SHARED_LIBS=ON -DCMAKE_INSTALL_PREFIX=/path/to/liboqs/install
cmake --build build --parallel
cmake --install build
```

Then return to the project root and export `OQS_INSTALL_PATH` as shown above.

## Start The App

Use the project wrapper:

```bash
./start.sh
```

The default local address is `127.0.0.1:4000`. Override the port with:

```bash
PORT=4001 ./start.sh
```

Use `PYTHON` to force a specific interpreter:

```bash
PYTHON=.venv/bin/python ./start.sh
```

## Verify Installation

Run the test wrapper:

```bash
PYTHON=.venv/bin/python ./test.sh
```

When native `liboqs` is not available, backend-dependent tests are skipped and non-backend validation still runs. With native `liboqs` available, the key generation and file encryption/decryption tests exercise the real OQS path.

You can also check the available KEM mechanisms directly:

```python
import oqs

getter = getattr(oqs, "get_enabled_kem_mechanisms", None)
if getter is None:
    getter = oqs.get_enabled_KEM_mechanisms

enabled = set(getter())
print("new encryption ready:", "ML-KEM-768" in enabled)
print("legacy Kyber archive support:", "Kyber768" in enabled)
```

## Troubleshooting

### Native liboqs Not Found

If the app reports that the post-quantum backend is not ready:

1. Confirm `liboqs` was built with shared libraries enabled.
2. Confirm `OQS_INSTALL_PATH` points to the install prefix, not directly to `lib/`.
3. Re-run `PYTHON=.venv/bin/python ./test.sh`.

### Unsupported Algorithm

New key generation and encryption require exact `ML-KEM-768` support. `Kyber768` is distinct and optional; it is used only to recover authenticated archives written through the older ambiguous hybrid-suite label. If ML-KEM-768 is unavailable, rebuild or install a `liboqs` version that enables it.
