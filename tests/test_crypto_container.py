"""Compatibility and authenticated publication checks for multi-recipient files."""

import hashlib
import io
import struct

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from crypto_config import cfg
from crypto_container import read_header
import crypto_core as core
import crypto_stream as streaming


def key_pair(index):
    seed = bytes([index]) * 32
    public = bytes(cfg.MLKEM768_PUBLIC_POLY_BYTES) + seed
    private = bytes(cfg.MLKEM768_PKE_PRIVATE_KEY_BYTES) + public + hashlib.sha3_256(public).digest() + bytes(32)
    ephemeral = X25519PrivateKey.generate()
    return ephemeral.public_key().public_bytes_raw() + public, ephemeral.private_bytes_raw() + private


@pytest.fixture
def backend(monkeypatch):
    calls = []

    class KEM:
        details = {
            "length_public_key": 1184,
            "length_secret_key": 2400,
            "length_ciphertext": 1088,
        }

        def __init__(self, algorithm, secret_key=None):
            assert algorithm == "ML-KEM-768"
            self.secret_key = secret_key

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            pass

        def encap_secret(self, public):
            calls.append("encapsulate")
            return bytes(1088), hashlib.sha256(public + bytes(1088)).digest()

        def decap_secret(self, ciphertext):
            calls.append("decapsulate")
            return hashlib.sha256(self.secret_key[1152:-64] + ciphertext).digest()

    class Backend:
        KeyEncapsulation = KEM

        @staticmethod
        def get_enabled_kem_mechanisms():
            return (cfg.KEM_ALG,)

    monkeypatch.setattr(core, "oqs", Backend)
    return calls


@pytest.mark.parametrize("count", [2, 3, 16])
@pytest.mark.parametrize("plaintext", [b"", b"one payload" * 173])
def test_v5_round_trip_between_bytes_and_streams(backend, count, plaintext, monkeypatch):
    pairs = [key_pair(i) for i in range(count)]
    public_keys = tuple(public for public, _ in pairs)
    blob = core.encrypt_file_pro(plaintext, public_keys)
    assert blob is not None
    assert backend == ["encapsulate"] * count
    assert blob[:8] == b"PQCENC\x00\x05"
    metadata = streaming.inspect_stream(io.BytesIO(blob))
    assert metadata.version == 5 and metadata.recipient_count == count
    assert metadata.header_bytes == 8 + 2 + len(cfg.HYBRID_KEM_ALG) + 2 + 12 + count * (1088 + 32 + 40)
    assert len(blob) == metadata.header_bytes + len(plaintext) + 16
    assert core.inspect_encrypted_file(blob)["recipient_count"] == count
    assert all(public not in blob for public in public_keys)
    assert b"QE1-SHA3-256:" not in blob
    monkeypatch.setattr(cfg, "STREAM_CHUNK_BYTES", 67)
    sink = io.BytesIO()
    assert streaming.encrypt_stream(io.BytesIO(plaintext), sink, public_keys) == metadata
    assert blob != sink.getvalue()
    for _, private in pairs:
        restored = io.BytesIO()
        assert streaming.verify_stream(io.BytesIO(blob), private, cfg.HYBRID_KEM_ALG) == metadata
        assert streaming.decrypt_stream(io.BytesIO(blob), restored, private) == metadata
        assert restored.getvalue() == plaintext
        assert core.decrypt_file_pro(sink.getvalue(), private) == (plaintext, cfg.HYBRID_KEM_ALG)


@pytest.mark.parametrize("bad_set", ["empty", "singleton", "duplicate", "too_many", "invalid", "legacy"])
def test_invalid_recipient_set_cannot_start_encryption(bad_set, monkeypatch):
    public = key_pair(1)[0]
    other = key_pair(2)[0]
    keys = {
        "empty": (),
        "singleton": (public,),
        "duplicate": (public, other, public),
        "too_many": tuple(key_pair(i)[0] for i in range(17)),
        "invalid": (public, b"broken"),
        "legacy": (public, other[32:]),
    }[bad_set]
    monkeypatch.setattr(core, "_require_oqs", lambda: pytest.fail("No backend call before complete validation"))
    sink = io.BytesIO()
    with pytest.raises(core.InvalidKeyFormatError):
        streaming.encrypt_stream(io.BytesIO(b"content"), sink, keys)
    assert sink.getvalue() == b""
    assert core.encrypt_file_pro(b"content", keys) is None


@pytest.mark.parametrize("failure", ["wrong", "mixed", "other_slot", "own_slot", "reorder", "nonce", "body", "tag"])
def test_no_plaintext_for_unlisted_keys_or_tampered_files(backend, failure):
    public, private = key_pair(1)
    second, second_private = key_pair(2)
    blob = core.encrypt_file_pro(b"private", (public, second))
    header = read_header(io.BytesIO(blob))
    size = len(header.header_aad)
    width = 1088 + 32 + 40
    if failure == "wrong":
        private = key_pair(3)[1]
    elif failure == "mixed":
        private = private[:32] + second_private[32:]
    elif failure == "reorder":
        blob = (
            blob[: size - 2 * width] + blob[size - width : size] + blob[size - 2 * width : size - width] + blob[size:]
        )
    else:
        offset = {
            "other_slot": size - 1,
            "own_slot": size - width - 1,
            "nonce": size - 2 * width - 1,
            "body": size,
            "tag": len(blob) - 1,
        }[failure]
        blob = blob[:offset] + bytes([blob[offset] ^ 1]) + blob[offset + 1 :]
    output = io.BytesIO()
    with pytest.raises(core.AuthenticationFailedError):
        streaming.decrypt_stream(io.BytesIO(blob), output, private)
    assert output.getvalue() == b""
    assert core.decrypt_file_pro(blob, private) == (None, cfg.HYBRID_KEM_ALG)
    with pytest.raises(core.AuthenticationFailedError):
        streaming.verify_stream(io.BytesIO(blob), private)


@pytest.mark.parametrize("count", [0, 1, 17, 65535])
def test_recipient_bound_checked_before_reading_any_slots(count):
    suite = cfg.HYBRID_KEM_ALG.encode()
    prefix = b"PQCENC\x00\x05" + struct.pack(">H", len(suite)) + suite + struct.pack(">H", count)
    source = io.BytesIO(prefix + b"unread")
    with pytest.raises(core.FileFormatError, match="recipient count"):
        streaming.inspect_stream(source)
    assert source.tell() == len(prefix)


def test_v5_requires_current_suite_and_complete_distinct_slots(backend, monkeypatch):
    blob = core.encrypt_file_pro(b"x", (key_pair(1)[0], key_pair(2)[0]))
    header = read_header(io.BytesIO(blob))
    end = len(header.header_aad)
    monkeypatch.setattr(core, "_require_oqs", lambda: pytest.fail("Parsing must be independent of native support"))
    assert core.inspect_encrypted_file_strict(blob).recipient_count == 2
    with pytest.raises(core.UnsupportedAlgorithmError):
        core.inspect_encrypted_file_strict(blob.replace(b"X25519-v2", b"X25519-v1", 1))
    with pytest.raises(core.FileFormatError, match="Truncated"):
        core.inspect_encrypted_file_strict(blob[: end - 1])
    with pytest.raises(core.FileFormatError, match="Repeated"):
        core.inspect_encrypted_file_strict(blob[: end - 1160] + blob[end - 2320 : end - 1160] + blob[end:])
