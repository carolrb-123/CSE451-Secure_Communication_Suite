import hashlib
import hmac

import pytest

from securecomm import hashing


# ---------- SHA-256 ----------

@pytest.mark.parametrize(
    "data",
    [b"", b"a", b"hello world", b"a" * 1000, bytes(range(256))],
)
def test_sha256_matches_hashlib(data):
    assert hashing.sha256(data) == hashlib.sha256(data).digest()


def test_sha256_returns_32_bytes():
    assert len(hashing.sha256(b"hello")) == 32


def test_sha256_hex_matches_hashlib():
    data = b"hello world"
    assert hashing.sha256_hex(data) == hashlib.sha256(data).hexdigest()


def test_sha256_hex_is_64_characters():
    assert len(hashing.sha256_hex(b"hello")) == 64


def test_sha256_changes_when_data_changes():
    assert hashing.sha256(b"message 1") != hashing.sha256(b"message 2")


# ---------- SHA-256 file hashing ----------

@pytest.mark.parametrize("size", [0, 1, 100, 65536, 65537, 150000])
def test_sha256_file_matches_hashlib(tmp_path, size):
    data = bytes((i % 256 for i in range(size)))
    path = tmp_path / "sample.bin"
    path.write_bytes(data)

    assert hashing.sha256_file(str(path)) == hashlib.sha256(data).digest()


@pytest.mark.parametrize("chunk_size", [1, 7, 1024, 65536, 100000])
def test_sha256_file_supports_different_chunk_sizes(tmp_path, chunk_size):
    data = b"secure communication suite" * 5000
    path = tmp_path / "sample.bin"
    path.write_bytes(data)

    assert hashing.sha256_file(str(path), chunk_size) == hashlib.sha256(data).digest()


@pytest.mark.parametrize("chunk_size", [0, -1, -100])
def test_sha256_file_rejects_non_positive_chunk_size(tmp_path, chunk_size):
    path = tmp_path / "sample.bin"
    path.write_bytes(b"data")

    with pytest.raises(ValueError, match="chunk_size must be positive"):
        hashing.sha256_file(str(path), chunk_size)


def test_sha256_file_missing_file_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        hashing.sha256_file(str(tmp_path / "missing.bin"))


# ---------- HMAC-SHA256 ----------


def test_hmac_sha256_matches_standard_library():
    key = b"test-secret-key"
    data = b"important message"
    expected = hmac.new(key, data, hashlib.sha256).digest()

    assert hashing.hmac_sha256(key, data) == expected


def test_hmac_sha256_returns_32_bytes():
    assert len(hashing.hmac_sha256(b"key", b"message")) == 32


def test_hmac_changes_when_key_changes():
    data = b"same message"
    assert hashing.hmac_sha256(b"key-one", data) != hashing.hmac_sha256(b"key-two", data)


def test_hmac_changes_when_data_changes():
    key = b"same-key"
    assert hashing.hmac_sha256(key, b"message one") != hashing.hmac_sha256(key, b"message two")


def test_verify_hmac_accepts_valid_tag():
    key = b"secret"
    data = b"message"
    tag = hashing.hmac_sha256(key, data)

    assert hashing.verify_hmac(key, data, tag) is True


def test_verify_hmac_rejects_wrong_key():
    data = b"message"
    tag = hashing.hmac_sha256(b"correct-key", data)

    assert hashing.verify_hmac(b"wrong-key", data, tag) is False


def test_verify_hmac_rejects_modified_data():
    key = b"secret"
    tag = hashing.hmac_sha256(key, b"original message")

    assert hashing.verify_hmac(key, b"modified message", tag) is False


def test_verify_hmac_rejects_modified_tag():
    key = b"secret"
    data = b"message"
    tag = bytearray(hashing.hmac_sha256(key, data))
    tag[0] ^= 1

    assert hashing.verify_hmac(key, data, bytes(tag)) is False


def test_verify_hmac_rejects_wrong_tag_length():
    assert hashing.verify_hmac(b"key", b"message", b"short") is False


# ---------- Integrity verification ----------


def test_verify_integrity_accepts_correct_digest():
    data = b"original message"
    digest = hashing.sha256(data)

    assert hashing.verify_integrity(data, digest) is True


def test_verify_integrity_rejects_modified_data():
    digest = hashing.sha256(b"original message")

    assert hashing.verify_integrity(b"modified message", digest) is False


def test_verify_integrity_rejects_wrong_digest():
    assert hashing.verify_integrity(b"message", b"wrong digest") is False


def test_verify_integrity_rejects_modified_digest():
    data = b"message"
    digest = bytearray(hashing.sha256(data))
    digest[-1] ^= 1

    assert hashing.verify_integrity(data, bytes(digest)) is False
