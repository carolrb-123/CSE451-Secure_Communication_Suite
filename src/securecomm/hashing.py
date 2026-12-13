"""Hashing module: SHA-256, HMAC-SHA256 and integrity verification."""

import hashlib
import hmac


def sha256(data: bytes) -> bytes:
    """Return the SHA-256 digest of data (32 bytes)."""
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    """Return the SHA-256 digest as a hexadecimal string."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str, chunk_size: int = 65536) -> bytes:
    """Return the SHA-256 digest of a file, reading it in chunks."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")

    hasher = hashlib.sha256()

    with open(path, "rb") as file:
        while True:
            chunk = file.read(chunk_size)
            if not chunk:
                break
            hasher.update(chunk)

    return hasher.digest()


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    """Return an HMAC-SHA256 authentication tag (32 bytes)."""
    return hmac.new(key, data, hashlib.sha256).digest()


def verify_hmac(key: bytes, data: bytes, tag: bytes) -> bool:
    """Verify an HMAC tag using constant-time comparison."""
    expected_tag = hmac_sha256(key, data)
    return hmac.compare_digest(expected_tag, tag)


def verify_integrity(data: bytes, expected_digest: bytes) -> bool:
    """Check data integrity using constant-time digest comparison."""
    actual_digest = sha256(data)
    return hmac.compare_digest(actual_digest, expected_digest)
