"""Block cipher module: AES-GCM authenticated encryption for messages and files.

Blob layout produced by ``encrypt``:  nonce (12 bytes) || tag (16 bytes) || ciphertext.

File layout produced by ``encrypt_file``:  b"SCS1" followed by repeated
[4-byte big-endian length][blob]. Every chunk is bound to its position and to
a "final chunk" flag through the GCM associated data, so reordering, dropping,
duplicating or truncating chunks is detected.
"""

import os
import queue
import struct
import threading

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

from .errors import DecryptionError

NONCE_SIZE = 12
TAG_SIZE = 16
_OVERHEAD = NONCE_SIZE + TAG_SIZE
_VALID_KEY_SIZES = (16, 24, 32)
_FILE_MAGIC = b"SCS1"
_LEN = struct.Struct(">I")
_MAX_BLOB = (1 << 28) + _OVERHEAD  # sanity cap on a chunk read from an untrusted file


def _check_key(key: bytes) -> None:
    if not isinstance(key, (bytes, bytearray)) or len(key) not in _VALID_KEY_SIZES:
        raise ValueError("AES key must be 16, 24 or 32 bytes")


def generate_key(bits: int = 256) -> bytes:
    """Random AES key. bits must be 128, 192 or 256."""
    if bits not in (128, 192, 256):
        raise ValueError("bits must be 128, 192 or 256")
    return get_random_bytes(bits // 8)


def encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Return nonce(12) || tag(16) || ciphertext. Fresh random nonce per call."""
    _check_key(key)
    nonce = get_random_bytes(NONCE_SIZE)
    cipher = AES.new(bytes(key), AES.MODE_GCM, nonce=nonce, mac_len=TAG_SIZE)
    if aad:
        cipher.update(aad)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return nonce + tag + ciphertext


def decrypt(key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    """Inverse of encrypt. Raises DecryptionError if the tag check fails."""
    _check_key(key)
    if len(blob) < _OVERHEAD:
        raise DecryptionError("ciphertext is too short")
    nonce = blob[:NONCE_SIZE]
    tag = blob[NONCE_SIZE:_OVERHEAD]
    ciphertext = blob[_OVERHEAD:]
    cipher = AES.new(bytes(key), AES.MODE_GCM, nonce=nonce, mac_len=TAG_SIZE)
    if aad:
        cipher.update(aad)
    try:
        return cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError as exc:
        raise DecryptionError("authentication failed: wrong key or corrupted data") from exc


def _chunk_aad(index: int, final: bool) -> bytes:
    return struct.pack(">QB", index, 1 if final else 0)


def encrypt_file(key: bytes, in_path: str, out_path: str, chunk_size: int = 65536) -> None:
    """Encrypt a file in chunks. Format: b"SCS1" then repeated [4-byte big-endian length][blob].
    Each chunk uses its index as AAD, so reordering or truncation is detected."""
    _check_key(key)
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    if os.path.realpath(in_path) == os.path.realpath(out_path):
        raise ValueError("input and output paths must differ")

    with open(in_path, "rb") as src, open(out_path, "wb") as dst:
        dst.write(_FILE_MAGIC)
        index = 0
        current = src.read(chunk_size)
        while True:
            following = src.read(chunk_size)
            final = not following
            blob = encrypt(key, current, _chunk_aad(index, final))
            dst.write(_LEN.pack(len(blob)))
            dst.write(blob)
            if final:
                break
            current = following
            index += 1


def _decrypt_stream(key: bytes, src, dst) -> None:
    if src.read(len(_FILE_MAGIC)) != _FILE_MAGIC:
        raise DecryptionError("not an encrypted file (bad header)")
    header = src.read(_LEN.size)
    if len(header) != _LEN.size:
        raise DecryptionError("encrypted file is truncated")
    index = 0
    while True:
        (length,) = _LEN.unpack(header)
        if length < _OVERHEAD or length > _MAX_BLOB:
            raise DecryptionError("corrupted chunk length")
        blob = src.read(length)
        if len(blob) != length:
            raise DecryptionError("encrypted file is truncated")
        header = src.read(_LEN.size)
        if header and len(header) != _LEN.size:
            raise DecryptionError("encrypted file is truncated")
        final = not header
        dst.write(decrypt(key, blob, _chunk_aad(index, final)))
        if final:
            return
        index += 1


def decrypt_file(key: bytes, in_path: str, out_path: str) -> None:
    """Inverse of encrypt_file. Raises DecryptionError on any tampering.

    If verification fails part-way, the partial output file is deleted.
    """
    _check_key(key)
    if os.path.realpath(in_path) == os.path.realpath(out_path):
        raise ValueError("input and output paths must differ")

    with open(in_path, "rb") as src:
        try:
            with open(out_path, "wb") as dst:
                _decrypt_stream(key, src, dst)
        except Exception:
            try:
                os.remove(out_path)
            except OSError:
                pass
            raise


class _CipherWorker(threading.Thread):
    """Background thread that applies ``_process`` to every item from a queue.

    Put ``None`` on the input queue to stop the worker. If processing an item
    fails, the exception object is put on the output queue in its place, so a
    consumer waiting on the queue never hangs.
    """

    def __init__(self, key: bytes, input_queue: queue.Queue, output_queue: queue.Queue,
                 aad: bytes = b"") -> None:
        _check_key(key)
        super().__init__(daemon=True)
        self._key = bytes(key)
        self._aad = aad
        self.input_queue = input_queue
        self.output_queue = output_queue

    def _process(self, item: bytes) -> bytes:
        raise NotImplementedError

    def run(self) -> None:
        while True:
            item = self.input_queue.get()
            if item is None:
                break
            try:
                self.output_queue.put(self._process(item))
            except Exception as exc:  # delivered to the consumer, not swallowed
                self.output_queue.put(exc)


class EncryptionWorker(_CipherWorker):
    """Encrypts each bytes item from plaintext_queue and puts the blob on ciphertext_queue."""

    def __init__(self, key: bytes, plaintext_queue: queue.Queue, ciphertext_queue: queue.Queue,
                 aad: bytes = b"") -> None:
        super().__init__(key, plaintext_queue, ciphertext_queue, aad)

    def _process(self, item: bytes) -> bytes:
        return encrypt(self._key, item, self._aad)


class DecryptionWorker(_CipherWorker):
    """Decrypts each blob from ciphertext_queue and puts the plaintext on plaintext_queue."""

    def __init__(self, key: bytes, ciphertext_queue: queue.Queue, plaintext_queue: queue.Queue,
                 aad: bytes = b"") -> None:
        super().__init__(key, ciphertext_queue, plaintext_queue, aad)

    def _process(self, item: bytes) -> bytes:
        return decrypt(self._key, item, self._aad)
