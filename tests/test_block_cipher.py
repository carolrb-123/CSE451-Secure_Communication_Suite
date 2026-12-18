import os
import queue
import struct

import pytest
from Crypto.Cipher import AES

from securecomm import block_cipher as bc
from securecomm.errors import DecryptionError


@pytest.fixture
def key():
    return bc.generate_key()


# ---------- generate_key ----------

@pytest.mark.parametrize("bits", [128, 192, 256])
def test_generate_key_sizes(bits):
    assert len(bc.generate_key(bits)) == bits // 8


def test_generate_key_default_is_256():
    assert len(bc.generate_key()) == 32


def test_generate_key_rejects_bad_size():
    with pytest.raises(ValueError):
        bc.generate_key(100)


def test_generate_key_is_random():
    assert bc.generate_key() != bc.generate_key()


# ---------- encrypt / decrypt ----------

@pytest.mark.parametrize(
    "data",
    [b"", b"a", b"hello world", os.urandom(1000), os.urandom(100_000)],
    ids=["empty", "1b", "hello", "rand_1k", "rand_100k"],
)
def test_round_trip(key, data):
    assert bc.decrypt(key, bc.encrypt(key, data)) == data


@pytest.mark.parametrize("bits", [128, 192, 256])
def test_round_trip_all_key_sizes(bits):
    k = bc.generate_key(bits)
    assert bc.decrypt(k, bc.encrypt(k, b"secret")) == b"secret"


def test_blob_layout(key):
    pt = b"layout check"
    blob = bc.encrypt(key, pt)
    assert len(blob) == 12 + 16 + len(pt)


def test_nonce_is_fresh_each_call(key):
    nonces = {bc.encrypt(key, b"same")[:12] for _ in range(200)}
    assert len(nonces) == 200


def test_same_plaintext_gives_different_ciphertext(key):
    assert bc.encrypt(key, b"same") != bc.encrypt(key, b"same")


def test_known_answer_against_pycryptodome(key):
    """Independent check: decrypt our blob with a hand-built GCM cipher."""
    pt = b"known answer test"
    blob = bc.encrypt(key, pt, aad=b"hdr")
    nonce, tag, ct = blob[:12], blob[12:28], blob[28:]
    c = AES.new(key, AES.MODE_GCM, nonce=nonce)
    c.update(b"hdr")
    assert c.decrypt_and_verify(ct, tag) == pt


def test_nist_gcm_test_vector():
    """NIST GCM test case 4 (AES-128), via the module's decrypt."""
    k = bytes.fromhex("feffe9928665731c6d6a8f9467308308")
    iv = bytes.fromhex("cafebabefacedbaddecaf888")
    pt = bytes.fromhex(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"
    )
    aad = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
    expected_ct = bytes.fromhex(
        "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
        "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091"
    )
    expected_tag = bytes.fromhex("5bc94fbc3221a5db94fae95ae7121a47")
    blob = iv + expected_tag + expected_ct
    assert bc.decrypt(k, blob, aad=aad) == pt


def test_wrong_key_fails(key):
    blob = bc.encrypt(key, b"secret")
    with pytest.raises(DecryptionError):
        bc.decrypt(bc.generate_key(), blob)


@pytest.mark.parametrize("pos", [0, 5, 12, 20, 28, 30])
def test_any_flipped_byte_is_detected(key, pos):
    blob = bytearray(bc.encrypt(key, b"a message with some length"))
    blob[pos] ^= 0x01
    with pytest.raises(DecryptionError):
        bc.decrypt(key, bytes(blob))


def test_truncated_blob_fails(key):
    blob = bc.encrypt(key, b"secret")
    with pytest.raises(DecryptionError):
        bc.decrypt(key, blob[:-1])
    with pytest.raises(DecryptionError):
        bc.decrypt(key, blob[:10])
    with pytest.raises(DecryptionError):
        bc.decrypt(key, b"")


def test_aad_must_match(key):
    blob = bc.encrypt(key, b"secret", aad=b"header-1")
    assert bc.decrypt(key, blob, aad=b"header-1") == b"secret"
    with pytest.raises(DecryptionError):
        bc.decrypt(key, blob, aad=b"header-2")
    with pytest.raises(DecryptionError):
        bc.decrypt(key, blob)


def test_bad_key_length_rejected():
    with pytest.raises(ValueError):
        bc.encrypt(b"short", b"data")
    with pytest.raises(ValueError):
        bc.decrypt(b"short", b"x" * 40)


# ---------- files ----------

@pytest.mark.parametrize("size", [0, 1, 100, 4096, 4097, 10_000])
def test_file_round_trip(tmp_path, key, size):
    src = tmp_path / "in.bin"
    enc = tmp_path / "out.enc"
    dec = tmp_path / "back.bin"
    data = os.urandom(size)
    src.write_bytes(data)
    bc.encrypt_file(key, str(src), str(enc), chunk_size=4096)
    bc.decrypt_file(key, str(enc), str(dec))
    assert dec.read_bytes() == data


def test_file_default_chunk_size_multi_chunk(tmp_path, key):
    src, enc, dec = tmp_path / "a", tmp_path / "b", tmp_path / "c"
    data = os.urandom(65536 * 2 + 123)
    src.write_bytes(data)
    bc.encrypt_file(key, str(src), str(enc))
    bc.decrypt_file(key, str(enc), str(dec))
    assert dec.read_bytes() == data


def test_file_format_header_and_no_plaintext_leak(tmp_path, key):
    src, enc = tmp_path / "a", tmp_path / "b"
    marker = b"TOP-SECRET-MARKER-" * 10
    src.write_bytes(marker)
    bc.encrypt_file(key, str(src), str(enc))
    raw = enc.read_bytes()
    assert raw.startswith(b"SCS1")
    assert marker not in raw
    (length,) = struct.unpack(">I", raw[4:8])
    assert length == 12 + 16 + len(marker)


def _make_encrypted(tmp_path, key, size=10_000, chunk=1000):
    src, enc = tmp_path / "in", tmp_path / "enc"
    src.write_bytes(os.urandom(size))
    bc.encrypt_file(key, str(src), str(enc), chunk_size=chunk)
    return enc


def _split_chunks(raw):
    pos, chunks = 4, []
    while pos < len(raw):
        (n,) = struct.unpack(">I", raw[pos:pos + 4])
        chunks.append(raw[pos:pos + 4 + n])
        pos += 4 + n
    return chunks


def test_file_wrong_key_fails_and_removes_output(tmp_path, key):
    enc = _make_encrypted(tmp_path, key)
    out = tmp_path / "out"
    with pytest.raises(DecryptionError):
        bc.decrypt_file(bc.generate_key(), str(enc), str(out))
    assert not out.exists()


def test_file_bit_flip_detected(tmp_path, key):
    enc = _make_encrypted(tmp_path, key)
    raw = bytearray(enc.read_bytes())
    raw[len(raw) // 2] ^= 0xFF
    enc.write_bytes(bytes(raw))
    with pytest.raises(DecryptionError):
        bc.decrypt_file(key, str(enc), str(tmp_path / "out"))


def test_file_truncated_mid_chunk_detected(tmp_path, key):
    enc = _make_encrypted(tmp_path, key)
    enc.write_bytes(enc.read_bytes()[:-5])
    with pytest.raises(DecryptionError):
        bc.decrypt_file(key, str(enc), str(tmp_path / "out"))


def test_file_dropped_last_chunk_detected(tmp_path, key):
    enc = _make_encrypted(tmp_path, key)
    chunks = _split_chunks(enc.read_bytes())
    assert len(chunks) > 2
    enc.write_bytes(b"SCS1" + b"".join(chunks[:-1]))
    with pytest.raises(DecryptionError):
        bc.decrypt_file(key, str(enc), str(tmp_path / "out"))


def test_file_dropped_first_chunk_detected(tmp_path, key):
    enc = _make_encrypted(tmp_path, key)
    chunks = _split_chunks(enc.read_bytes())
    enc.write_bytes(b"SCS1" + b"".join(chunks[1:]))
    with pytest.raises(DecryptionError):
        bc.decrypt_file(key, str(enc), str(tmp_path / "out"))


def test_file_reordered_chunks_detected(tmp_path, key):
    enc = _make_encrypted(tmp_path, key)
    chunks = _split_chunks(enc.read_bytes())
    chunks[1], chunks[2] = chunks[2], chunks[1]
    enc.write_bytes(b"SCS1" + b"".join(chunks))
    with pytest.raises(DecryptionError):
        bc.decrypt_file(key, str(enc), str(tmp_path / "out"))


def test_file_duplicated_chunk_detected(tmp_path, key):
    enc = _make_encrypted(tmp_path, key)
    chunks = _split_chunks(enc.read_bytes())
    chunks.insert(2, chunks[1])
    enc.write_bytes(b"SCS1" + b"".join(chunks))
    with pytest.raises(DecryptionError):
        bc.decrypt_file(key, str(enc), str(tmp_path / "out"))


def test_file_bad_header_rejected(tmp_path, key):
    bad = tmp_path / "bad"
    bad.write_bytes(b"NOPE" + os.urandom(100))
    with pytest.raises(DecryptionError):
        bc.decrypt_file(key, str(bad), str(tmp_path / "out"))


def test_file_empty_input_rejected(tmp_path, key):
    bad = tmp_path / "empty"
    bad.write_bytes(b"")
    with pytest.raises(DecryptionError):
        bc.decrypt_file(key, str(bad), str(tmp_path / "out"))


def test_file_absurd_chunk_length_rejected(tmp_path, key):
    bad = tmp_path / "bad"
    bad.write_bytes(b"SCS1" + struct.pack(">I", 0xFFFFFFFF) + b"x" * 50)
    with pytest.raises(DecryptionError):
        bc.decrypt_file(key, str(bad), str(tmp_path / "out"))


def test_file_same_in_out_path_rejected(tmp_path, key):
    f = tmp_path / "f"
    f.write_bytes(b"data")
    with pytest.raises(ValueError):
        bc.encrypt_file(key, str(f), str(f))
    assert f.read_bytes() == b"data"


def test_file_missing_input(tmp_path, key):
    with pytest.raises(FileNotFoundError):
        bc.encrypt_file(key, str(tmp_path / "nope"), str(tmp_path / "out"))


# ---------- workers ----------

def test_workers_round_trip(key):
    p_in, c_q, p_out = queue.Queue(), queue.Queue(), queue.Queue()
    enc = bc.EncryptionWorker(key, p_in, c_q)
    dec = bc.DecryptionWorker(key, c_q, p_out)
    enc.start()
    dec.start()
    messages = [b"one", b"two", b"", os.urandom(500)]
    for m in messages:
        p_in.put(m)
    results = [p_out.get(timeout=5) for _ in messages]
    p_in.put(None)
    c_q.put(None)
    enc.join(timeout=5)
    dec.join(timeout=5)
    assert results == messages
    assert not enc.is_alive() and not dec.is_alive()


def test_worker_handles_many_messages_with_one_key(key):
    """Regression for the skeleton bug: a cipher object can only be used once."""
    p_in, c_q = queue.Queue(), queue.Queue()
    w = bc.EncryptionWorker(key, p_in, c_q)
    w.start()
    for i in range(50):
        p_in.put(f"msg {i}".encode())
    blobs = [c_q.get(timeout=5) for _ in range(50)]
    p_in.put(None)
    w.join(timeout=5)
    for i, b in enumerate(blobs):
        assert bc.decrypt(key, b) == f"msg {i}".encode()


def test_decryption_worker_reports_errors_instead_of_hanging(key):
    c_in, p_out = queue.Queue(), queue.Queue()
    w = bc.DecryptionWorker(key, c_in, p_out)
    w.start()
    c_in.put(b"this is not a valid blob at all, just garbage bytes")
    result = p_out.get(timeout=5)
    c_in.put(None)
    w.join(timeout=5)
    assert isinstance(result, DecryptionError)


def test_worker_rejects_bad_key():
    with pytest.raises(ValueError):
        bc.EncryptionWorker(b"short", queue.Queue(), queue.Queue())
