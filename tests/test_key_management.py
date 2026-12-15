"""Unit tests for the secure key management module."""

import base64
import hashlib
import json

import pytest

from Crypto.PublicKey import RSA

from securecomm.key_management import KeyStore, derive_key
from securecomm.errors import KeyStoreError


@pytest.fixture
def keystore(tmp_path):
    """Create a temporary keystore for testing."""
    path = tmp_path / "test_keystore.json"
    return KeyStore(str(path), "StrongPassword123!")


def test_derive_key_length():
    key = derive_key("password123", b"0123456789abcdef")
    assert len(key) == 32


def test_derive_key_deterministic():
    salt = b"0123456789abcdef"

    key1 = derive_key("password123", salt)
    key2 = derive_key("password123", salt)

    assert key1 == key2


def test_derive_key_different_salts():
    key1 = derive_key("password123", b"0123456789abcdef")
    key2 = derive_key("password123", b"abcdef0123456789")

    assert key1 != key2


def test_create_keystore(tmp_path):
    path = tmp_path / "new_keystore.json"
    ks = KeyStore(str(path), "StrongPassword123!")

    assert path.exists()
    assert ks.list_keys() == []
    assert ks.peer_trust == {}


def test_store_and_load_key(keystore):
    key = b"0123456789abcdef0123456789abcdef"

    keystore.store_key("test_key", key)

    assert keystore.load_key("test_key") == key


def test_keystore_persistence(tmp_path):
    path = tmp_path / "persistent.json"
    original_key = b"0123456789abcdef"

    ks1 = KeyStore(str(path), "StrongPassword123!")
    ks1.store_key("persistent_key", original_key)

    ks2 = KeyStore(str(path), "StrongPassword123!")

    assert ks2.load_key("persistent_key") == original_key


def test_wrong_master_password(tmp_path):
    path = tmp_path / "password_test.json"

    KeyStore(str(path), "CorrectPassword123!")

    with pytest.raises(KeyStoreError):
        KeyStore(str(path), "WrongPassword123!")


def test_missing_key(keystore):
    with pytest.raises(KeyStoreError):
        keystore.load_key("nonexistent")


def test_delete_key(keystore):
    keystore.store_key("delete_me", b"secret")

    keystore.delete_key("delete_me")

    assert "delete_me" not in keystore.list_keys()


def test_delete_missing_key(keystore):
    with pytest.raises(KeyStoreError):
        keystore.delete_key("nonexistent")


def test_list_keys(keystore):
    keystore.store_key("key_a", b"secret_a")
    keystore.store_key("key_b", b"secret_b")

    assert keystore.list_keys() == ["key_a", "key_b"]


def test_keystore_entries_are_encrypted(keystore):
    secret = b"MY_SUPER_SECRET_PRIVATE_KEY"

    keystore.store_key("secret_key", secret)

    content = keystore.path.read_text(encoding="utf-8")

    assert "MY_SUPER_SECRET_PRIVATE_KEY" not in content


def test_tampered_key_is_rejected(keystore):
    keystore.store_key("test_key", b"secret_data")

    data = json.loads(
        keystore.path.read_text(encoding="utf-8")
    )

    encrypted = bytearray(
        base64.b64decode(data["entries"]["test_key"])
    )

    encrypted[-1] ^= 0x01

    data["entries"]["test_key"] = base64.b64encode(
        encrypted
    ).decode("ascii")

    keystore.path.write_text(
        json.dumps(data),
        encoding="utf-8"
    )

    reopened = KeyStore(
        str(keystore.path),
        "StrongPassword123!"
    )

    with pytest.raises(KeyStoreError):
        reopened.load_key("test_key")


def test_generate_and_store_rsa_keypair(keystore):
    public_pem = keystore.generate_and_store_keypair("alice")

    private_pem = keystore.load_key("alice")

    private_key = RSA.import_key(private_pem)
    public_key = RSA.import_key(public_pem)

    assert private_key.has_private()
    assert not public_key.has_private()

    assert private_key.publickey().export_key() == public_pem


def test_export_public_key(keystore):
    original_public = keystore.generate_and_store_keypair("alice")

    exported_public = keystore.export_public_key("alice")

    assert original_public == exported_public


def test_import_and_get_peer_public_key(keystore):
    key = RSA.generate(2048)
    public_pem = key.publickey().export_key()

    keystore.import_peer_public_key("bob", public_pem)

    # Imported keys must be verified before retrieval.
    assert keystore.is_peer_trusted("bob") is False

    fingerprint = keystore.get_peer_fingerprint("bob")
    keystore.trust_peer("bob", fingerprint)

    recovered = keystore.get_peer_public_key("bob")

    assert recovered == public_pem
    assert keystore.is_peer_trusted("bob") is True


def test_missing_peer_public_key(keystore):
    with pytest.raises(KeyStoreError):
        keystore.get_peer_public_key("unknown")


def test_invalid_peer_public_key(keystore):
    with pytest.raises(KeyStoreError):
        keystore.import_peer_public_key("bob", b"invalid key")


def test_peer_keys_not_in_regular_key_list(keystore):
    key = RSA.generate(2048)
    public_pem = key.publickey().export_key()

    keystore.import_peer_public_key("bob", public_pem)

    assert keystore.list_keys() == []


def test_invalid_key_name(keystore):
    with pytest.raises(KeyStoreError):
        keystore.store_key("", b"secret")


def test_invalid_derive_key_parameters():
    with pytest.raises(ValueError):
        derive_key("", b"0123456789abcdef")

    with pytest.raises(ValueError):
        derive_key("password", b"short")


def test_keystore_does_not_retain_master_password(keystore):
    assert not hasattr(keystore, "master_password")


# ---------------------------------------------------------
# Peer fingerprint and trust tests
# ---------------------------------------------------------


def test_peer_is_untrusted_immediately_after_import(keystore):
    key = RSA.generate(2048).publickey().export_key()

    keystore.import_peer_public_key("bob", key)

    assert keystore.is_peer_trusted("bob") is False


def test_peer_fingerprint_is_sha256(keystore):
    key = RSA.generate(2048).publickey().export_key()

    keystore.import_peer_public_key("bob", key)

    fingerprint = keystore.get_peer_fingerprint("bob")

    parts = fingerprint.split(":")

    assert len(parts) == 32
    assert all(len(part) == 2 for part in parts)


def test_peer_fingerprint_matches_der_sha256(keystore):
    key = RSA.generate(2048)
    public_pem = key.publickey().export_key()

    keystore.import_peer_public_key("bob", public_pem)

    expected = hashlib.sha256(
        key.publickey().export_key(format="DER")
    ).hexdigest().upper()

    actual = keystore.get_peer_fingerprint("bob")

    assert actual.replace(":", "") == expected


def test_peer_can_be_trusted_with_correct_fingerprint(keystore):
    key = RSA.generate(2048).publickey().export_key()

    keystore.import_peer_public_key("bob", key)

    fingerprint = keystore.get_peer_fingerprint("bob")
    keystore.trust_peer("bob", fingerprint)

    assert keystore.is_peer_trusted("bob") is True


def test_peer_rejects_incorrect_fingerprint(keystore):
    key = RSA.generate(2048).publickey().export_key()

    keystore.import_peer_public_key("bob", key)

    with pytest.raises(KeyStoreError):
        keystore.trust_peer("bob", "00" * 32)

    assert keystore.is_peer_trusted("bob") is False


def test_untrusted_peer_key_cannot_be_retrieved(keystore):
    key = RSA.generate(2048).publickey().export_key()

    keystore.import_peer_public_key("bob", key)

    with pytest.raises(KeyStoreError):
        keystore.get_peer_public_key("bob")


def test_peer_trust_persists_after_reopening(tmp_path):
    path = tmp_path / "trusted_keystore.json"
    password = "StrongPassword123!"

    keystore = KeyStore(str(path), password)

    key = RSA.generate(2048).publickey().export_key()

    keystore.import_peer_public_key("bob", key)

    fingerprint = keystore.get_peer_fingerprint("bob")
    keystore.trust_peer("bob", fingerprint)

    reopened = KeyStore(str(path), password)

    assert reopened.is_peer_trusted("bob") is True
    assert reopened.get_peer_public_key("bob") == key


def test_replacing_peer_key_invalidates_trust(keystore):
    first_key = RSA.generate(2048).publickey().export_key()
    second_key = RSA.generate(2048).publickey().export_key()

    keystore.import_peer_public_key("bob", first_key)

    fingerprint = keystore.get_peer_fingerprint("bob")
    keystore.trust_peer("bob", fingerprint)

    assert keystore.is_peer_trusted("bob") is True

    keystore.import_peer_public_key("bob", second_key)

    assert keystore.is_peer_trusted("bob") is False

    with pytest.raises(KeyStoreError):
        keystore.get_peer_public_key("bob")


def test_same_peer_key_does_not_invalidate_trust(keystore):
    key = RSA.generate(2048).publickey().export_key()

    keystore.import_peer_public_key("bob", key)

    fingerprint = keystore.get_peer_fingerprint("bob")
    keystore.trust_peer("bob", fingerprint)

    keystore.import_peer_public_key("bob", key)

    assert keystore.is_peer_trusted("bob") is True


def test_peer_trust_metadata_is_encrypted(tmp_path):
    path = tmp_path / "trusted_keystore.json"

    keystore = KeyStore(
        str(path),
        "StrongPassword123!"
    )

    key = RSA.generate(2048).publickey().export_key()

    keystore.import_peer_public_key("bob", key)

    fingerprint = keystore.get_peer_fingerprint("bob")
    keystore.trust_peer("bob", fingerprint)

    raw_data = path.read_text(encoding="utf-8")

    assert fingerprint.replace(":", "") not in raw_data


def test_old_keystore_without_trust_metadata_loads(tmp_path):
    """Verify compatibility with a version-1 keystore without peer_trust."""

    path = tmp_path / "old_keystore.json"

    keystore = KeyStore(
        str(path),
        "StrongPassword123!"
    )

    keystore.store_key("old_key", b"old secret")

    data = json.loads(path.read_text(encoding="utf-8"))
    data.pop("peer_trust")

    path.write_text(
        json.dumps(data),
        encoding="utf-8"
    )

    reopened = KeyStore(
        str(path),
        "StrongPassword123!"
    )

    assert reopened.load_key("old_key") == b"old secret"
    assert reopened.peer_trust == {}
