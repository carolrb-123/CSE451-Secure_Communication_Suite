import pytest

from securecomm.block_cipher import (
    decrypt as aes_decrypt,
    encrypt as aes_encrypt,
    generate_key,
)
from securecomm.public_key import (
    generate_keypair,
    encrypt,
    decrypt,
    sign,
    verify,
    wrap_key,
    unwrap_key,
)
from securecomm.errors import DecryptionError


@pytest.fixture
def rsa_keys():
    return generate_keypair()


def test_generate_keypair(rsa_keys):
    private_pem, public_pem = rsa_keys

    assert b"PRIVATE KEY" in private_pem
    assert b"PUBLIC KEY" in public_pem


def test_encrypt_decrypt(rsa_keys, sample_data):
    private_pem, public_pem = rsa_keys

    ciphertext = encrypt(public_pem, sample_data)
    plaintext = decrypt(private_pem, ciphertext)

    assert plaintext == sample_data
    assert ciphertext != sample_data


def test_decrypt_wrong_key(rsa_keys, sample_data):
    private_pem, public_pem = rsa_keys
    wrong_private, _ = generate_keypair()

    ciphertext = encrypt(public_pem, sample_data)

    with pytest.raises(DecryptionError):
        decrypt(wrong_private, ciphertext)


def test_sign_verify(rsa_keys, sample_data):
    private_pem, public_pem = rsa_keys

    signature = sign(private_pem, sample_data)

    assert verify(public_pem, sample_data, signature) is True


def test_verify_modified_message(rsa_keys, sample_data):
    private_pem, public_pem = rsa_keys

    signature = sign(private_pem, sample_data)

    assert verify(public_pem, b"Modified message", signature) is False


def test_wrap_unwrap_key(rsa_keys, sample_key):
    private_pem, public_pem = rsa_keys

    wrapped = wrap_key(public_pem, sample_key)
    recovered = unwrap_key(private_pem, wrapped)

    assert recovered == sample_key
    assert wrapped != sample_key


def test_wrapped_session_key_encrypts_and_authenticates_data(rsa_keys, sample_data):
    private_pem, public_pem = rsa_keys
    session_key = generate_key()

    wrapped_key = wrap_key(public_pem, session_key)
    recovered_key = unwrap_key(private_pem, wrapped_key)
    ciphertext = aes_encrypt(recovered_key, sample_data)

    assert recovered_key == session_key
    assert aes_decrypt(session_key, ciphertext) == sample_data

    tampered_ciphertext = bytearray(ciphertext)
    tampered_ciphertext[-1] ^= 1

    with pytest.raises(DecryptionError):
        aes_decrypt(session_key, bytes(tampered_ciphertext))