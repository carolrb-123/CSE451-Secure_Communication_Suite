"""RSA public-key cryptography for the Secure Communication Suite."""

from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Signature import pss
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes

from securecomm.errors import DecryptionError


def generate_keypair(bits: int = 2048) -> tuple[bytes, bytes]:
    """Generate an RSA key pair and return (private_pem, public_pem)."""

    if bits < 2048:
        raise ValueError("RSA key size must be at least 2048 bits.")

    key = RSA.generate(bits)

    private_pem = key.export_key(format="PEM")
    public_pem = key.public_key().export_key(format="PEM")

    return private_pem, public_pem


def encrypt(public_pem: bytes, data: bytes) -> bytes:
    """Encrypt small data using RSA-OAEP with SHA-256."""

    public_key = RSA.import_key(public_pem)

    cipher = PKCS1_OAEP.new(
        public_key,
        hashAlgo=SHA256
    )

    return cipher.encrypt(data)


def decrypt(private_pem: bytes, ciphertext: bytes) -> bytes:
    """Decrypt RSA-OAEP ciphertext. Raises DecryptionError on failure."""

    try:
        private_key = RSA.import_key(private_pem)

        cipher = PKCS1_OAEP.new(
            private_key,
            hashAlgo=SHA256
        )

        return cipher.decrypt(ciphertext)

    except (ValueError, TypeError, IndexError) as error:
        raise DecryptionError("RSA decryption failed.") from error


def sign(private_pem: bytes, message: bytes) -> bytes:
    """Create an RSA-PSS digital signature using SHA-256."""

    private_key = RSA.import_key(private_pem)

    digest = SHA256.new(message)

    signature = pss.new(private_key).sign(digest)

    return signature


def verify(public_pem: bytes, message: bytes, signature: bytes) -> bool:
    """Verify an RSA-PSS signature. Returns False if verification fails."""

    try:
        public_key = RSA.import_key(public_pem)

        digest = SHA256.new(message)

        verifier = pss.new(public_key)

        verifier.verify(digest, signature)

        return True

    except (ValueError, TypeError, IndexError):
        return False


def wrap_key(public_pem: bytes, session_key: bytes) -> bytes:
    """Encrypt an AES session key using RSA-OAEP."""

    return encrypt(public_pem, session_key)


def unwrap_key(private_pem: bytes, wrapped: bytes) -> bytes:
    """Recover an AES session key. Raises DecryptionError on failure."""

    return decrypt(private_pem, wrapped)