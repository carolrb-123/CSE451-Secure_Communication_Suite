def generate_keypair(bits: int = 2048) -> tuple[bytes, bytes]:
    """Return (private_pem, public_pem)."""
 
def encrypt(public_pem: bytes, data: bytes) -> bytes:
    """RSA-OAEP. Small data only (about 190 bytes for 2048-bit). Use wrap_key for session keys."""
 
def decrypt(private_pem: bytes, ciphertext: bytes) -> bytes:
    """Raises DecryptionError on failure."""
 
def sign(private_pem: bytes, message: bytes) -> bytes:
    """RSA-PSS signature."""
 
def verify(public_pem: bytes, message: bytes, signature: bytes) -> bool:
    """True or False, never raises for a bad signature."""
 
def wrap_key(public_pem: bytes, session_key: bytes) -> bytes:
    """Hybrid key exchange: encrypt an AES session key for the peer."""
 
def unwrap_key(private_pem: bytes, wrapped: bytes) -> bytes:
    """Recover the AES session key. Raises DecryptionError on failure."""
