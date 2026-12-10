"""Shared exceptions for the Secure Communication Suite."""


class SecureCommError(Exception):
    """Base class for all suite errors."""


class DecryptionError(SecureCommError):
    """Bad tag, wrong key, or corrupted data."""


class InvalidSignatureError(SecureCommError):
    """A signature failed verification."""


class KeyStoreError(SecureCommError):
    """Wrong master password or missing key."""


class AuthenticationError(SecureCommError):
    """Bad credentials or unknown user."""


class ProtocolError(SecureCommError):
    """Malformed frame or failed handshake."""
