"""Secure key management using PBKDF2 and an AES-GCM encrypted keystore."""

import base64
import json
import os
import tempfile

from pathlib import Path

from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import PBKDF2
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes

from .block_cipher import encrypt, decrypt
from .errors import DecryptionError, KeyStoreError


_FORMAT_VERSION = 1
_SALT_SIZE = 16
_MASTER_KEY_SIZE = 32
_ITERATIONS = 600_000

_VERIFIER = b"SecureComm KeyStore Verification"
_VERIFIER_AAD = b"securecomm-keystore-verifier-v1"
_ENTRY_AAD_PREFIX = b"securecomm-keystore-entry-v1:"
_PEER_PREFIX = "__peer__:"


def derive_key(
    password: str,
    salt: bytes,
    length: int = 32,
    iterations: int = 600_000
) -> bytes:
    """Derive an encryption key from a password using PBKDF2-HMAC-SHA256."""

    if not isinstance(password, str) or not password:
        raise ValueError("Password must be a non-empty string")

    if not isinstance(salt, bytes) or len(salt) < 16:
        raise ValueError("Salt must contain at least 16 bytes")

    if not isinstance(length, int) or not 1 <= length <= 64:
        raise ValueError("Invalid derived key length")

    if not isinstance(iterations, int) or iterations < 1:
        raise ValueError("Iterations must be a positive integer")

    return PBKDF2(
        password.encode("utf-8"),
        salt,
        dkLen=length,
        count=iterations,
        hmac_hash_module=SHA256
    )


class KeyStore:
    """Manage cryptographic keys in a password-protected encrypted file."""

    def __init__(self, path: str, master_password: str) -> None:
        """Open an existing keystore or create a new one."""

        if not isinstance(master_password, str) or not master_password:
            raise KeyStoreError("Master password cannot be empty")

        self.path = Path(path)
        self.master_password = master_password

        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)

            if self.path.exists():
                self._load()
            else:
                self._create()

        except KeyStoreError:
            raise
        except Exception as exc:
            raise KeyStoreError("Could not open or create keystore") from exc

    def _create(self) -> None:
        """Create a new encrypted keystore."""

        self.salt = get_random_bytes(_SALT_SIZE)

        self._master_key = derive_key(
            self.master_password,
            self.salt
        )

        self.entries = {}

        self.verifier = encrypt(
            self._master_key,
            _VERIFIER,
            _VERIFIER_AAD
        )

        self._save()

    def _load(self) -> None:
        """Load the keystore and verify the master password."""

        try:
            with self.path.open("r", encoding="utf-8") as file:
                data = json.load(file)

            if data.get("version") != _FORMAT_VERSION:
                raise KeyStoreError("Unsupported keystore version")

            self.salt = base64.b64decode(
                data["salt"],
                validate=True
            )

            if len(self.salt) != _SALT_SIZE:
                raise KeyStoreError("Invalid keystore salt")

            self.verifier = base64.b64decode(
                data["verifier"],
                validate=True
            )

            self.entries = data["entries"]

            if not isinstance(self.entries, dict):
                raise KeyStoreError("Invalid keystore entries")

            self._master_key = derive_key(
                self.master_password,
                self.salt
            )

            decrypted_verifier = decrypt(
                self._master_key,
                self.verifier,
                _VERIFIER_AAD
            )

            if decrypted_verifier != _VERIFIER:
                raise KeyStoreError("Invalid keystore password")

            for name, value in self.entries.items():
                if not isinstance(name, str) or not isinstance(value, str):
                    raise KeyStoreError("Invalid keystore entry")

                base64.b64decode(value, validate=True)

        except DecryptionError as exc:
            raise KeyStoreError(
                "Incorrect master password or corrupted keystore"
            ) from exc

        except KeyStoreError:
            raise

        except Exception as exc:
            raise KeyStoreError("Could not read keystore") from exc

    def _save(self) -> None:
        """Save the encrypted keystore atomically."""

        data = {
            "version": _FORMAT_VERSION,
            "salt": base64.b64encode(self.salt).decode("ascii"),
            "verifier": base64.b64encode(
                self.verifier
            ).decode("ascii"),
            "entries": self.entries
        }

        temp_path = None

        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=self.path.parent,
                prefix=".keystore_",
                suffix=".tmp",
                delete=False
            ) as file:
                temp_path = Path(file.name)

                os.chmod(temp_path, 0o600)

                json.dump(data, file, indent=2)
                file.flush()
                os.fsync(file.fileno())

            os.replace(temp_path, self.path)
            temp_path = None

            os.chmod(self.path, 0o600)

        except Exception as exc:
            raise KeyStoreError("Could not save keystore") from exc

        finally:
            if temp_path is not None:
                try:
                    temp_path.unlink(missing_ok=True)
                except OSError:
                    pass

    @staticmethod
    def _validate_name(name: str) -> None:
        """Validate a key name."""

        if (
            not isinstance(name, str)
            or not name
            or name.startswith(_PEER_PREFIX)
            or "\x00" in name
        ):
            raise KeyStoreError("Invalid or reserved key name")

    @staticmethod
    def _entry_aad(name: str) -> bytes:
        """Generate authenticated metadata for a key entry."""

        return _ENTRY_AAD_PREFIX + name.encode("utf-8")

    def store_key(self, name: str, key: bytes) -> None:
        """Encrypt and store a cryptographic key."""

        self._validate_name(name)

        if not isinstance(key, bytes):
            raise KeyStoreError("Key must be bytes")

        encrypted_key = encrypt(
            self._master_key,
            key,
            self._entry_aad(name)
        )

        self.entries[name] = base64.b64encode(
            encrypted_key
        ).decode("ascii")

        self._save()

    def load_key(self, name: str) -> bytes:
        """Retrieve and decrypt a stored key."""

        self._validate_name(name)

        if name not in self.entries:
            raise KeyStoreError(f"Key '{name}' not found")

        try:
            encrypted_key = base64.b64decode(
                self.entries[name],
                validate=True
            )

            return decrypt(
                self._master_key,
                encrypted_key,
                self._entry_aad(name)
            )

        except DecryptionError as exc:
            raise KeyStoreError(
                f"Could not decrypt key '{name}'"
            ) from exc

        except Exception as exc:
            raise KeyStoreError(
                f"Could not load key '{name}'"
            ) from exc

    def delete_key(self, name: str) -> None:
        """Delete a stored key."""

        self._validate_name(name)

        if name not in self.entries:
            raise KeyStoreError(f"Key '{name}' not found")

        previous = self.entries.pop(name)

        try:
            self._save()
        except KeyStoreError:
            self.entries[name] = previous
            raise

    def list_keys(self) -> list[str]:
        """Return the names of locally stored keys."""

        return sorted(
            name for name in self.entries
            if not name.startswith(_PEER_PREFIX)
        )

    def generate_and_store_keypair(self, name: str) -> bytes:
        """Generate an RSA keypair, store the private key and return public PEM."""

        self._validate_name(name)

        try:
            key = RSA.generate(2048)

            private_pem = key.export_key(format="PEM")
            public_pem = key.publickey().export_key(format="PEM")

            self.store_key(name, private_pem)

            return public_pem

        except Exception as exc:
            if isinstance(exc, KeyStoreError):
                raise
            raise KeyStoreError("Could not generate RSA keypair") from exc

    def export_public_key(self, name: str) -> bytes:
        """Export the public key corresponding to a stored private RSA key."""

        try:
            private_pem = self.load_key(name)
            key = RSA.import_key(private_pem)

            return key.publickey().export_key(format="PEM")

        except Exception as exc:
            if isinstance(exc, KeyStoreError):
                raise
            raise KeyStoreError("Could not export public key") from exc

    def import_peer_public_key(
        self,
        peer: str,
        public_pem: bytes
    ) -> None:
        """Validate and store a peer's public RSA key."""

        if not isinstance(peer, str) or not peer or "\x00" in peer:
            raise KeyStoreError("Invalid peer name")

        try:
            key = RSA.import_key(public_pem)

            if key.has_private():
                raise KeyStoreError(
                    "A peer public key must not contain private key material"
                )

            normalized_pem = key.publickey().export_key(format="PEM")

            encrypted_key = encrypt(
                self._master_key,
                normalized_pem,
                self._entry_aad(_PEER_PREFIX + peer)
            )

            storage_name = _PEER_PREFIX + peer

            self.entries[storage_name] = base64.b64encode(
                encrypted_key
            ).decode("ascii")

            self._save()

        except KeyStoreError:
            raise

        except Exception as exc:
            raise KeyStoreError("Could not import peer public key") from exc

    def get_peer_public_key(self, peer: str) -> bytes:
        """Retrieve a previously stored peer public key."""

        if not isinstance(peer, str) or not peer or "\x00" in peer:
            raise KeyStoreError("Invalid peer name")

        storage_name = _PEER_PREFIX + peer

        if storage_name not in self.entries:
            raise KeyStoreError(f"Peer '{peer}' not found")

        try:
            encrypted_key = base64.b64decode(
                self.entries[storage_name],
                validate=True
            )

            public_pem = decrypt(
                self._master_key,
                encrypted_key,
                self._entry_aad(storage_name)
            )

            key = RSA.import_key(public_pem)

            if key.has_private():
                raise KeyStoreError("Stored peer key is not public")

            return key.export_key(format="PEM")

        except KeyStoreError:
            raise

        except Exception as exc:
            raise KeyStoreError(
                "Could not retrieve peer public key"
            ) from exc
