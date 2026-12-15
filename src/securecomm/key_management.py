"""Secure key management using PBKDF2 and an AES-GCM encrypted keystore."""

import base64
import hashlib
import hmac
import json
import os
import re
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
_PEER_TRUST_AAD = b"securecomm-peer-trust-v1"


def derive_key(
    password: str,
    salt: bytes,
    length: int = 32,
    iterations: int = 600_000
) -> bytes:
    """Derive an encryption key using PBKDF2-HMAC-SHA256."""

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

        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)

            if self.path.exists():
                self._load(master_password)
            else:
                self._create(master_password)

        except KeyStoreError:
            raise
        except Exception as exc:
            raise KeyStoreError(
                "Could not open or create keystore"
            ) from exc

    def _create(self, master_password: str) -> None:
        """Create a new encrypted keystore."""

        self.salt = get_random_bytes(_SALT_SIZE)

        self._master_key = derive_key(
            master_password,
            self.salt,
            length=_MASTER_KEY_SIZE,
            iterations=_ITERATIONS
        )

        self.entries = {}
        self.peer_trust = {}

        self.verifier = encrypt(
            self._master_key,
            _VERIFIER,
            _VERIFIER_AAD
        )

        self._save()

    def _load(self, master_password: str) -> None:
        """Load the keystore and verify the master password."""

        try:
            with self.path.open("r", encoding="utf-8") as file:
                data = json.load(file)

            if not isinstance(data, dict):
                raise KeyStoreError("Invalid keystore format")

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

            # Derive the master key before decrypting any metadata.
            self._master_key = derive_key(
                master_password,
                self.salt,
                length=_MASTER_KEY_SIZE,
                iterations=_ITERATIONS
            )

            decrypted_verifier = decrypt(
                self._master_key,
                self.verifier,
                _VERIFIER_AAD
            )

            if decrypted_verifier != _VERIFIER:
                raise KeyStoreError("Invalid keystore password")

            self.entries = data["entries"]

            if not isinstance(self.entries, dict):
                raise KeyStoreError("Invalid keystore entries")

            for name, value in self.entries.items():
                if not isinstance(name, str) or not isinstance(value, str):
                    raise KeyStoreError("Invalid keystore entry")

                base64.b64decode(value, validate=True)

            # Older keystores do not contain peer trust metadata.
            self.peer_trust = {}

            if "peer_trust" in data:
                encrypted_trust = base64.b64decode(
                    data["peer_trust"],
                    validate=True
                )

                decrypted_trust = decrypt(
                    self._master_key,
                    encrypted_trust,
                    _PEER_TRUST_AAD
                )

                self.peer_trust = json.loads(
                    decrypted_trust.decode("utf-8")
                )

                if not isinstance(self.peer_trust, dict):
                    raise KeyStoreError(
                        "Invalid peer trust metadata"
                    )

                # Validate every stored trust record.
                for peer, fingerprint in self.peer_trust.items():
                    if (
                        not isinstance(peer, str)
                        or not peer
                        or "\x00" in peer
                    ):
                        raise KeyStoreError(
                            "Invalid peer trust record"
                        )

                    self._normalize_fingerprint(fingerprint)

        except DecryptionError as exc:
            raise KeyStoreError(
                "Incorrect master password or corrupted keystore"
            ) from exc

        except KeyStoreError:
            raise

        except Exception as exc:
            raise KeyStoreError(
                "Could not read keystore"
            ) from exc

    def _save(self) -> None:
        """Save the encrypted keystore atomically."""

        encrypted_trust = encrypt(
            self._master_key,
            json.dumps(self.peer_trust).encode("utf-8"),
            _PEER_TRUST_AAD
        )

        data = {
            "version": _FORMAT_VERSION,
            "salt": base64.b64encode(
                self.salt
            ).decode("ascii"),
            "verifier": base64.b64encode(
                self.verifier
            ).decode("ascii"),
            "entries": self.entries,
            "peer_trust": base64.b64encode(
                encrypted_trust
            ).decode("ascii")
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
            raise KeyStoreError(
                "Could not save keystore"
            ) from exc

        finally:
            if temp_path is not None:
                try:
                    temp_path.unlink(missing_ok=True)
                except OSError:
                    pass

    @staticmethod
    def _validate_name(name: str) -> None:
        """Validate a local key name."""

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

    @staticmethod
    def _normalize_fingerprint(fingerprint: str) -> str:
        """Normalize and validate a SHA-256 fingerprint."""

        if not isinstance(fingerprint, str):
            raise KeyStoreError("Fingerprint must be a string")

        normalized = re.sub(
            r"[:\s]",
            "",
            fingerprint
        ).upper()

        if not re.fullmatch(r"[0-9A-F]{64}", normalized):
            raise KeyStoreError(
                "Invalid SHA-256 fingerprint"
            )

        return normalized

    @staticmethod
    def _fingerprint_from_pem(public_pem: bytes) -> str:
        """Calculate a SHA-256 fingerprint from an RSA public key."""

        try:
            key = RSA.import_key(public_pem)

            if key.has_private():
                raise KeyStoreError(
                    "A peer public key must not contain private key material"
                )

            der = key.publickey().export_key(format="DER")

            return hashlib.sha256(der).hexdigest().upper()

        except KeyStoreError:
            raise
        except Exception as exc:
            raise KeyStoreError(
                "Could not calculate public key fingerprint"
            ) from exc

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

        previous = self.entries.get(name)

        self.entries[name] = base64.b64encode(
            encrypted_key
        ).decode("ascii")

        try:
            self._save()
        except KeyStoreError:
            if previous is None:
                self.entries.pop(name, None)
            else:
                self.entries[name] = previous
            raise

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

            raise KeyStoreError(
                "Could not generate RSA keypair"
            ) from exc

    def export_public_key(self, name: str) -> bytes:
        """Export the public key corresponding to a stored private RSA key."""

        try:
            private_pem = self.load_key(name)
            key = RSA.import_key(private_pem)

            return key.publickey().export_key(format="PEM")

        except Exception as exc:
            if isinstance(exc, KeyStoreError):
                raise

            raise KeyStoreError(
                "Could not export public key"
            ) from exc

    def import_peer_public_key(
        self,
        peer: str,
        public_pem: bytes
    ) -> None:
        """Validate and store a peer's RSA public key."""

        if not isinstance(peer, str) or not peer or "\x00" in peer:
            raise KeyStoreError("Invalid peer name")

        try:
            key = RSA.import_key(public_pem)

            if key.has_private():
                raise KeyStoreError(
                    "A peer public key must not contain private key material"
                )

            normalized_pem = key.publickey().export_key(format="PEM")
            storage_name = _PEER_PREFIX + peer

            new_fingerprint = self._fingerprint_from_pem(
                normalized_pem
            )

            old_fingerprint = None

            if storage_name in self.entries:
                old_public_pem = self._decrypt_peer_entry(
                    peer
                )

                old_fingerprint = self._fingerprint_from_pem(
                    old_public_pem
                )

            encrypted_key = encrypt(
                self._master_key,
                normalized_pem,
                self._entry_aad(storage_name)
            )

            previous_entry = self.entries.get(storage_name)
            previous_trust = self.peer_trust.get(peer)

            self.entries[storage_name] = base64.b64encode(
                encrypted_key
            ).decode("ascii")

            if old_fingerprint != new_fingerprint:
                self.peer_trust.pop(peer, None)

            try:
                self._save()
            except KeyStoreError:
                if previous_entry is None:
                    self.entries.pop(storage_name, None)
                else:
                    self.entries[storage_name] = previous_entry

                if previous_trust is None:
                    self.peer_trust.pop(peer, None)
                else:
                    self.peer_trust[peer] = previous_trust

                raise

        except KeyStoreError:
            raise

        except Exception as exc:
            raise KeyStoreError(
                "Could not import peer public key"
            ) from exc

    def _decrypt_peer_entry(self, peer: str) -> bytes:
        """Decrypt an imported peer public key without checking trust."""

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
                raise KeyStoreError(
                    "Stored peer key is not public"
                )

            return key.publickey().export_key(format="PEM")

        except KeyStoreError:
            raise

        except Exception as exc:
            raise KeyStoreError(
                "Could not retrieve peer public key"
            ) from exc

    def get_peer_fingerprint(self, peer: str) -> str:
        """Return the SHA-256 fingerprint of an imported peer key."""

        if not isinstance(peer, str) or not peer or "\x00" in peer:
            raise KeyStoreError("Invalid peer name")

        public_pem = self._decrypt_peer_entry(peer)
        fingerprint = self._fingerprint_from_pem(public_pem)

        # Colon-separated uppercase hexadecimal representation.
        return ":".join(
            fingerprint[index:index + 2]
            for index in range(0, len(fingerprint), 2)
        )

    def trust_peer(
        self,
        peer: str,
        expected_fingerprint: str
    ) -> None:
        """Trust a peer only after independently verifying its fingerprint."""

        if not isinstance(peer, str) or not peer or "\x00" in peer:
            raise KeyStoreError("Invalid peer name")

        actual = self._normalize_fingerprint(
            self.get_peer_fingerprint(peer)
        )

        expected = self._normalize_fingerprint(
            expected_fingerprint
        )

        if not hmac.compare_digest(actual, expected):
            raise KeyStoreError(
                "Peer fingerprint verification failed"
            )

        previous = self.peer_trust.get(peer)
        self.peer_trust[peer] = actual

        try:
            self._save()
        except KeyStoreError:
            if previous is None:
                self.peer_trust.pop(peer, None)
            else:
                self.peer_trust[peer] = previous
            raise

    def is_peer_trusted(self, peer: str) -> bool:
        """Check whether the peer's current public key is trusted."""

        if not isinstance(peer, str) or not peer or "\x00" in peer:
            return False

        try:
            actual = self._normalize_fingerprint(
                self.get_peer_fingerprint(peer)
            )

            trusted = self.peer_trust.get(peer)

            if not isinstance(trusted, str):
                return False

            trusted = self._normalize_fingerprint(trusted)

            return hmac.compare_digest(actual, trusted)

        except KeyStoreError:
            return False

    def get_peer_public_key(self, peer: str) -> bytes:
        """Retrieve a peer public key only after trust verification."""

        if not isinstance(peer, str) or not peer or "\x00" in peer:
            raise KeyStoreError("Invalid peer name")

        if not self.is_peer_trusted(peer):
            raise KeyStoreError(
                f"Peer '{peer}' is not trusted"
            )

        return self._decrypt_peer_entry(peer)
