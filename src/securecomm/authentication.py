"""Password-based authentication and session management."""

import hashlib
import json
import os
import re
import secrets
import tempfile
import threading
import time

from pathlib import Path
import token

import bcrypt

from .errors import AuthenticationError


_FORMAT_VERSION = 1
_BCRYPT_ROUNDS = 12
_MIN_PASSWORD_LENGTH = 15
_MAX_PASSWORD_BYTES = 72
_SESSION_IDLE_TIMEOUT = 15 * 60       # 15 minutes
_SESSION_ABSOLUTE_TIMEOUT = 8 * 60 * 60  # 8 hours


class UserStore:
    """Manage registered users and authenticated sessions."""

    def __init__(self, path: str) -> None:
        """Open an existing user database or create a new one."""

        self.path = Path(path)
        self._lock = threading.RLock()

        # Store only hashes of active session tokens.
        self._sessions: dict[str, dict] = {}

        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)

            if self.path.exists():
                self._load()
            else:
                self.users = {}
                self._save()

        except AuthenticationError:
            raise
        except Exception as exc:
            raise AuthenticationError(
                "Could not initialize user database"
            ) from exc

    @staticmethod
    def _validate_username(username: str) -> str:
        """Validate and normalize a username."""

        if not isinstance(username, str):
            raise AuthenticationError("Invalid username")

        username = username.strip()

        if (
            not username
            or len(username) > 128
            or not re.fullmatch(r"[\w.@+-]+", username)
        ):
            raise AuthenticationError("Invalid username")

        return username

    @staticmethod
    def _validate_password(password: str) -> bytes:
        """Validate a password and return its UTF-8 representation."""

        if not isinstance(password, str):
            raise AuthenticationError("Password must be a string")

        password_bytes = password.encode("utf-8")

        if len(password) < _MIN_PASSWORD_LENGTH:
            raise AuthenticationError(
                "Password must contain at least 8 characters"
            )

        if len(password_bytes) > _MAX_PASSWORD_BYTES:
            raise AuthenticationError(
                "Password must not exceed 72 UTF-8 bytes"
            )

        if not password.strip():
            raise AuthenticationError("Password cannot be empty")

        return password_bytes

    def _load(self) -> None:
        """Load registered users from the JSON database."""

        try:
            with self.path.open("r", encoding="utf-8") as file:
                data = json.load(file)

            if data.get("version") != _FORMAT_VERSION:
                raise AuthenticationError(
                    "Unsupported user database version"
                )

            users = data.get("users")

            if not isinstance(users, dict):
                raise AuthenticationError(
                    "Invalid user database structure"
                )

            for username, password_hash in users.items():
                if (
                    not isinstance(username, str)
                    or not isinstance(password_hash, str)
                    or not password_hash.startswith("$2")
                ):
                    raise AuthenticationError(
                        "Invalid user database entry"
                    )

                try:
                    bcrypt.checkpw(
                        b"validation-only",
                        password_hash.encode("ascii")
                    )
                except (ValueError, TypeError) as exc:
                    raise AuthenticationError(
                        "Invalid stored password hash"
                    ) from exc

            self.users = users

        except AuthenticationError:
            raise
        except Exception as exc:
            raise AuthenticationError(
                "Could not read user database"
            ) from exc

    def _save(self) -> None:
        """Save the user database atomically with restricted permissions."""

        data = {
            "version": _FORMAT_VERSION,
            "users": self.users
        }

        temp_path = None

        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=self.path.parent,
                prefix=".users_",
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
            raise AuthenticationError(
                "Could not save user database"
            ) from exc

        finally:
            if temp_path is not None:
                try:
                    temp_path.unlink(missing_ok=True)
                except OSError:
                    pass

    def register(self, username: str, password: str) -> None:
        """Register a user using a bcrypt password hash."""

        username = self._validate_username(username)
        password_bytes = self._validate_password(password)

        with self._lock:
            if username in self.users:
                raise AuthenticationError(
                    "Username already exists"
                )

            try:
                password_hash = bcrypt.hashpw(
                    password_bytes,
                    bcrypt.gensalt(rounds=_BCRYPT_ROUNDS)
                ).decode("ascii")

                self.users[username] = password_hash

                try:
                    self._save()
                except AuthenticationError:
                    del self.users[username]
                    raise

            except AuthenticationError:
                raise
            except Exception as exc:
                raise AuthenticationError(
                    "Could not register user"
                ) from exc

    def verify(self, username: str, password: str) -> bool:
        """Verify user credentials against the stored bcrypt hash."""

        try:
            username = self._validate_username(username)

            if not isinstance(password, str):
                return False

            password_bytes = password.encode("utf-8")

            if len(password_bytes) > _MAX_PASSWORD_BYTES:
                return False

            with self._lock:
                password_hash = self.users.get(username)

            if password_hash is None:
                return False

            return bcrypt.checkpw(
                password_bytes,
                password_hash.encode("ascii")
            )

        except (ValueError, TypeError, UnicodeError):
            return False

    def login(self, username: str, password: str) -> str:
        """Authenticate a user and return a random session token."""

        if not self.verify(username, password):
            raise AuthenticationError("Invalid username or password")

        username = self._validate_username(username)

        token = secrets.token_urlsafe(32)

        token_hash = hashlib.sha256(
            token.encode("utf-8")
        ).hexdigest()

        current_time = time.monotonic()

        with self._lock:
            self._sessions[token_hash] = {
                "username": username,
                "created_at": current_time,
                "last_activity": current_time
            }

        return token

    def validate_token(self, token: str) -> str | None:
        """Return the username for a valid, non-expired session."""

        if not isinstance(token, str) or not token:
            return None

        token_hash = hashlib.sha256(
            token.encode("utf-8")
        ).hexdigest()

        current_time = time.monotonic()

        with self._lock:
            session = self._sessions.get(token_hash)

            if session is None:
                return None

            idle_time = current_time - session["last_activity"]
            session_age = current_time - session["created_at"]

            if (
                idle_time >= _SESSION_IDLE_TIMEOUT
                or session_age >= _SESSION_ABSOLUTE_TIMEOUT
            ):
                del self._sessions[token_hash]
                return None

            session["last_activity"] = current_time

            return session["username"]

    def logout(self, token: str) -> None:
        """Invalidate an existing session token."""

        if not isinstance(token, str) or not token:
            return

        token_hash = hashlib.sha256(
            token.encode("utf-8")
        ).hexdigest()

        with self._lock:
            self._sessions.pop(token_hash, None)
