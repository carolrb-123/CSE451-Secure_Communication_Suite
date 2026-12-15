"""Unit tests for the authentication module."""

import json

import pytest

from securecomm.authentication import UserStore
from securecomm.errors import AuthenticationError


@pytest.fixture
def user_store(tmp_path):
    """Create a temporary user database."""
    path = tmp_path / "users.json"
    return UserStore(str(path))


def test_create_user_database(tmp_path):
    path = tmp_path / "users.json"

    store = UserStore(str(path))

    assert path.exists()
    assert store.users == {}


def test_register_user(user_store):
    user_store.register("alice", "StrongPassword123!")

    assert "alice" in user_store.users


def test_duplicate_registration(user_store):
    user_store.register("alice", "StrongPassword123!")

    with pytest.raises(AuthenticationError):
        user_store.register("alice", "AnotherPassword123!")


def test_weak_password_rejected(user_store):
    with pytest.raises(AuthenticationError):
        user_store.register("alice", "123")


def test_empty_username_rejected(user_store):
    with pytest.raises(AuthenticationError):
        user_store.register("", "StrongPassword123!")


def test_password_is_not_stored_in_plaintext(user_store):
    password = "StrongPassword123!"

    user_store.register("alice", password)

    content = user_store.path.read_text(encoding="utf-8")

    assert password not in content


def test_password_is_hashed_with_bcrypt(user_store):
    user_store.register("alice", "StrongPassword123!")

    password_hash = user_store.users["alice"]

    assert password_hash.startswith("$2")
    assert password_hash != "StrongPassword123!"


def test_verify_correct_password(user_store):
    user_store.register("alice", "StrongPassword123!")

    assert user_store.verify(
        "alice",
        "StrongPassword123!"
    ) is True


def test_verify_incorrect_password(user_store):
    user_store.register("alice", "StrongPassword123!")

    assert user_store.verify(
        "alice",
        "WrongPassword123!"
    ) is False


def test_verify_unknown_user(user_store):
    assert user_store.verify(
        "unknown",
        "StrongPassword123!"
    ) is False


def test_user_database_persistence(tmp_path):
    path = tmp_path / "users.json"

    store1 = UserStore(str(path))
    store1.register("alice", "StrongPassword123!")

    store2 = UserStore(str(path))

    assert store2.verify(
        "alice",
        "StrongPassword123!"
    ) is True


def test_login_success(user_store):
    user_store.register("alice", "StrongPassword123!")

    token = user_store.login(
        "alice",
        "StrongPassword123!"
    )

    assert isinstance(token, str)
    assert len(token) > 20


def test_login_wrong_password(user_store):
    user_store.register("alice", "StrongPassword123!")

    with pytest.raises(AuthenticationError):
        user_store.login("alice", "WrongPassword123!")


def test_login_unknown_user(user_store):
    with pytest.raises(AuthenticationError):
        user_store.login("unknown", "StrongPassword123!")


def test_validate_token(user_store):
    user_store.register("alice", "StrongPassword123!")

    token = user_store.login(
        "alice",
        "StrongPassword123!"
    )

    assert user_store.validate_token(token) == "alice"


def test_invalid_token(user_store):
    assert user_store.validate_token("invalid-token") is None


def test_logout(user_store):
    user_store.register("alice", "StrongPassword123!")

    token = user_store.login(
        "alice",
        "StrongPassword123!"
    )

    user_store.logout(token)

    assert user_store.validate_token(token) is None


def test_multiple_sessions(user_store):
    user_store.register("alice", "StrongPassword123!")

    token1 = user_store.login("alice", "StrongPassword123!")
    token2 = user_store.login("alice", "StrongPassword123!")

    assert token1 != token2
    assert user_store.validate_token(token1) == "alice"
    assert user_store.validate_token(token2) == "alice"

    user_store.logout(token1)

    assert user_store.validate_token(token1) is None
    assert user_store.validate_token(token2) == "alice"


def test_session_tokens_are_not_stored_directly(user_store):
    user_store.register("alice", "StrongPassword123!")

    token = user_store.login("alice", "StrongPassword123!")

    assert token not in user_store._sessions
    assert token not in user_store._sessions.values()


def test_invalid_token_types(user_store):
    assert user_store.validate_token(None) is None
    assert user_store.validate_token("") is None


def test_invalid_password_length(user_store):
    with pytest.raises(AuthenticationError):
        user_store.register("alice", "A" * 100)


def test_database_contains_only_user_hashes(user_store):
    user_store.register("alice", "StrongPassword123!")

    data = json.loads(
        user_store.path.read_text(encoding="utf-8")
    )

    assert list(data["users"].keys()) == ["alice"]
    assert data["users"]["alice"].startswith("$2")
