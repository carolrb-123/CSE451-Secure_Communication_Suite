"""Shared fixtures for the Secure Communication Suite test suite."""

import pytest


@pytest.fixture
def sample_data() -> bytes:
    """A reusable sample message for module tests."""
    return b"Secure Communication Suite test message"


@pytest.fixture
def sample_key() -> bytes:
    """A reusable 256-bit test key for cryptographic module tests."""
    return b"0123456789abcdef0123456789abcdef"
