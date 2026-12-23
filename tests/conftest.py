"""Shared pytest fixtures for isolated PayShield security tests."""
import pytest

from app.rate_limit import reset_login_attempts


@pytest.fixture(autouse=True)
def isolate_login_rate_limiter():
    """Prevent login attempts in one test from affecting another test."""
    reset_login_attempts()
    yield
    reset_login_attempts()
