import pytest
from cryptography.fernet import Fernet

from app.crypto_storage import decrypt_value, encrypt_value
from app.payment_provider import PayPalClient, PayPalConfigurationError
from app.postgres_backend import get_engine


def test_field_encryption_round_trip(monkeypatch):
    monkeypatch.setenv("PAYSHIELD_DATA_ENCRYPTION_KEY", Fernet.generate_key().decode("ascii"))
    plaintext = "synthetic-sensitive-value"
    ciphertext = encrypt_value(plaintext)
    assert ciphertext != plaintext
    assert decrypt_value(ciphertext) == plaintext


def test_field_encryption_rejects_tampering(monkeypatch):
    monkeypatch.setenv("PAYSHIELD_DATA_ENCRYPTION_KEY", Fernet.generate_key().decode("ascii"))
    ciphertext = encrypt_value("synthetic-value")
    replacement = ("A" if ciphertext[0] != "A" else "B") + ciphertext[1:]
    with pytest.raises(ValueError, match="Ciphertext authentication failed"):
        decrypt_value(replacement)


def test_field_encryption_requires_key(monkeypatch):
    monkeypatch.delenv("PAYSHIELD_DATA_ENCRYPTION_KEY", raising=False)
    with pytest.raises(RuntimeError, match="not configured"):
        encrypt_value("synthetic-value")


def test_postgres_backend_rejects_missing_database_url(monkeypatch):
    monkeypatch.delenv("PAYSHIELD_DATABASE_URL", raising=False)
    with pytest.raises(RuntimeError, match="PostgreSQL"):
        get_engine()


def test_paypal_client_requires_credentials(monkeypatch):
    monkeypatch.delenv("PAYPAL_CLIENT_ID", raising=False)
    monkeypatch.delenv("PAYPAL_CLIENT_SECRET", raising=False)
    with pytest.raises(PayPalConfigurationError, match="credentials"):
        PayPalClient()


def test_postgres_local_docker_allows_explicit_ssl_disable(monkeypatch):
    monkeypatch.setenv(
        "PAYSHIELD_DATABASE_URL",
        "postgresql+psycopg://payshield:local-development-only@127.0.0.1:5432/payshield"
    )
    monkeypatch.setenv("PAYSHIELD_ENV", "development")
    monkeypatch.setenv("PAYSHIELD_POSTGRES_SSLMODE", "disable")
    engine = get_engine()
    assert engine.url.database == "payshield"


def test_postgres_production_rejects_disabled_tls(monkeypatch):
    monkeypatch.setenv(
        "PAYSHIELD_DATABASE_URL",
        "postgresql+psycopg://payshield:password@db.example.test:5432/payshield"
    )
    monkeypatch.setenv("PAYSHIELD_ENV", "production")
    monkeypatch.setenv("PAYSHIELD_POSTGRES_SSLMODE", "disable")
    with pytest.raises(RuntimeError, match="TLS cannot be disabled"):
        get_engine()
