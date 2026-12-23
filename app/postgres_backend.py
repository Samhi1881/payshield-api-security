"""PostgreSQL engine and initial schema bootstrap for staged migration."""
import os

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

SCHEMA = [
    """CREATE TABLE IF NOT EXISTS users(
        id BIGSERIAL PRIMARY KEY,email VARCHAR(254) UNIQUE NOT NULL,password_hash TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS transactions(
        id BIGSERIAL PRIMARY KEY,owner_id BIGINT NOT NULL REFERENCES users(id),
        amount NUMERIC(12,2) NOT NULL CHECK(amount>0),currency VARCHAR(3) NOT NULL,
        reference VARCHAR(40) NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS security_events(
        id BIGSERIAL PRIMARY KEY,created_at TIMESTAMPTZ NOT NULL,event_type TEXT NOT NULL,
        severity TEXT NOT NULL,description VARCHAR(240) NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS revoked_tokens(
        jti VARCHAR(64) PRIMARY KEY,expires_at BIGINT NOT NULL,revoked_at TIMESTAMPTZ NOT NULL
    )""",
]


def get_engine():
    url = os.getenv("PAYSHIELD_DATABASE_URL", "")
    if not url.startswith(("postgresql://", "postgresql+psycopg://")):
        raise RuntimeError("A PostgreSQL PAYSHIELD_DATABASE_URL is required.")
    parsed = make_url(url)
    sslmode = os.getenv("PAYSHIELD_POSTGRES_SSLMODE", "require")
    if sslmode not in {"require", "verify-ca", "verify-full", "prefer", "disable"}:
        raise RuntimeError("PAYSHIELD_POSTGRES_SSLMODE is invalid.")
    if os.getenv("PAYSHIELD_ENV", "development").lower() == "production" and sslmode == "disable":
        raise RuntimeError("PostgreSQL TLS cannot be disabled in production.")
    connect_args = {"sslmode": sslmode}
    return create_engine(
        parsed,
        pool_pre_ping=True,
        pool_size=5,
        max_overflow=10,
        connect_args=connect_args,
    )


def migrate_schema():
    engine = get_engine()
    with engine.begin() as conn:
        for statement in SCHEMA:
            conn.execute(text(statement))
    return {"backend": "postgresql", "statements": len(SCHEMA)}
