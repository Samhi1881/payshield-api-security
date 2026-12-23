# Local infrastructure quick start

This repository includes optional local PostgreSQL and Redis services. They are development dependencies, not a production deployment and not an automatic database cutover.

## Start services

Install Docker Desktop, then run:

```bash
docker compose --profile infrastructure up -d
docker compose ps
```

The services bind to loopback only. Development defaults are deliberately local-only; override passwords before exposing or sharing the services. Never reuse these defaults in production.

## Configure PayShield

Copy `.env.example` to `.env`, replace the placeholder secrets, and generate a Fernet key. The example sets `PAYSHIELD_POSTGRES_SSLMODE=disable` only for the local Docker database, which does not ship with TLS. The application defaults to `require` and refuses `disable` when `PAYSHIELD_ENV=production`.

```bash
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Use the generated value for `PAYSHIELD_DATA_ENCRYPTION_KEY`. Keep it in a secret manager or local untracked `.env` file. Losing this key makes encrypted values unrecoverable.

## Current integration boundary

- Redis is consumed by the login limiter when `PAYSHIELD_REDIS_URL` is configured.
- PostgreSQL can be initialized with `python -c "from app.postgres_backend import migrate_schema; print(migrate_schema())"`.
- The current API persistence layer still uses SQLite. Initializing PostgreSQL does **not** migrate user accounts, transactions, findings, webhook receipts, security events, or revoked tokens, and does not switch API routes to PostgreSQL.
- The PayPal adapter remains optional and requires sandbox credentials. It does not process real payments.
- Encryption helpers are available, but the current SQLite database and backups are not encrypted by this setting alone.

Stop services with `docker compose --profile infrastructure down`. Add `-v` only when you intentionally want to delete the local database and Redis volumes.
