# PayShield production-hardening status

This branch adds integration components for seven upgrade areas. It is an educational, local-first project; it is not a production payment processor. External credentials, hosted services, migrations and deployment must be configured and verified separately.

1. **PostgreSQL:** `app/postgres_backend.py` supplies a TLS-required SQLAlchemy engine and core schema. `app/migrate_sqlite_to_postgres.py` provides an idempotent one-way copy for users, transactions, security events and revoked tokens. It is not a live cutover: payment methods, webhook receipts, findings and transaction status are not migrated, and all API routes still use SQLite. Verify row counts and backups, migrate the remaining tables, and switch the repository layer before cutover.
2. **React:** `frontend/` is a Vite + React dashboard starter. It includes a Vite development proxy for the local FastAPI service. It is not yet a replacement for the existing dashboard and needs a production same-origin deployment configuration.
3. **Field encryption:** `app/crypto_storage.py` provides Fernet authenticated encryption and keyed lookup fingerprints. Synthetic payment token references are now encrypted at rest when `PAYSHIELD_DATA_ENCRYPTION_KEY` is configured; production refuses new payment-token storage without the key. Legacy rows are backfilled when the key is present. This does not encrypt the SQLite file, database tablespace or backups; key rotation requires a dedicated re-encryption migration. Use managed encrypted storage and encrypted backups for complete at-rest coverage.
4. **Distributed rate limiting:** `app/distributed_rate_limit.py` provides Redis sorted-set sliding-window enforcement using an atomic Lua script. The login route calls this adapter; when `PAYSHIELD_REDIS_URL` is absent it falls back to the process-local limiter. Configure a private `rediss://` Redis endpoint for multi-instance operation. Redis outage behavior is fail-closed by default.
5. **Webhook ordering:** `app/webhook_ordering.py` rejects non-increasing sequence values. The synthetic HMAC webhook route requires a positive `sequence` field and applies the guard after signature verification. This sequence is part of the demo's signed payload; it is not a PayPal-provided sequence. The PayPal adapter is separate and is not wired to the synthetic webhook route.
6. **Live AI evaluation:** `app/ai_security_evaluation.py` is a smoke-test harness for a separately configured evaluator endpoint. It is not a comprehensive benchmark or a certification of model safety. Review outputs manually and use synthetic canaries only.
7. **PayPal:** `app/payment_provider.py` implements OAuth, order creation and server-side webhook verification API calls. Configure `PAYPAL_CLIENT_ID`, `PAYPAL_CLIENT_SECRET` and `PAYPAL_WEBHOOK_ID`; the default endpoint is sandbox. The adapter is not wired into user-facing payment routes. The adapter now includes order capture and full/partial refunds with caller-supplied PayPal idempotency keys. It is still not wired into user-facing routes; durable idempotency records, reconciliation, transaction mapping and end-to-end sandbox tests remain before any real integration.

Do not use production payment credentials or real card data in this educational project.


## Latest verification boundaries

- Automated tests cover encrypted token persistence, duplicate-token detection, mocked PayPal create/capture/refund/verification calls and Redis limiter behavior.
- Mocked provider tests are not a substitute for a real PayPal Developer sandbox transaction.
- The PostgreSQL copy utility covers only the four core tables listed above. Do not point production traffic at PostgreSQL until all route queries, schema, migrations, concurrency behavior and rollback have been tested.
- Local Docker services are provided in `docker-compose.yml`; the application does not automatically start them.
