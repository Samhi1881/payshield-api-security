# PayShield production hardening

This branch introduces staged components for all seven requested upgrades. It deliberately does not pretend that credentials, cloud services, data migration or deployment wiring have already happened.

1. PostgreSQL: app/postgres_backend.py supplies a TLS-required SQLAlchemy engine and initial core schema. Existing API routes still use SQLite-specific DB-API behavior; migrate them to a repository abstraction before cutover.
2. React: frontend/ is a Vite + React starter. Build with npm install and npm run build from frontend. Configure a same-origin reverse proxy before replacing the current dashboard.
3. Encryption: app/crypto_storage.py provides authenticated Fernet encryption for selected sensitive fields. It does not encrypt the entire SQLite file, database tablespace or backups. Use managed encrypted storage and encrypted backups for complete at-rest coverage.
4. Distributed rate limiting: app/distributed_rate_limit.py provides Redis sorted-set sliding-window enforcement using an atomic Lua script. Configure PAYSHIELD_REDIS_URL with rediss:// and deploy Redis. The existing login route still needs to be switched to this adapter.
5. Webhook ordering: app/webhook_ordering.py rejects non-increasing provider sequence values. Add provider_sequence to transaction_status and call this after authenticating a provider event. Existing generic HMAC events do not yet carry a trusted sequence.
6. Live AI evaluation: app/ai_security_evaluation.py runs adversarial smoke cases against a configured live endpoint. Supply a dedicated evaluation endpoint/key and manually review outputs; this is not a comprehensive benchmark.
7. PayPal: app/payment_provider.py implements OAuth, order creation and server-side webhook verification API calls. Configure PAYPAL_CLIENT_ID, PAYPAL_CLIENT_SECRET and PAYPAL_WEBHOOK_ID. Default endpoint is sandbox. Capture, refunds, reconciliation and end-to-end sandbox tests remain before live payments.

Do not use production payment credentials or real card data in this educational project.