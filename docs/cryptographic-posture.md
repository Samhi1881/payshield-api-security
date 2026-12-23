# Cryptographic posture and JWT

## Authentication

PayShield issues signed JSON Web Tokens using HS256. Tokens contain:
- `sub`: numeric user identifier represented as a string, per JWT subject conventions.
- `iss`: `payshield-api`.
- `aud`: `payshield-client`.
- `iat` and `exp`: issue and expiry timestamps.
- `jti`: unique token identifier used by the revocation table.

The API pins verification to HS256 and validates issuer, audience, expiry and required claims. Logout revokes the JTI until token expiry. The signing key is configured with `PAYSHIELD_SECRET`; production mode refuses to start without it and keys shorter than 32 characters are rejected.

Passwords are hashed with scrypt and a per-password random salt. This project does not implement MFA, refresh tokens, account recovery, key rotation automation or a production secrets manager.

## Webhook cryptography

Payment webhooks use HMAC-SHA256 over the timestamp and exact raw request body. The receiver validates a five-minute timestamp window and compares signatures in constant time. Configure `PAYSHIELD_WEBHOOK_SECRET` outside source control.

## Crypto posture endpoint

`GET /security/crypto-audit` is loopback-only and reports:
- Password hashing and JWT integrity controls.
- Whether a sufficiently long webhook key is configured.
- Whether the request reached the app over HTTPS.
- The database encryption-at-rest gap.

The local SQLite database is **not encrypted at rest by this application**. The audit reports this as `NOT_IMPLEMENTED`; do not interpret the other PASS results as a full cryptographic assessment. For deployment, use an encrypted managed database or encrypted storage with access controls and backup protection.

## Deliberate infrastructure choices

SQLite and the vanilla HTML/CSS/JavaScript dashboard remain the project's low-friction local demo choices. PostgreSQL and React have not been implemented. If the project brief strictly mandates those technologies, treat them as separate migration work rather than claiming they are present.
