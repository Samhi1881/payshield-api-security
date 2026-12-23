# PayShield threat model

## Scope

PayShield is a local educational payment API. It stores synthetic user accounts and simulated transaction metadata. It does not process money and must not store card numbers, CVVs, bank credentials, or real customer data.

## Assets

- User credentials and password hashes
- Bearer tokens
- Simulated transaction records
- API availability and integrity

## Trust boundaries

1. Client to API: all request fields and headers are untrusted.
2. API to SQLite: database queries must use parameters; ownership must be checked server-side.
3. Token to identity: token contents are untrusted until the signature and expiry are verified.

## STRIDE analysis

| Threat | Example | Mitigation in this project |
|---|---|---|
| Spoofing | Attacker impersonates a user | Password verification and signed expiring bearer tokens |
| Tampering | Client changes transaction fields | Pydantic validation and server-controlled owner ID |
| Repudiation | User disputes a simulated action | Transaction IDs and structured records; audit logging is a future improvement |
| Information disclosure | User reads another user's transaction | Owner-scoped database query and 404 response |
| Denial of service | Repeated login or API requests | Not fully mitigated; rate limiting and resource quotas are roadmap items |
| Elevation of privilege | User accesses another account's objects | Authorization check on every transaction read |

## Key assumptions and residual risks

- The default signing secret is for local development only. Set PAYSHIELD_SECRET to a long random value outside local demos.
- SQLite and the in-memory demo design are not intended for production scale.
- Login rate limiting, refresh-token rotation, MFA, audit logging, key rotation, and centralized secret management are not implemented yet.
- A security header check is a baseline check, not proof of application security.
- AI-generated security explanations must be treated as suggestions and reviewed by a human before being used.

## Validation plan

1. Run unit and API security tests.
2. Confirm user A cannot access user B's transaction.
3. Confirm missing and invalid tokens are rejected.
4. Submit invalid amounts, currencies, and references.
5. Review all findings and record evidence, severity, and remediation.
6. Re-run regression tests after each security fix.
