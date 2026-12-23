# PayShield Threat Model (STRIDE + CIA)

## Scope and assumptions
PayShield is a local educational payment-API simulation. It stores synthetic users and simulated transaction metadata only; it does not process card numbers, bank credentials, real funds, or production customer data. The intended deployment is loopback-only on a developer workstation.

## Assets
- Synthetic account identities and password hashes.
- HMAC token-signing secret and bearer tokens.
- Simulated transaction records and ownership relationships.
- Security-event metadata and scanner findings.
- Application availability and integrity of security configuration.

## Trust boundaries and data flows
1. Browser dashboard → FastAPI HTTP endpoints.
2. Unauthenticated client → registration and login endpoints.
3. Authenticated client → transaction endpoints with bearer token.
4. FastAPI → SQLite database.
5. Local dashboard → loopback-only scanner and audit endpoints.

The browser and API are separate trust zones. Request bodies, headers, identifiers, and all user-controlled strings are untrusted. Database access is a separate persistence boundary.

## STRIDE analysis
| Threat | Example in this lab | Existing control / evidence | Residual risk / next step |
|---|---|---|---|
| Spoofing | Attacker attempts to impersonate a user | scrypt password hashing; HMAC-signed expiring bearer tokens | Add MFA concepts and token revocation for a production design |
| Tampering | User changes a transaction ID or amount | Pydantic validation; owner predicate in SQL; regression tests | Add database integrity constraints and audit trails for state changes |
| Repudiation | User disputes an operation | Timestamped security-event metadata | Events are local and not tamper-evident; production needs protected centralized logs |
| Information disclosure | User reads another user's transaction | Ownership-scoped queries; cross-user authorization audit | Add data classification, retention policy and encryption-at-rest deployment controls |
| Denial of service | Repeated login attempts | Process-local rolling login limiter; 429 and Retry-After | Limiter is not distributed and resets on restart; production needs gateway/shared rate limiting |
| Elevation of privilege | User accesses a privileged local lab endpoint remotely | Loopback checks on scanner, audit and lab controls | Add explicit role model if administrative features are introduced |

## CIA assessment
- **Confidentiality:** password hashes rather than plaintext; bearer-token authentication; owner-scoped transaction reads; synthetic data only. Remaining concern: local SQLite file and signing secret require operating-system access controls.
- **Integrity:** validated request schemas, parameterized SQL, HMAC token verification, and regression tests. Remaining concern: no tamper-evident database audit log.
- **Availability:** local rate limiting and bounded inputs. Remaining concern: process-local limiter and single-process SQLite are not highly available or distributed.

## Abuse cases and security requirements
- A user must never read another user's transaction by changing an object identifier.
- An unauthenticated caller must not create or list transactions.
- Invalid, expired, or modified tokens must be rejected.
- Oversized or malformed transaction fields must be rejected before persistence.
- Remote clients must not invoke local-only scanner, audit, or training-lab operations.
- Logs must not include passwords, bearer tokens, or payment credentials.

## Review checklist
- [ ] Confirm every object lookup includes the authenticated owner where applicable.
- [ ] Confirm secrets are not committed and are loaded from environment/configuration.
- [ ] Confirm HTTPS is enforced in any non-local deployment.
- [ ] Confirm logs exclude credentials and sensitive payment data.
- [ ] Confirm rate limits work across workers and instances in a production architecture.
- [ ] Re-run regression tests after every authorization or input-validation change.

This is a project-level learning threat model, not a formal assessment or certification.
