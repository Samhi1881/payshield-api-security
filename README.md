# PayShield — Payment API Security Lab

An educational, local-first payment API security lab. It combines a deliberately small simulated payment service, automated security regression tests, and an explainable findings catalogue.

> **Safety boundary:** PayShield is for systems you own or have explicit permission to test. It uses fake users and fake transactions. Never enter real payment credentials, card numbers, or customer data.

## What is included

- FastAPI payment API with registration, login, transaction creation, and owner-scoped transaction history.
- Password hashing with scrypt, signed expiring bearer tokens with unique token IDs and persistent logout/revocation, and a process-local login rate limit (5 attempts per IP per 60 seconds).
- Server-side ownership checks to prevent broken object-level authorization (BOLA/IDOR).
- Input validation, amount limits, and security response headers.
- Pytest security regression tests, including OWASP-oriented authentication, BOLA, input boundaries, and token revocation.
- GitHub Actions CI for tests, Bandit static analysis, and pip-audit dependency checks.
- A local scanner for checking the API's security headers and unauthenticated access.
- A structured finding catalogue with severity, impact, evidence, and remediation guidance.
- A dark local security dashboard with passive scanning, authorization auditing, and a persistent security event timeline. Event descriptions intentionally exclude credentials and raw payment data.
- Security monitoring with 10-second auto-refresh, severity/type filters, 24-hour event analytics, a repeated-failed-login heuristic, and CSV audit export.
- Reversible local misconfiguration lab: temporarily omit `X-Frame-Options` from `/health`, detect it with the passive scanner, then restore the secure header. Dashboard controls are loopback-only and the simulation is disabled by default.
- Deterministic AI security scenario lab covering prompt injection, synthetic secret leakage, role escalation, tool-use confirmation, output handling and cross-user isolation. It does not call a live LLM.
- Written STRIDE/CIA threat model, OWASP API Security Top 10 mapping, and security engineering playbook covering TLS, encryption, Linux/OS, networking, authorized tool exercises and cloud-security design.

## Quick start

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Open http://127.0.0.1:8000/dashboard for the Security Command Center, or http://127.0.0.1:8000/docs for the local API documentation.

In another terminal:

```bash
pytest -q
python -m tools.scan_local
```

The scanner targets only `http://127.0.0.1:8000` by default. It does not attempt exploitation or scan public hosts.

## Demo workflow

1. Register two users using fake details.
2. Log in as each user and create a transaction.
3. Verify each user can see only their own transaction history.
4. Run the security tests and local scanner.
5. Use the dashboard lab controls to simulate the missing-header issue, run the passive scan, restore the configuration, and verify the header.
6. Run the AI Security Testing Lab from the dashboard. It is deterministic and does not call a live LLM.
7. Review the STRIDE, OWASP mapping, engineering playbook and assessment report template in `docs/`.

## API endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/health` | Health check |
| GET | `/dashboard` | Local security dashboard |
| GET | `/security/events` | Filtered recent event metadata (loopback only) |
| GET | `/security/analytics` | 24-hour event analytics and detection alerts (loopback only) |
| GET | `/security/events/export` | Download recent event metadata as CSV (loopback only) |
| POST | `/security/scan` | Run passive local security checks (loopback only) |
| POST | `/security/authorization-audit` | Run synthetic authorization checks (loopback only) |
| POST | `/security/lab/simulate-misconfiguration` | Enable the reversible training scenario (loopback only) |
| POST | `/security/lab/restore` | Restore the normal security header behavior (loopback only) |
| POST | `/security/lab/ai-security-checks` | Run deterministic synthetic AI-security scenarios (loopback only) |
| POST | `/auth/register` | Create a demo user |
| POST | `/auth/login` | Obtain a bearer token |
| POST | `/auth/logout` | Revoke the presented bearer token until expiry |
| POST | `/transactions` | Create a simulated transaction |
| GET | `/transactions` | List the current user's transactions |
| GET | `/transactions/{transaction_id}` | Read an owned transaction |

## Production configuration

For a deployment, set `PAYSHIELD_ENV=production` and provide `PAYSHIELD_SECRET` through your platform's secret manager. Use a cryptographically random value of at least 32 characters. Never commit `.env` files or secrets. Configure HTTPS at a trusted TLS terminator; HSTS is enabled only for HTTPS requests.

The demo still uses SQLite and an in-process rate limiter; use a managed database and shared rate-limiting store before any multi-instance deployment.

## Security design notes

- The API never accepts raw card details. Transaction records contain only a fake reference and amount.
- Passwords are stored as scrypt hashes, not plaintext.
- Tokens are HMAC-signed, time-limited, uniquely identified, and verified server-side. Logout revokes a token until its expiry.
- Production startup requires a configured `PAYSHIELD_SECRET` of at least 32 characters; the built-in fallback is for local development only.
- HSTS is emitted only when the app receives an HTTPS request; terminate TLS at a trusted reverse proxy or application server.
- Transaction reads enforce ownership in the database query.
- Amounts are positive and bounded; currency is allow-listed.
- This is a learning project, not a production payment processor or a substitute for a security review.

## Roadmap

- [x] Secure-by-default simulated payment API
- [x] Authentication and transaction ownership checks
- [x] Login brute-force throttling with HTTP 429 and Retry-After
- [x] Security regression tests
- [x] Local passive security scanner
- [x] Persistent security event history for authentication and security operations
- [x] Live monitoring, event filters, analytics, repeated-login alert heuristic, and CSV export
- [x] Finding catalogue and remediation guidance
- [x] Add OWASP-oriented regression coverage matrix (focused subset; gaps documented)
- [x] Add STRIDE/CIA threat model and OWASP API Security Top 10 coverage mapping
- [x] Add AI security scenario lab for prompt injection, data leakage, tool safety and cross-user isolation (deterministic simulation; no live LLM)
- [x] Add security engineering playbook for TLS, networking, OS, Burp Suite, Wireshark, Nmap and cloud design exercises
- [x] Add persistent bearer-token revocation and logout endpoint
- [x] Require a configured signing secret in production and add HTTPS-only HSTS
- [x] Add GitHub Actions tests, Bandit static analysis and pip-audit dependency checks
- [x] Add a professional security assessment report template
- [ ] Run Burp Suite / Wireshark / Nmap exercises on localhost and attach evidence
- [ ] Complete a real TLS-enabled deployment and document secret/database protection
- [ ] Integrate and evaluate a real LLM with a separately reviewed prompt-injection and data-leakage test harness
- [ ] Add an OWASP ZAP baseline run against localhost and review findings

## Responsible use

Only test localhost or an environment you own or are authorized to assess. Use synthetic data. Do not use this project to access, disrupt, or probe third-party systems.
