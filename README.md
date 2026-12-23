# PayShield — Payment API Security Lab

<p align="center">
  <strong>A local-first security engineering lab for a simulated payment API.</strong><br/>
  Authentication • authorization • API security testing • security monitoring • CI assurance
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.11-blue?logo=python" alt="Python 3.11"/>
  <img src="https://img.shields.io/badge/FastAPI-API-009688?logo=fastapi" alt="FastAPI"/>
  <img src="https://img.shields.io/badge/Security-Bandit%20%7C%20pip--audit-red" alt="Security checks"/>
  <img src="https://img.shields.io/badge/Tests-pytest-brightgreen?logo=pytest" alt="pytest"/>
  <img src="https://img.shields.io/badge/Scope-Local%20lab-lightgrey" alt="Local lab"/>
</p>

PayShield is an educational payment-API security project. It combines a small simulated payment service with defensive controls, a local security command centre, controlled security exercises, regression tests, and security documentation.

> **Safety boundary:** PayShield uses synthetic users and transaction references only. It does not process cards, bank credentials, real funds, or customer data. Run security exercises only against localhost or systems you own or are explicitly authorized to test.

## End-to-end architecture

The diagram below is the **PayShield end-to-end architecture**. It maps the client and dashboard layer, FastAPI application services, security engine, runtime data stores, optional integrations, and CI/CD validation flow.

![PayShield end-to-end architecture diagram](docs/images/payshield-architecture.svg)

**Diagram legend:** solid borders represent implemented runtime components; dashed borders represent optional or prepared integrations that are not fully wired into the running API. The current API persistence layer is SQLite. PostgreSQL is staged but has not replaced SQLite route persistence; the PayPal adapter is not yet connected to payment routes. Redis and live OpenAI explanation require configuration.

### Main components

| Component | Implementation | Responsibility |
|---|---|---|
| Client layer | Browser dashboard, HTTP/API clients | Interact with the simulated service and local security tools |
| API layer | FastAPI, Pydantic | Routes, request validation, middleware, response handling |
| Authentication | scrypt, HS256 JWT | Password hashing and standards-compliant expiring JWT access tokens |
| Authorization | FastAPI dependency + SQL owner predicates | Require identity and prevent cross-user transaction access |
| Persistence | SQLite | Users, transactions, security events, revoked token IDs |
| Rate limiting | Redis sliding-window adapter with process-local fallback | Shared enforcement when `PAYSHIELD_REDIS_URL` is configured; fail-closed by default on Redis errors |
| Security operations | Passive scanner, authorization audit, reversible lab | Inspect local API controls and demonstrate a safe configuration issue |
| Monitoring | Dashboard, event queries, analytics, CSV export | Review security activity and heuristic alerts |
| AI security exercises | Deterministic synthetic scenarios | Demonstrate AI threat-control concepts without calling a live LLM |
| Assurance | pytest, Bandit, pip-audit, OWASP ZAP, GitHub Actions | Regression testing, static analysis, dependency audit and baseline DAST |

## What the project does

### 1. Simulated payment API
- Register demo users and authenticate with email/password.
- Create and retrieve simulated transactions.
- Validate amount bounds, currency allow-list, and transaction-reference format.
- Never accept or store raw card data.

### 2. Authentication and authorization
- Hash passwords with **scrypt** using a per-password random salt.
- Issue **HS256 JWT access tokens** with issuer, audience, expiry, issued-at and unique token ID (JTI) claims.
- Reject invalid, expired, or revoked tokens.
- Revoke the presented token on logout and retain its JTI until expiry.
- Scope transaction reads by both transaction ID and authenticated owner ID to mitigate BOLA/IDOR.

### 3. API hardening
- Pydantic request validation and parameterized SQL.
- Security response headers: CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, and Cache-Control.
- HSTS is added only when the application receives an HTTPS request; TLS must be terminated by a trusted proxy/server.
- Login throttling: 5 attempts per IP in a 60-second window, followed by HTTP 429 and Retry-After.

### 4. Security Command Center
Open the local dashboard at `/dashboard`. It provides:
- Passive security scan of the local API.
- Synthetic authorization audit for cross-user access controls.
- Security event timeline with severity/type filters.
- 24-hour activity analytics and a repeated-failed-login heuristic.
- CSV export of recent security-event metadata.
- Ten-second monitoring refresh.
- Reversible training lab that temporarily omits X-Frame-Options from `/health`, allows the scanner to detect it, and restores the normal header.

The scanner and dashboard security-operation endpoints are restricted to loopback clients. The training misconfiguration is disabled by default, in-memory, and limited to the local health response.

### 5. Payment methods and webhook integrity
- Store synthetic payment-method token references only; unexpected PAN/CVV-style fields are rejected.
- Scope payment-method listing and deletion to the authenticated owner.
- Verify timestamped HMAC-SHA256 payment webhooks with constant-time comparison.
- Reject stale timestamps and replayed event IDs; update simulated transaction status only after verification.
- Require `PAYSHIELD_WEBHOOK_SECRET` (32+ characters) from the environment.

### 6. Vulnerability register and retesting
- Record severity, affected component, evidence, impact, and remediation.
- Track open, in-progress, and resolved findings.
- Record human-reviewed retest evidence. The retest endpoint records reviewer evidence; it does not run a scanner.

### 7. Vulnerability register and exports
- Add findings with severity, evidence, impact and remediation.
- Record human-reviewed retest evidence.
- Export findings as CSV or JSON for assessment records.

### 8. Cryptographic posture audit
- Review password hashing, JWT integrity, webhook key configuration, HTTPS and database-at-rest encryption status.
- The audit explicitly reports database encryption at rest as not implemented.

### 9. Optional AI vulnerability explanation
- `POST /security/ai/explain` uses the OpenAI Responses API when `OPENAI_API_KEY` is configured.
- Finding text is treated as untrusted input and basic secret-like patterns are redacted.
- The feature is optional, loopback-only, bounded by a request timeout, and does not expose tools or payment actions.
- Without a key, it returns HTTP 503; deterministic AI lab simulations remain separate.

### 8. AI Security Testing Lab
The dashboard can run six deterministic synthetic scenarios:
- Prompt-injection handling.
- Synthetic secret-leakage detection.
- Privilege-escalation resistance.
- Consequential tool-use confirmation.
- Untrusted output handling.
- Cross-user/tenant context isolation.

**Important:** these are design-control simulations. No live LLM is called, and they do not constitute testing of a deployed AI model.

## Request and data flow

1. A client sends a request to the FastAPI application.
2. Pydantic validates request fields before application logic processes them.
3. For protected routes, the bearer-token dependency verifies the HMAC signature and expiry, checks the JTI revocation table, and loads the user.
4. Transaction queries include the authenticated owner ID; callers cannot retrieve another user's transaction by changing an object ID.
5. The API writes concise security-event metadata for selected authentication and security operations. Credentials and raw payment data are intentionally excluded.
6. The local dashboard retrieves event metadata, analytics, scanner results, and audit results through loopback-only endpoints.
7. GitHub Actions runs pytest, Bandit, pip-audit, and an OWASP ZAP baseline scan against the local application.

## Technology stack

- **Language:** Python 3.11
- **API:** FastAPI, Pydantic, Uvicorn
- **Persistence:** SQLite
- **Security primitives:** Python `hashlib.scrypt`, `hmac`, signed bearer tokens
- **Frontend:** HTML, CSS, JavaScript
- **Testing:** pytest, HTTPX
- **Security assurance:** Bandit, pip-audit, GitHub Actions

## Repository structure

```text
payshield-api-security/
├── app/
│   ├── main.py              # API routes, middleware, persistence, security operations
│   ├── security.py          # Password hashing and token signing/verification
│   └── rate_limit.py        # Process-local login throttling
├── static/
│   ├── dashboard.html       # Security Command Center interface
│   ├── dashboard.css        # Dark dashboard styling
│   └── dashboard.js         # Dashboard API calls, filters, refresh, lab controls
├── tools/
│   ├── owasp_api_scanner.py # Passive local API scanner
│   ├── authz_audit.py       # Synthetic authorization audit
│   └── scan_local.py        # Local scanner command-line entry point
├── tests/                   # Authentication, authorization, scanner, lab and event tests
├── docs/
│   ├── images/              # Architecture diagram
│   ├── threat-model-stride.md
│   ├── owasp-api-security-mapping.md
│   ├── owasp-coverage.md
│   ├── security-findings.md
│   ├── authorization-audit.md
│   ├── rate-limiting.md
│   ├── ai-security-lab.md
│   ├── security-engineering-playbook.md
│   └── security-assessment-report-template.md
├── .github/workflows/security.yml
├── requirements.txt
└── README.md
```

## Optional local PostgreSQL and Redis

Docker Compose definitions are included for local infrastructure. Start them with `docker compose --profile infrastructure up -d`. See [local infrastructure setup](docs/local-infrastructure.md) and copy `.env.example` to `.env` after replacing all development placeholders. PostgreSQL is currently a staged backend and does not replace the SQLite API persistence layer; Redis is used by login throttling when configured.

## Quick start

### Requirements
- Python 3.11
- Git

### Windows PowerShell

```powershell
git clone https://github.com/Samhi1881/payshield-api-security.git
cd payshield-api-security

py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1

python -m pip install --upgrade pip
pip install -r requirements.txt

uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

Open:
- Dashboard: http://127.0.0.1:8000/dashboard
- API health: http://127.0.0.1:8000/health
- Interactive API docs: http://127.0.0.1:8000/docs

### Run tests and local scanner

In a second PowerShell terminal, activate the virtual environment and run:

```powershell
pytest -q
python -m tools.scan_local
```

The scanner targets `http://127.0.0.1:8000` by default. It is passive and does not attempt exploitation or scan public hosts.

## Demo walkthrough

1. Start the API on `127.0.0.1`.
2. Register two demo users through `POST /auth/register`.
3. Log in as each user through `POST /auth/login` and copy the returned bearer token.
4. Create a simulated transaction with `POST /transactions`.
5. List/read transactions with each user's token and verify that ownership is enforced.
6. Open the dashboard and run the passive scan and authorization audit.
7. Enable the reversible misconfiguration, scan `/health`, observe the missing-header finding, restore the configuration, and scan again.
8. Run the deterministic AI security scenarios.
9. Review the event timeline, analytics, and CSV export.
10. Run pytest and inspect the GitHub Actions checks.

## API endpoint reference

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/` | Redirect to dashboard |
| GET | `/dashboard` | Security Command Center |
| GET | `/health` | Health check |
| POST | `/auth/register` | Register a synthetic user |
| POST | `/auth/login` | Authenticate and receive bearer token |
| POST | `/auth/logout` | Revoke the presented bearer token |
| POST | `/payment-methods` | Add a synthetic tokenized payment method (authenticated) |
| GET | `/payment-methods` | List current user's synthetic payment methods (authenticated) |
| DELETE | `/payment-methods/{method_id}` | Remove an owned synthetic payment method (authenticated) |
| POST | `/webhooks/payment` | Verify signed synthetic payment webhook and update transaction status |
| POST | `/transactions` | Create a simulated transaction (authenticated) |
| GET | `/transactions` | List current user's transactions (authenticated) |
| GET | `/transactions/{transaction_id}` | Read an owned transaction (authenticated) |
| POST | `/security/scan` | Run passive local security checks (loopback only) |
| POST | `/security/authorization-audit` | Run synthetic authorization checks (loopback only) |
| GET | `/security/events` | Query event metadata (loopback only) |
| GET | `/security/analytics` | View 24-hour analytics and heuristic alerts (loopback only) |
| GET | `/security/events/export` | Export recent event metadata as CSV (loopback only) |
| POST | `/security/lab/simulate-misconfiguration` | Enable reversible training scenario (loopback only) |
| POST | `/security/lab/restore` | Restore normal header behavior (loopback only) |
| POST | `/security/lab/ai-security-checks` | Run synthetic AI security scenarios (loopback only) |
| GET | `/security/findings` | List local vulnerability findings (loopback only) |
| POST | `/security/findings` | Record a vulnerability finding (loopback only) |
| POST | `/security/findings/{finding_id}/retest` | Record human-reviewed retest evidence (loopback only) |
| GET | `/security/findings/export?format=csv` | Export vulnerability register as CSV (loopback only) |
| GET | `/security/findings/export?format=json` | Export vulnerability register as JSON (loopback only) |
| GET | `/security/crypto-audit` | Review cryptographic configuration and known gaps (loopback only) |
| POST | `/security/ai/explain` | Optional LLM explanation of a sanitized finding (loopback only) |

## Security design and known limitations

| Area | Current design | Limitation / production consideration |
|---|---|---|
| Passwords | scrypt password hashing | Add account recovery/MFA and operational credential controls |
| Tokens | HS256 JWT with issuer/audience/expiry/JTI and revocation | Define key rotation, refresh-token strategy, and stronger session management |
| Authorization | Owner-scoped transaction SQL | Extend authorization tests whenever new object endpoints are added |
| Login throttling | Redis-backed sliding window when configured; otherwise process-local fallback | Local fallback resets on restart; configure private Redis for shared multi-instance enforcement |
| Database | Local SQLite | Use managed database, access controls, backups, and encryption-at-rest controls for deployment |
| Transport | HSTS only on HTTPS requests | App is not itself a TLS terminator; deploy behind trusted HTTPS infrastructure |
| Monitoring | Local event metadata and heuristic alert | Not tamper-evident or centralized; production needs protected logs, retention, alert routing |
| Scanner | Passive, fixed localhost target | Not a full penetration test or proof of security |
| AI security | Deterministic scenario lab plus optional OpenAI Responses API explanation | No live model red-team benchmark; provider use requires an API key and sends sanitized finding text externally |
| Deployment | Local-first developer lab | No cloud deployment or production payment processing is implemented |

For production configuration, set `PAYSHIELD_ENV=production` and supply `PAYSHIELD_SECRET` through a secret manager. Use a cryptographically random secret of at least 32 characters. Never commit secrets or `.env` files. Configure TLS at a trusted reverse proxy/application server. The project intentionally documents production requirements without claiming they have been deployed.

## Security documentation

- [STRIDE + CIA threat model](docs/threat-model-stride.md)
- [OWASP API Security Top 10 mapping](docs/owasp-api-security-mapping.md)
- [OWASP coverage notes](docs/owasp-coverage.md)
- [Security findings catalogue](docs/security-findings.md)
- [Authorization audit notes](docs/authorization-audit.md)
- [Rate-limiting design](docs/rate-limiting.md)
- [Payment methods and webhook security](docs/payment-and-webhook-security.md)
- [Vulnerability register and retesting](docs/vulnerability-management.md)
- [AI-assisted vulnerability explanation](docs/ai-security-assistant.md)
- [Cryptographic posture and JWT](docs/cryptographic-posture.md)
- [Local PostgreSQL and Redis setup](docs/local-infrastructure.md)
- [AI security lab](docs/ai-security-lab.md)
- [Security engineering playbook](docs/security-engineering-playbook.md)
- [Security assessment report template](docs/security-assessment-report-template.md)

## CI security checks

GitHub Actions runs on pushes and pull requests targeting `main`:
1. Install the project dependencies and security tools.
2. Run the pytest regression suite.
3. Run Bandit static analysis against `app` and `tools`.
4. Run pip-audit against installed dependencies.
5. Launch PayShield locally and run an OWASP ZAP baseline scan; upload JSON/HTML reports as workflow artifacts.

The earlier baseline pipeline passed. The expanded pipeline containing the new tests and ZAP job must complete successfully before this expanded version is considered verified.

## Roadmap

- [x] Simulated payment API and validation
- [x] Password hashing and signed expiring bearer tokens
- [x] Token revocation/logout
- [x] Owner-scoped transaction authorization
- [x] Login rate limiting and security headers
- [x] Security event history, analytics, filters, and CSV export
- [x] Passive local API scanner and synthetic authorization audit
- [x] Reversible security-header misconfiguration lab
- [x] Synthetic tokenized payment methods and owner scoping
- [x] Timestamped HMAC webhook verification, replay protection, and simulated status updates
- [x] Local vulnerability register and human-reviewed retest evidence
- [x] Optional OpenAI Responses API vulnerability explanation with untrusted-input handling
- [x] Standards-compliant HS256 JWT access tokens
- [x] Vulnerability register CSV/JSON exports
- [x] Dashboard controls for findings, reviewer retests, AI explanation and crypto audit
- [x] Deterministic AI security scenario lab
- [x] STRIDE/CIA, OWASP mapping, findings, and engineering documentation
- [x] GitHub Actions tests, Bandit, pip-audit, and OWASP ZAP baseline scan
- [ ] Complete and attach localhost Burp Suite / Wireshark / Nmap exercise evidence
- [x] Add an OWASP ZAP baseline scan to GitHub Actions (review uploaded report artifacts; scan result pending first run)
- [ ] Build a TLS-enabled deployment and document secret/database protection
- [x] Add a Redis-backed shared rate-limiting adapter (requires `PAYSHIELD_REDIS_URL` deployment configuration)
- [ ] Migrate all API persistence to PostgreSQL and validate a complete data migration
- [x] Add optional real LLM vulnerability explanations with basic input sanitization and explicit safety boundaries
- [x] Add mocked provider-contract and prompt-injection regression tests (does not replace live model red-team evaluation)
- [x] Add a staged PostgreSQL engine/schema bootstrap and a limited core-table copy utility (API route migration and remaining tables still pending)
- [x] Add a React dashboard starter (not yet a replacement for the existing dashboard)
- [x] Add Fernet field encryption for synthetic payment-token references when configured (SQLite file and backups still need separate at-rest protection)

## Responsible use

Use synthetic data. Test only localhost or environments for which you have explicit authorization. Do not use PayShield to probe, disrupt, or access third-party systems.
