# OWASP API Security Top 10 Mapping

This mapping is an educational cross-reference to the OWASP API Security Top 10 (2023). It does not claim full compliance or complete coverage. Scanner checks and tests cover only the cases explicitly listed below.

| OWASP category | PayShield relevance | Current evidence | Remaining work |
|---|---|---|---|
| API1: Broken Object Level Authorization | Transaction IDs must be owner-scoped | SQL queries filter by both transaction ID and owner ID; synthetic cross-user audit | Expand tests to every future object endpoint |
| API2: Broken Authentication | Login and token verification | scrypt password hashing, HMAC-signed expiring tokens, invalid-token tests, login throttling | Token revocation, MFA design, credential-stuffing controls |
| API3: Broken Object Property Level Authorization | Prevent unauthorized property exposure or modification | Pydantic request models and explicit response fields | Add explicit field-level authorization if richer objects are introduced |
| API4: Unrestricted Resource Consumption | Bound request values and repeated login attempts | Amount and string bounds; process-local login limiter | Request-size limits, per-route quotas, distributed rate limiting |
| API5: Broken Function Level Authorization | Local security operations should not be remotely callable | Loopback restriction for scan, audit and lab routes | Introduce roles/permissions if administrative actions expand |
| API6: Unrestricted Access to Sensitive Business Flows | Protect payment-like flows from automation abuse | Login rate limiting; synthetic-only transactions | Add business-flow abuse cases and idempotency design |
| API7: Server Side Request Forgery | Avoid arbitrary URL fetching | Scanner target is fixed to loopback | Keep URL inputs out of scanner APIs; add allow-list tests if callbacks are added |
| API8: Security Misconfiguration | Secure headers and CORS/server configuration | Passive header checks; reversible missing-header training simulation | Add deployment configuration review and secure defaults for production hosting |
| API9: Improper Inventory Management | Know which endpoints are exposed | FastAPI route definitions and local OpenAPI documentation | Maintain versioned API inventory and remove obsolete routes |
| API10: Unsafe Consumption of APIs | Avoid trusting upstream responses | No third-party API integration in current scope | Add schema validation, timeouts and trust boundaries before integrating providers |

## How to validate
1. Run pytest -q.
2. Start the API bound to 127.0.0.1 only.
3. Open /dashboard and run the passive scan and authorization audit.
4. Use the reversible lab controls to simulate and restore the missing-header finding.
5. Review scanner evidence and remediation text; do not interpret zero findings as proof of security.

## Sources to consult
- OWASP API Security Top 10 (2023): https://owasp.org/API-Security/editions/2023/en/0x11-t10/
- OWASP Cheat Sheet Series: https://cheatsheetseries.owasp.org/
