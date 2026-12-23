# PayShield security findings catalogue

This catalogue documents the security controls tested by the project. The entries below describe test scenarios and expected secure behavior; they are not claims that an external system was scanned.

## PS-001 — Broken Object Level Authorization (BOLA)

- **Category:** OWASP API Security — Broken Object Level Authorization
- **Severity:** High
- **Scenario:** An authenticated user changes a transaction identifier to another user's transaction.
- **Expected secure behavior:** The API checks both the transaction ID and authenticated owner ID in the database query.
- **Regression test:** `test_user_cannot_read_another_users_transaction`
- **Remediation:** Enforce object-level authorization on every read, update, and delete operation. Do not rely on unguessable IDs alone.

## PS-002 — Unauthenticated transaction access

- **Category:** Authentication
- **Severity:** High
- **Scenario:** A client requests transaction history without a bearer token.
- **Expected secure behavior:** The API returns HTTP 401.
- **Regression test:** `test_transactions_require_authentication`
- **Remediation:** Apply authentication dependencies consistently to all protected routes.

## PS-003 — Weak input constraints

- **Category:** Input validation
- **Severity:** Medium
- **Scenario:** A client submits a negative amount or unsupported currency.
- **Expected secure behavior:** Schema validation rejects the request with HTTP 422.
- **Regression tests:** `test_invalid_amount_is_rejected`, `test_invalid_currency_is_rejected`
- **Remediation:** Validate amounts, currencies, identifiers, and business rules on the server.

## PS-004 — Missing browser security headers

- **Category:** Security misconfiguration
- **Severity:** Medium
- **Scenario:** The API omits baseline response headers.
- **Expected secure behavior:** The API returns nosniff, frame denial, no-referrer, and no-store headers.
- **Regression test:** `test_health_and_security_headers`
- **Remediation:** Apply headers centrally and verify them in deployment tests.

## Limitations

The local scanner is passive and intentionally narrow. It does not prove the absence of vulnerabilities, test production payment systems, or replace manual threat modeling, code review, or a full OWASP ZAP assessment.
