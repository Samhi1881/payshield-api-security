# PayShield OWASP-oriented regression coverage

This matrix records the security properties currently exercised by automated tests. It is a focused subset, **not a claim of complete OWASP API Security Top 10 compliance**.

| Security area | Current control | Evidence |
|---|---|---|
| API1: Broken Object Level Authorization (BOLA) | Transaction reads are scoped by authenticated owner ID. | `test_user_cannot_read_another_users_transaction`; `test_transaction_list_is_owner_scoped` |
| API2: Broken Authentication | Bearer tokens are signed and checked; unauthenticated and tampered-token requests are rejected. | `test_transactions_require_authentication`; `test_tampered_bearer_token_is_rejected`; `test_invalid_login_does_not_issue_token` |
| API3: Broken Object Property Level Authorization | No user-editable transaction properties or admin fields are currently exposed. | Not independently covered yet; requires explicit property-level test cases if such fields are added. |
| API4: Unrestricted Resource Consumption | Transaction amount and string lengths are bounded by request validation. | `test_invalid_amount_is_rejected`; `test_amount_above_configured_limit_is_rejected`; `test_invalid_transaction_reference_is_rejected` |
| API5: Broken Function Level Authorization | No role-based/admin functions currently exist. | Not applicable to current endpoint set; revisit when roles or privileged routes are introduced. |
| API6: Unrestricted Access to Sensitive Business Flows | The demo has no real payment execution or external business workflow. | Out of scope for this synthetic local lab. |
| API7: Server Side Request Forgery (SSRF) | The passive scanner validates loopback-only HTTP targets. | `test_scanner_rejects_non_loopback_target` |
| API8: Security Misconfiguration | Security headers are asserted and scanner checks selected headers/CORS/schema. | `test_health_and_security_headers`; scanner checks |
| API9: Improper Inventory Management | OpenAPI schema is inspected for declared bearer security on operations. | Scanner schema checks |
| API10: Unsafe Consumption of APIs | No third-party API integrations are present. | Not applicable to current implementation. |

## Run the regression suite

```powershell
python -m pytest -v
```

All tests use synthetic identities and transactions against the local test client. They do not contact external systems or use real payment data.

## Known gaps

- Add explicit tests for token expiry and malformed token payloads.
- Add rate limiting and request-size controls before claiming stronger resource-consumption coverage.
- Add role/property authorization tests if privileged roles or mutable profile/transaction fields are introduced.
- Consider an authenticated dynamic test harness for deeper authorization checks; keep it restricted to local or explicitly authorized targets.
