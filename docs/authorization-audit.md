# PayShield authenticated authorization audit

The local authorization audit uses two uniquely named synthetic users and one synthetic transaction to exercise authorization boundaries through the running API.

## Run

Start PayShield locally, then in a second PowerShell terminal run:

```powershell
python -m tools.authz_audit
```

## Checks

| ID | Check | Expected result |
|---|---|---|
| AUTHZ-01 | Read transaction list without a token | HTTP 401 |
| BOLA-01 | Owner reads their own synthetic transaction | HTTP 200 |
| BOLA-02 | Second user reads the first user's transaction | HTTP 404 |
| BOLA-03 | Second user's list excludes the first user's transaction | HTTP 200 and no cross-user record |
| AUTH-02 | Use a tampered bearer token | HTTP 401 |

The audit is restricted to HTTP loopback targets. It creates temporary accounts with random unique email addresses and a synthetic INR transaction. It attempts to delete only those exact synthetic accounts and their transactions from the local SQLite database in a cleanup step. Do not run against a shared or production database.

A passing audit is evidence for these specific checks only; it is not proof of complete OWASP API Security Top 10 compliance.
