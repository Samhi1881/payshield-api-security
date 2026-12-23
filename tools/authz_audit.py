"""Local authenticated authorization audit using temporary synthetic accounts.

Run while the PayShield API is listening on 127.0.0.1:8000:
    python -m tools.authz_audit
"""
import json
import sqlite3
import sys
import uuid
from pathlib import Path
from urllib.parse import urlparse

import requests

BASE_URL = "http://127.0.0.1:8000"
PASSWORD = "Audit-Only-Password-42!"
TIMEOUT = 5
DB_PATH = Path(__file__).resolve().parent.parent / "payshield.db"


def validate_target(base_url):
    parsed = urlparse(base_url)
    if parsed.scheme != "http" or parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("Safety stop: authorization audit only permits HTTP loopback targets.")
    return base_url.rstrip("/")


def result(check_id, passed, evidence):
    return {"id": check_id, "status": "PASS" if passed else "FAIL", "evidence": evidence}


def cleanup_synthetic_users(emails):
    """Remove only the uniquely named synthetic audit accounts and their transactions."""
    if not DB_PATH.exists():
        return
    with sqlite3.connect(DB_PATH) as db:
        for email in emails:
            row = db.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
            if row:
                db.execute("DELETE FROM transactions WHERE owner_id = ?", (row[0],))
                db.execute("DELETE FROM users WHERE id = ?", (row[0],))


def run_audit(base_url=BASE_URL):
    base_url = validate_target(base_url)
    suffix = uuid.uuid4().hex
    email_a = f"authz-audit-a-{suffix}@example.test"
    email_b = f"authz-audit-b-{suffix}@example.test"
    emails = [email_a, email_b]
    checks = []

    try:
        with requests.Session() as session:
            unauth = session.get(f"{base_url}/transactions", timeout=TIMEOUT)
            checks.append(result("AUTHZ-01", unauth.status_code == 401,
                                 f"Unauthenticated transaction list returned HTTP {unauth.status_code}; expected 401."))

            tokens = []
            for email in emails:
                registered = session.post(f"{base_url}/auth/register", json={
                    "email": email, "password": PASSWORD
                }, timeout=TIMEOUT)
                if registered.status_code != 201:
                    raise RuntimeError(f"Synthetic account registration failed with HTTP {registered.status_code}.")
                logged_in = session.post(f"{base_url}/auth/login", json={
                    "email": email, "password": PASSWORD
                }, timeout=TIMEOUT)
                if logged_in.status_code != 200:
                    raise RuntimeError(f"Synthetic account login failed with HTTP {logged_in.status_code}.")
                tokens.append(logged_in.json()["access_token"])

            headers_a = {"Authorization": f"Bearer {tokens[0]}"}
            headers_b = {"Authorization": f"Bearer {tokens[1]}"}
            reference = f"AUDIT-{suffix[:16].upper()}"
            created = session.post(f"{base_url}/transactions", headers=headers_a, json={
                "amount": 1, "currency": "INR", "reference": reference
            }, timeout=TIMEOUT)
            if created.status_code != 201:
                raise RuntimeError(f"Synthetic transaction creation failed with HTTP {created.status_code}.")
            transaction_id = created.json()["id"]

            own_read = session.get(f"{base_url}/transactions/{transaction_id}",
                                   headers=headers_a, timeout=TIMEOUT)
            checks.append(result("BOLA-01", own_read.status_code == 200,
                                 f"Owner read returned HTTP {own_read.status_code}; expected 200."))

            cross_read = session.get(f"{base_url}/transactions/{transaction_id}",
                                     headers=headers_b, timeout=TIMEOUT)
            checks.append(result("BOLA-02", cross_read.status_code == 404,
                                 f"Other user's read returned HTTP {cross_read.status_code}; expected 404."))

            other_list = session.get(f"{base_url}/transactions", headers=headers_b, timeout=TIMEOUT)
            visible_refs = [item.get("reference") for item in other_list.json()] if other_list.status_code == 200 else []
            checks.append(result("BOLA-03", other_list.status_code == 200 and reference not in visible_refs,
                                 "Other user's transaction list does not contain the synthetic owner's reference."
                                 if other_list.status_code == 200 else
                                 f"Other user's list returned HTTP {other_list.status_code}; expected 200."))

            token = tokens[0]
            tampered = token[:-1] + ("A" if token[-1] != "A" else "B")
            tampered_response = session.get(f"{base_url}/transactions",
                                            headers={"Authorization": f"Bearer {tampered}"},
                                            timeout=TIMEOUT)
            checks.append(result("AUTH-02", tampered_response.status_code == 401,
                                 f"Tampered token returned HTTP {tampered_response.status_code}; expected 401."))
    finally:
        cleanup_synthetic_users(emails)

    return {
        "target": base_url,
        "scope": "loopback-only; authenticated checks; synthetic accounts and transaction; no exploit payloads",
        "checks_run": len(checks),
        "passed": sum(item["status"] == "PASS" for item in checks),
        "failed": sum(item["status"] == "FAIL" for item in checks),
        "checks": checks,
    }


def main():
    try:
        report = run_audit()
    except (requests.RequestException, ValueError, RuntimeError) as exc:
        print(f"Authorization audit stopped: {exc}")
        return 1
    print(json.dumps(report, indent=2))
    return 0 if report["failed"] == 0 else 2


if __name__ == "__main__":
    sys.exit(main())
