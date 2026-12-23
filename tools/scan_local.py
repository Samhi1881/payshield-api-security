"""Passive checks against the local PayShield API only."""
import json
import sys
import requests

BASE_URL = "http://127.0.0.1:8000"
REQUIRED_HEADERS = {
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    "cache-control": "no-store",
}


def main():
    findings = []
    try:
        response = requests.get(f"{BASE_URL}/health", timeout=3)
    except requests.RequestException as exc:
        print(f"Cannot reach {BASE_URL}: {exc}")
        print("Start the API with: uvicorn app.main:app --reload")
        return 1

    for header, expected in REQUIRED_HEADERS.items():
        actual = response.headers.get(header)
        if actual != expected:
            findings.append({"id": f"HEADER-{header.upper()}",
                             "severity": "medium", "title": f"Missing or weak {header}",
                             "evidence": f"Expected {expected!r}; received {actual!r}",
                             "remediation": f"Set {header} to {expected}."})

    auth_check = requests.get(f"{BASE_URL}/transactions", timeout=3)
    if auth_check.status_code != 401:
        findings.append({"id": "AUTH-001", "severity": "high",
                         "title": "Transaction endpoint may be accessible without authentication",
                         "evidence": f"GET /transactions returned {auth_check.status_code}",
                         "remediation": "Require valid authentication on transaction endpoints."})

    report = {"target": BASE_URL, "checks_run": len(REQUIRED_HEADERS) + 1,
              "findings_count": len(findings), "findings": findings}
    print(json.dumps(report, indent=2))
    return 0 if not findings else 2


if __name__ == "__main__":
    sys.exit(main())
