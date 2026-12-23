"""Expanded passive OWASP-oriented checks for the local PayShield API.

This scanner is intentionally restricted to loopback hosts. It performs
non-destructive requests and never attempts exploitation.
"""
import json
import sys
from urllib.parse import urlparse

import requests

BASE_URL = "http://127.0.0.1:8000"
TIMEOUT = 4
EXPECTED_HEADERS = {
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    "cache-control": "no-store",
    "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
}


def validate_target(base_url):
    parsed = urlparse(base_url)
    if parsed.scheme != "http" or parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("Safety stop: scanner only permits HTTP loopback targets.")
    return base_url.rstrip("/")


def finding(check_id, severity, title, evidence, remediation, category):
    return {
        "id": check_id,
        "severity": severity,
        "category": category,
        "title": title,
        "evidence": evidence,
        "remediation": remediation,
    }


def server_banner_discloses_version(server_header):
    """Return True only when the banner reveals a numeric software version."""
    import re
    return bool(server_header and re.search(r"\\b\\d+\\.\\d+(?:\\.\\d+)?\\b", server_header))


def scan(base_url=BASE_URL):
    base_url = validate_target(base_url)
    findings = []
    checks = 0
    session = requests.Session()

    health = session.get(f"{base_url}/health", timeout=TIMEOUT)
    checks += 1
    for header, expected in EXPECTED_HEADERS.items():
        checks += 1
        actual = health.headers.get(header)
        if actual != expected:
            findings.append(finding(
                f"CFG-{header.upper()}", "medium",
                f"Missing or unexpected {header} response header",
                f"Expected {expected!r}; received {actual!r}",
                f"Configure the API to return {header}: {expected}.",
                "Security Misconfiguration"
            ))

    checks += 1
    if "*" in health.headers.get("access-control-allow-origin", ""):
        findings.append(finding(
            "API-CORS-001", "medium", "Wildcard CORS policy detected",
            "Access-Control-Allow-Origin permits every origin.",
            "Allow only explicitly trusted origins and avoid credentialed wildcard CORS.",
            "API Security Misconfiguration"
        ))

    checks += 1
    server_header = health.headers.get("server")
    if server_banner_discloses_version(server_header):
        findings.append(finding(
            "INFO-001", "low", "Server version is disclosed",
            f"Server response header: {server_header}",
            "Suppress detailed software version banners at the deployment layer.",
            "Information Disclosure"
        ))

    checks += 1
    unauth = session.get(f"{base_url}/transactions", timeout=TIMEOUT)
    if unauth.status_code != 401:
        findings.append(finding(
            "AUTH-001", "high", "Transaction list does not enforce authentication",
            f"GET /transactions returned HTTP {unauth.status_code}; expected 401.",
            "Require authentication for transaction data endpoints.",
            "Broken Authentication"
        ))

    checks += 1
    schema_response = session.get(f"{base_url}/openapi.json", timeout=TIMEOUT)
    if schema_response.status_code == 200:
        schema = schema_response.json()
        schemes = schema.get("components", {}).get("securitySchemes", {})
        has_bearer = any(
            item.get("type") == "http" and item.get("scheme") == "bearer"
            for item in schemes.values()
        )
        checks += 1
        if not has_bearer:
            findings.append(finding(
                "API-AUTH-SCHEME-001", "medium",
                "OpenAPI schema does not declare bearer authentication",
                "No HTTP bearer security scheme was found in components.securitySchemes.",
                "Declare the authentication scheme in OpenAPI and document protected operations.",
                "Broken Authentication"
            ))

        if has_bearer:
            for path, methods in schema.get("paths", {}).items():
                for method, operation in methods.items():
                    if method.lower() not in ("get", "post", "put", "patch", "delete"):
                        continue
                    if path.startswith("/auth/") or path == "/health":
                        continue
                    checks += 1
                    if not operation.get("security"):
                        findings.append(finding(
                            f"API-AUTH-{method.upper()}-{path.replace('/', '-')}",
                            "high",
                            "Potentially unprotected API operation in OpenAPI",
                            f"{method.upper()} {path} has no operation-level security declaration.",
                            "Require authentication and verify authorization for this operation.",
                            "Broken Authentication"
                        ))
    else:
        findings.append(finding(
            "API-SCHEMA-001", "low", "OpenAPI schema unavailable",
            f"GET /openapi.json returned HTTP {schema_response.status_code}.",
            "Review whether API schema exposure is intentional for this environment.",
            "Security Configuration"
        ))

    return {
        "target": base_url,
        "scope": "loopback-only; passive checks; no exploit payloads",
        "checks_run": checks,
        "findings_count": len(findings),
        "findings": findings,
    }


def main():
    try:
        report = scan()
    except (requests.RequestException, ValueError) as exc:
        print(f"Scanner stopped: {exc}")
        return 1
    print(json.dumps(report, indent=2))
    return 0 if report["findings_count"] == 0 else 2


if __name__ == "__main__":
    sys.exit(main())
