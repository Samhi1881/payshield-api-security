from pathlib import Path

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app, client=("127.0.0.1", 50126))


def test_crypto_audit_reports_controls_and_unimplemented_at_rest_encryption(monkeypatch):
    monkeypatch.delenv("PAYSHIELD_WEBHOOK_SECRET", raising=False)
    monkeypatch.setenv("PAYSHIELD_SECRET", "test-signing-secret-that-is-long-enough")
    response = client.get("/security/crypto-audit")
    assert response.status_code == 200
    checks = {item["control"]: item for item in response.json()["checks"]}
    assert checks["password_storage"]["status"] == "PASS"
    assert checks["token_integrity"]["status"] == "PASS"
    assert checks["webhook_signature_key"]["status"] == "REVIEW"
    assert checks["database_encryption_at_rest"]["status"] == "NOT_IMPLEMENTED"


def test_dashboard_has_contextual_html_escaping():
    script = (Path(__file__).resolve().parents[1] / "static" / "dashboard.js").read_text()
    assert 'replace(/[&<>"\']/g' in script
    assert '&lt;' in script and '&quot;' in script or '"<":"&lt;"' in script


def test_crypto_audit_flags_development_signing_key(monkeypatch):
    monkeypatch.delenv("PAYSHIELD_SECRET", raising=False)
    response = client.get("/security/crypto-audit")
    checks = {item["control"]: item for item in response.json()["checks"]}
    assert checks["token_integrity"]["status"] == "REVIEW"
