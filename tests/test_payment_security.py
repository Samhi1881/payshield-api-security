import json
import time

from fastapi.testclient import TestClient

from app.main import app
from app.payment_security import sanitize_untrusted_report, webhook_signature

client = TestClient(app, client=("127.0.0.1", 50123))


def auth(email):
    from app.rate_limit import reset_login_attempts
    reset_login_attempts()
    password = "Correct-Horse-42!"
    client.post("/auth/register", json={"email": email, "password": password})
    response = client.post("/auth/login", json={"email": email, "password": password})
    assert response.status_code == 200
    return {"Authorization": "Bearer " + response.json()["access_token"]}


def test_payment_method_stores_only_token_reference_and_is_owner_scoped():
    owner = auth("payment-owner@example.test")
    other = auth("payment-other@example.test")
    created = client.post("/payment-methods", headers=owner, json={
        "label": "Personal card", "brand": "visa", "last4": "4242",
        "token_reference": "tok_test_owner_0001"
    })
    assert created.status_code == 201
    assert created.json()["tokenized"] is True
    assert "token_reference" not in created.json()
    assert client.get("/payment-methods", headers=owner).json()["payment_methods"][0]["last4"] == "4242"
    assert client.get("/payment-methods", headers=other).json()["payment_methods"] == []


def test_payment_method_rejects_invalid_last4():
    headers = auth("payment-invalid@example.test")
    response = client.post("/payment-methods", headers=headers, json={
        "label": "Card", "brand": "visa", "last4": "12345",
        "token_reference": "tok_test_invalid_0001"
    })
    assert response.status_code == 422


def test_webhook_requires_configured_secret(monkeypatch):
    monkeypatch.delenv("PAYSHIELD_WEBHOOK_SECRET", raising=False)
    response = client.post("/webhooks/payment", content=b'{}')
    assert response.status_code == 503


def test_webhook_signature_replay_protection(monkeypatch):
    secret = "test-webhook-secret-that-is-long-enough-123"
    monkeypatch.setenv("PAYSHIELD_WEBHOOK_SECRET", secret)
    user_headers = auth("webhook-owner@example.test")
    transaction = client.post("/transactions", headers=user_headers, json={
        "amount": 50, "currency": "INR", "reference": "WEBHOOK-ORDER-01"
    }).json()
    payload = {"event_id": "evt_test_replay_0001", "type": "payment.succeeded",
               "transaction_id": transaction["id"], "sequence": 1}
    body = json.dumps(payload, separators=(",", ":")).encode()
    timestamp = str(int(time.time()))
    signature = webhook_signature(secret, timestamp, body)
    headers = {"X-PayShield-Timestamp": timestamp, "X-PayShield-Signature": signature}
    first = client.post("/webhooks/payment", content=body, headers=headers)
    second = client.post("/webhooks/payment", content=body, headers=headers)
    assert first.status_code == 200
    assert first.json()["transaction_status"] == "succeeded"
    assert client.get("/transactions/" + str(transaction["id"]), headers=user_headers).json()["status"] == "succeeded"
    assert second.status_code == 409


def test_webhook_rejects_invalid_signature(monkeypatch):
    monkeypatch.setenv("PAYSHIELD_WEBHOOK_SECRET", "test-webhook-secret-that-is-long-enough-123")
    response = client.post("/webhooks/payment", content=b'{}', headers={
        "X-PayShield-Timestamp": str(int(time.time())),
        "X-PayShield-Signature": "0" * 64
    })
    assert response.status_code == 401


def test_finding_lifecycle_and_human_retest_record():
    finding = client.post("/security/findings", json={
        "title": "Missing webhook signature verification",
        "category": "Webhook Security",
        "severity": "high",
        "affected_component": "/webhooks/payment",
        "evidence": "A test request was accepted without an authenticated signature.",
        "impact": "An unauthenticated sender could spoof payment event notifications.",
        "remediation": "Verify timestamped HMAC signatures and reject duplicate event identifiers."
    })
    assert finding.status_code == 201
    finding_id = finding.json()["id"]
    listed = client.get("/security/findings?status_filter=open")
    assert any(item["id"] == finding_id for item in listed.json()["findings"])
    retest = client.post(f"/security/findings/{finding_id}/retest", json={
        "result": "pass", "evidence": "Reviewer reran signed webhook test and replay was rejected."
    })
    assert retest.status_code == 200
    assert retest.json()["status"] == "resolved"


def test_report_sanitizer_redacts_secrets_and_card_like_values():
    cleaned = sanitize_untrusted_report("api_key=synthetic-test-value and payment number 4111111111111111")
    assert "synthetic-test-value" not in cleaned
    assert "4111111111111111" not in cleaned
    assert "[REDACTED]" in cleaned

def test_webhook_rejects_stale_provider_sequence(monkeypatch):
    secret = "test-webhook-secret-that-is-long-enough-123"
    monkeypatch.setenv("PAYSHIELD_WEBHOOK_SECRET", secret)
    user_headers = auth("webhook-ordering@example.test")
    transaction = client.post("/transactions", headers=user_headers, json={
        "amount": 75, "currency": "INR", "reference": "WEBHOOK-ORDER-02"
    }).json()

    def send_event(event_id, event_type, sequence):
        payload = {"event_id": event_id, "type": event_type,
                   "transaction_id": transaction["id"], "sequence": sequence}
        body = json.dumps(payload, separators=(",", ":")).encode()
        timestamp = str(int(time.time()))
        signature = webhook_signature(secret, timestamp, body)
        return client.post("/webhooks/payment", content=body, headers={
            "X-PayShield-Timestamp": timestamp,
            "X-PayShield-Signature": signature
        })

    newer = send_event("evt_ordering_newer_01", "payment.succeeded", 2)
    stale = send_event("evt_ordering_older_01", "payment.failed", 1)

    assert newer.status_code == 200
    assert stale.status_code == 409
    current = client.get("/transactions/" + str(transaction["id"]), headers=user_headers)
    assert current.status_code == 200
    assert current.json()["status"] == "succeeded"


def test_payment_token_is_encrypted_at_rest_when_key_configured(monkeypatch):
    from cryptography.fernet import Fernet
    from app.crypto_storage import decrypt_value
    from app.main import connect

    monkeypatch.setenv("PAYSHIELD_DATA_ENCRYPTION_KEY", Fernet.generate_key().decode("ascii"))
    headers = auth("payment-encrypted@example.test")
    token = "tok_sensitive_synthetic_0002"
    response = client.post("/payment-methods", headers=headers, json={
        "label": "Encrypted card", "brand": "visa", "last4": "4242",
        "token_reference": token
    })
    assert response.status_code == 201
    assert response.json()["storage_encrypted"] is True
    with connect() as db:
        row = db.execute(
            "SELECT token_reference, token_reference_hash FROM payment_methods WHERE id=?",
            (response.json()["id"],)
        ).fetchone()
    assert row["token_reference"] != token
    assert decrypt_value(row["token_reference"]) == token
    assert row["token_reference_hash"]


def test_duplicate_payment_token_rejected_with_encryption(monkeypatch):
    from cryptography.fernet import Fernet
    monkeypatch.setenv("PAYSHIELD_DATA_ENCRYPTION_KEY", Fernet.generate_key().decode("ascii"))
    headers = auth("payment-duplicate@example.test")
    payload = {"label": "Card", "brand": "visa", "last4": "4242",
               "token_reference": "tok_duplicate_synthetic_0003"}
    assert client.post("/payment-methods", headers=headers, json=payload).status_code == 201
    assert client.post("/payment-methods", headers=headers, json=payload).status_code == 409
