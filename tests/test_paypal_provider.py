import pytest

from app.payment_provider import PayPalClient


class FakeResponse:
    def __init__(self, payload):
        self.payload = payload

    def raise_for_status(self):
        return None

    def json(self):
        return self.payload


def configure_paypal(monkeypatch):
    monkeypatch.setenv("PAYPAL_CLIENT_ID", "synthetic-client")
    monkeypatch.setenv("PAYPAL_CLIENT_SECRET", "synthetic-secret")
    monkeypatch.setenv("PAYPAL_WEBHOOK_ID", "synthetic-webhook")


def test_paypal_create_order_uses_oauth_and_validated_payload(monkeypatch):
    configure_paypal(monkeypatch)
    calls = []

    def fake_post(url, **kwargs):
        calls.append((url, kwargs))
        if url.endswith("/v1/oauth2/token"):
            return FakeResponse({"access_token": "synthetic-access-token"})
        return FakeResponse({"id": "ORDER-SYNTHETIC", "status": "CREATED"})

    monkeypatch.setattr("app.payment_provider.requests.post", fake_post)
    result = PayPalClient().create_order(
        "12.5", "USD", "https://merchant.example/return", "https://merchant.example/cancel"
    )

    assert result["id"] == "ORDER-SYNTHETIC"
    assert calls[1][1]["json"]["purchase_units"][0]["amount"] == {
        "currency_code": "USD", "value": "12.50"
    }
    assert calls[1][1]["headers"]["Authorization"] == "Bearer synthetic-access-token"


@pytest.mark.parametrize("amount", ["0", "-1", "1.001", "NaN", "not-a-number"])
def test_paypal_create_order_rejects_invalid_amount_before_network(monkeypatch, amount):
    configure_paypal(monkeypatch)
    monkeypatch.setattr(
        "app.payment_provider.requests.post",
        lambda *args, **kwargs: pytest.fail("Network must not be called for invalid input"),
    )
    with pytest.raises(ValueError):
        PayPalClient().create_order(
            amount, "USD", "https://merchant.example/return", "https://merchant.example/cancel"
        )


def test_paypal_create_order_rejects_non_https_redirect(monkeypatch):
    configure_paypal(monkeypatch)
    monkeypatch.setattr(
        "app.payment_provider.requests.post",
        lambda *args, **kwargs: pytest.fail("Network must not be called for invalid redirect"),
    )
    with pytest.raises(ValueError, match="HTTPS"):
        PayPalClient().create_order(
            "10.00", "USD", "http://attacker.example/return", "https://merchant.example/cancel"
        )


def test_paypal_rejects_non_https_api_base(monkeypatch):
    configure_paypal(monkeypatch)
    monkeypatch.setenv("PAYPAL_BASE_URL", "http://127.0.0.1:8080")
    with pytest.raises(RuntimeError, match="HTTPS"):
        PayPalClient()


def test_paypal_webhook_verification_requires_all_transmission_headers(monkeypatch):
    configure_paypal(monkeypatch)
    monkeypatch.setattr(
        "app.payment_provider.requests.post",
        lambda *args, **kwargs: pytest.fail("No request should be made with missing headers"),
    )
    assert PayPalClient().verify_webhook({}, {"id": "synthetic-event"}) is False


def test_paypal_webhook_verification_calls_server_side_verification(monkeypatch):
    configure_paypal(monkeypatch)
    calls = []

    def fake_post(url, **kwargs):
        calls.append((url, kwargs))
        if url.endswith("/v1/oauth2/token"):
            return FakeResponse({"access_token": "synthetic-access-token"})
        return FakeResponse({"verification_status": "SUCCESS"})

    monkeypatch.setattr("app.payment_provider.requests.post", fake_post)
    headers = {
        "PAYPAL-AUTH-ALGO": "SHA256withRSA",
        "PAYPAL-CERT-URL": "https://api-m.paypal.com/cert",
        "PAYPAL-TRANSMISSION-ID": "synthetic-transmission",
        "PAYPAL-TRANSMISSION-SIG": "synthetic-signature",
        "PAYPAL-TRANSMISSION-TIME": "2026-12-23T10:00:00Z",
    }
    assert PayPalClient().verify_webhook(headers, {"id": "synthetic-event"}) is True
    verification = calls[-1][1]["json"]
    assert verification["webhook_id"] == "synthetic-webhook"
    assert verification["webhook_event"]["id"] == "synthetic-event"


def test_paypal_capture_uses_idempotency_key(monkeypatch):
    configure_paypal(monkeypatch)
    calls = []

    def fake_post(url, **kwargs):
        calls.append((url, kwargs))
        if url.endswith("/v1/oauth2/token"):
            return FakeResponse({"access_token": "synthetic-access-token"})
        return FakeResponse({"id": "CAPTURE-SYNTHETIC", "status": "COMPLETED"})

    monkeypatch.setattr("app.payment_provider.requests.post", fake_post)
    result = PayPalClient().capture_order("ORDER-12345", "capture-request-0001")
    assert result["status"] == "COMPLETED"
    assert calls[-1][1]["headers"]["PayPal-Request-Id"] == "capture-request-0001"


def test_paypal_partial_refund_validates_and_sends_amount(monkeypatch):
    configure_paypal(monkeypatch)
    calls = []

    def fake_post(url, **kwargs):
        calls.append((url, kwargs))
        if url.endswith("/v1/oauth2/token"):
            return FakeResponse({"access_token": "synthetic-access-token"})
        return FakeResponse({"id": "REFUND-SYNTHETIC", "status": "PENDING"})

    monkeypatch.setattr("app.payment_provider.requests.post", fake_post)
    result = PayPalClient().refund_capture(
        "CAPTURE-12345", "refund-request-0001", "2.50", "USD"
    )
    assert result["id"] == "REFUND-SYNTHETIC"
    assert calls[-1][1]["json"]["amount"] == {"value": "2.50", "currency_code": "USD"}


def test_paypal_refund_rejects_invalid_idempotency_key_before_network(monkeypatch):
    configure_paypal(monkeypatch)
    monkeypatch.setattr(
        "app.payment_provider.requests.post",
        lambda *args, **kwargs: pytest.fail("Network must not be called for invalid idempotency key"),
    )
    with pytest.raises(ValueError, match="idempotency"):
        PayPalClient().refund_capture("CAPTURE-12345", "bad")


def test_paypal_capture_rejects_invalid_idempotency_key_before_network(monkeypatch):
    configure_paypal(monkeypatch)
    monkeypatch.setattr(
        "app.payment_provider.requests.post",
        lambda *args, **kwargs: pytest.fail("Network must not be called for invalid idempotency key"),
    )
    with pytest.raises(ValueError, match="idempotency"):
        PayPalClient().capture_order("ORDER-12345", "bad")
