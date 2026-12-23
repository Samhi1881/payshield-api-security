"""PayPal REST adapter for sandbox order creation and webhook verification."""
import os
from decimal import Decimal, InvalidOperation
from urllib.parse import urlparse

import requests


class PayPalConfigurationError(RuntimeError):
    pass


class PayPalClient:
    def __init__(self, timeout: float = 8.0):
        self.client_id = os.getenv("PAYPAL_CLIENT_ID")
        self.secret = os.getenv("PAYPAL_CLIENT_SECRET")
        self.webhook_id = os.getenv("PAYPAL_WEBHOOK_ID")
        self.base = os.getenv("PAYPAL_BASE_URL", "https://api-m.sandbox.paypal.com").rstrip("/")
        self.timeout = timeout
        parsed_base = urlparse(self.base)
        if parsed_base.scheme != "https" or not parsed_base.netloc or parsed_base.username or parsed_base.password:
            raise PayPalConfigurationError("PAYPAL_BASE_URL must be an HTTPS URL without embedded credentials.")
        if not self.client_id or not self.secret:
            raise PayPalConfigurationError("PayPal credentials are required.")

    def access_token(self):
        response = requests.post(
            self.base + "/v1/oauth2/token",
            auth=(self.client_id, self.secret),
            headers={"Accept": "application/json"},
            data={"grant_type": "client_credentials"},
            timeout=self.timeout,
        )
        response.raise_for_status()
        token = response.json().get("access_token")
        if not isinstance(token, str) or not token:
            raise PayPalConfigurationError("PayPal returned no access token.")
        return token

    def create_order(self, amount: str, currency: str, return_url: str, cancel_url: str):
        try:
            value = Decimal(str(amount))
        except (InvalidOperation, ValueError):
            raise ValueError("Amount must be a positive decimal with at most two fractional digits.")
        if not value.is_finite() or value <= 0 or value.as_tuple().exponent < -2:
            raise ValueError("Amount must be a positive decimal with at most two fractional digits.")
        if not isinstance(currency, str) or len(currency) != 3 or not currency.isalpha() or not currency.isupper():
            raise ValueError("Currency must be a three-letter uppercase ISO code.")
        for name, candidate in (("return_url", return_url), ("cancel_url", cancel_url)):
            parsed = urlparse(candidate)
            if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
                raise ValueError(f"{name} must be an HTTPS URL without embedded credentials.")
        token = self.access_token()
        response = requests.post(
            self.base + "/v2/checkout/orders",
            headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
            json={
                "intent": "CAPTURE",
                "purchase_units": [{"amount": {"currency_code": currency, "value": format(value, ".2f")}}],
                "payment_source": {"paypal": {"experience_context": {
                    "return_url": return_url, "cancel_url": cancel_url
                }}},
            },
            timeout=self.timeout,
        )
        response.raise_for_status()
        return response.json()

    @staticmethod
    def _safe_resource_id(value: str, field: str) -> str:
        import re
        if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{5,80}", value):
            raise ValueError(f"{field} is invalid.")
        return value

    @staticmethod
    def _validate_request_id(request_id: str) -> str:
        import re
        if not isinstance(request_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{8,100}", request_id):
            raise ValueError("A valid idempotency request_id is required.")
        return request_id

    @classmethod
    def _idempotency_headers(cls, token: str, request_id: str) -> dict:
        cls._validate_request_id(request_id)
        return {"Authorization": "Bearer " + token, "PayPal-Request-Id": request_id,
                "Content-Type": "application/json"}

    def capture_order(self, order_id: str, request_id: str):
        """Capture an approved PayPal order; caller must persist the request ID."""
        safe_id = self._safe_resource_id(order_id, "order_id")
        self._validate_request_id(request_id)
        token = self.access_token()
        response = requests.post(
            self.base + "/v2/checkout/orders/" + safe_id + "/capture",
            headers=self._idempotency_headers(token, request_id),
            json={}, timeout=self.timeout,
        )
        response.raise_for_status()
        return response.json()

    def refund_capture(self, capture_id: str, request_id: str, amount: str = None,
                       currency: str = None):
        """Issue a full or partial refund with a caller-supplied idempotency key."""
        safe_id = self._safe_resource_id(capture_id, "capture_id")
        self._validate_request_id(request_id)
        payload = {}
        if amount is not None or currency is not None:
            if amount is None or currency is None:
                raise ValueError("Both amount and currency are required for a partial refund.")
            try:
                value = Decimal(str(amount))
            except (InvalidOperation, ValueError):
                raise ValueError("Refund amount must be a positive decimal with at most two fractional digits.")
            if not value.is_finite() or value <= 0 or value.as_tuple().exponent < -2:
                raise ValueError("Refund amount must be a positive decimal with at most two fractional digits.")
            if not isinstance(currency, str) or len(currency) != 3 or not currency.isalpha() or not currency.isupper():
                raise ValueError("Currency must be a three-letter uppercase ISO code.")
            payload["amount"] = {"value": format(value, ".2f"), "currency_code": currency}
        token = self.access_token()
        response = requests.post(
            self.base + "/v2/payments/captures/" + safe_id + "/refund",
            headers=self._idempotency_headers(token, request_id),
            json=payload, timeout=self.timeout,
        )
        response.raise_for_status()
        return response.json()

    def verify_webhook(self, headers: dict, event: dict) -> bool:
        if not self.webhook_id:
            raise PayPalConfigurationError("PAYPAL_WEBHOOK_ID is required.")
        required = {
            "auth_algo": "PAYPAL-AUTH-ALGO",
            "cert_url": "PAYPAL-CERT-URL",
            "transmission_id": "PAYPAL-TRANSMISSION-ID",
            "transmission_sig": "PAYPAL-TRANSMISSION-SIG",
            "transmission_time": "PAYPAL-TRANSMISSION-TIME",
        }
        payload = {key: headers.get(header) for key, header in required.items()}
        if not all(isinstance(value, str) and value for value in payload.values()):
            return False
        payload.update({"webhook_id": self.webhook_id, "webhook_event": event})
        response = requests.post(
            self.base + "/v1/notifications/verify-webhook-signature",
            headers={"Authorization": "Bearer " + self.access_token(), "Content-Type": "application/json"},
            json=payload,
            timeout=self.timeout,
        )
        response.raise_for_status()
        return response.json().get("verification_status") == "SUCCESS"
