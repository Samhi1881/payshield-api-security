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
