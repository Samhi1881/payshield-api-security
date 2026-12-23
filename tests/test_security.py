from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def create_user(email):
    response = client.post("/auth/register", json={"email": email, "password": "Correct-Horse-42!"})
    assert response.status_code in (201, 409)
    login = client.post("/auth/login", json={"email": email, "password": "Correct-Horse-42!"})
    assert login.status_code == 200
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


def test_health_and_security_headers():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["cache-control"] == "no-store"


def test_transactions_require_authentication():
    response = client.get("/transactions")
    assert response.status_code == 401


def test_user_cannot_read_another_users_transaction():
    user_a = create_user("alice.payshield@example.test")
    user_b = create_user("bob.payshield@example.test")
    created = client.post("/transactions", headers=user_a, json={
        "amount": 125.50, "currency": "INR", "reference": "ORDER-ALICE-01"
    })
    assert created.status_code == 201
    transaction_id = created.json()["id"]

    forbidden = client.get(f"/transactions/{transaction_id}", headers=user_b)
    assert forbidden.status_code == 404


def test_invalid_amount_is_rejected():
    headers = create_user("amount.payshield@example.test")
    response = client.post("/transactions", headers=headers, json={
        "amount": -10, "currency": "INR", "reference": "ORDER-NEG-01"
    })
    assert response.status_code == 422


def test_invalid_currency_is_rejected():
    headers = create_user("currency.payshield@example.test")
    response = client.post("/transactions", headers=headers, json={
        "amount": 10, "currency": "BTC", "reference": "ORDER-BTC-01"
    })
    assert response.status_code == 422



def test_login_rate_limit_returns_429_after_five_attempts():
    from app.rate_limit import reset_login_attempts

    reset_login_attempts()
    try:
        for _ in range(5):
            response = client.post("/auth/login", json={
                "email": "rate-limit@example.test", "password": "Wrong-Password-42!"
            })
            assert response.status_code == 401

        blocked = client.post("/auth/login", json={
            "email": "rate-limit@example.test", "password": "Wrong-Password-42!"
        })
        assert blocked.status_code == 429
        assert int(blocked.headers["retry-after"]) > 0
    finally:
        reset_login_attempts()


def test_hsts_is_only_added_for_https_requests():
    https_client = TestClient(app, base_url="https://testserver")
    https_response = https_client.get("/health")
    http_response = client.get("/health")
    assert https_response.headers["strict-transport-security"] == "max-age=31536000; includeSubDomains"
    assert "strict-transport-security" not in http_response.headers
