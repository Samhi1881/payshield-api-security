from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app, client=("127.0.0.1", 50124))


def login(email):
    from app.rate_limit import reset_login_attempts
    reset_login_attempts()
    password = "Correct-Horse-42!"
    client.post("/auth/register", json={"email": email, "password": password})
    result = client.post("/auth/login", json={"email": email, "password": password})
    assert result.status_code == 200
    return {"Authorization": "Bearer " + result.json()["access_token"]}


def test_transaction_reference_rejects_sql_injection_syntax():
    headers = login("sqli-regression@example.test")
    response = client.post("/transactions", headers=headers, json={
        "amount": 1, "currency": "INR", "reference": "' OR 1=1--"
    })
    assert response.status_code == 422


def test_login_query_treats_sql_metacharacters_as_data():
    response = client.post("/auth/login", json={
        "email": "' OR 1=1--@example.test", "password": "not-a-valid-password"
    })
    assert response.status_code == 401


def test_payment_method_rejects_unexpected_card_fields():
    headers = login("no-pan-storage@example.test")
    response = client.post("/payment-methods", headers=headers, json={
        "label": "Synthetic card", "brand": "visa", "last4": "4242",
        "token_reference": "tok_no_pan_storage_01", "pan": "not-accepted",
        "cvv": "not-accepted"
    })
    assert response.status_code == 422


def test_security_operations_reject_remote_clients():
    remote = TestClient(app, client=("192.0.2.44", 50125))
    response = remote.get("/security/findings")
    assert response.status_code == 403
