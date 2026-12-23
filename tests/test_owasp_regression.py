"""OWASP-oriented regression tests for PayShield's local demo API."""
from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def auth(email):
    password = "Correct-Horse-42!"
    registered = client.post("/auth/register", json={"email": email, "password": password})
    assert registered.status_code in (201, 409)
    logged_in = client.post("/auth/login", json={"email": email, "password": password})
    assert logged_in.status_code == 200
    return {"Authorization": f"Bearer {logged_in.json()['access_token']}"}


def test_tampered_bearer_token_is_rejected():
    headers = auth("tamper-check@payshield.example.test")
    token = headers["Authorization"].split(" ", 1)[1]
    changed = token[:-1] + ("A" if token[-1] != "A" else "B")
    response = client.get("/transactions", headers={"Authorization": f"Bearer {changed}"})
    assert response.status_code == 401


def test_transaction_list_is_owner_scoped():
    owner = auth("list-owner@payshield.example.test")
    other = auth("list-other@payshield.example.test")
    created = client.post("/transactions", headers=owner, json={
        "amount": 42, "currency": "INR", "reference": "OWNER-ORDER-01"
    })
    assert created.status_code == 201
    response = client.get("/transactions", headers=other)
    assert response.status_code == 200
    assert all(item["reference"] != "OWNER-ORDER-01" for item in response.json())


def test_amount_above_configured_limit_is_rejected():
    headers = auth("limit-check@payshield.example.test")
    response = client.post("/transactions", headers=headers, json={
        "amount": 100000.01, "currency": "INR", "reference": "LIMIT-ORDER-01"
    })
    assert response.status_code == 422


def test_invalid_transaction_reference_is_rejected():
    headers = auth("reference-check@payshield.example.test")
    response = client.post("/transactions", headers=headers, json={
        "amount": 10, "currency": "INR", "reference": "bad reference!"
    })
    assert response.status_code == 422


def test_invalid_login_does_not_issue_token():
    response = client.post("/auth/login", json={
        "email": "unknown@payshield.example.test", "password": "Wrong-Password-42!"
    })
    assert response.status_code == 401
    assert "access_token" not in response.json()
