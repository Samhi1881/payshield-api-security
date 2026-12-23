from uuid import uuid4

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app, client=("127.0.0.1", 50111))


def test_logout_revokes_current_bearer_token():
    email = f"revoke-{uuid4().hex[:10]}@example.test"
    password = "A-Strong-Demo-Password-123!"
    registered = client.post("/auth/register", json={"email": email, "password": password})
    assert registered.status_code == 201

    login = client.post("/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200
    token = login.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    before = client.get("/transactions", headers=headers)
    assert before.status_code == 200

    logout = client.post("/auth/logout", headers=headers)
    assert logout.status_code == 200
    assert logout.json()["revoked"] is True

    after = client.get("/transactions", headers=headers)
    assert after.status_code == 401


def test_logout_requires_valid_bearer_token():
    response = client.post("/auth/logout")
    assert response.status_code == 401
