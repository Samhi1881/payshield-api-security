from uuid import uuid4

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app, client=("127.0.0.1", 50000))


def test_security_event_history_records_authentication_without_secrets():
    email = f"event-log-{uuid4().hex}@example.test"
    password = "Correct-Horse-42!"
    registered = client.post("/auth/register", json={"email": email, "password": password})
    assert registered.status_code == 201

    failed = client.post("/auth/login", json={"email": email, "password": "Wrong-Password-42!"})
    assert failed.status_code == 401

    response = client.get("/security/events?limit=10")
    assert response.status_code == 200
    events = response.json()["events"]
    types = [event["event_type"] for event in events]

    assert "account_registered" in types
    assert "login_failed" in types
    assert all("password" not in event["description"].lower() for event in events)
    assert all("@" not in event["description"] for event in events)
