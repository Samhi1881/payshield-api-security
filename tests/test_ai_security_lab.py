from fastapi.testclient import TestClient

from app import main

client = TestClient(main.app, client=("127.0.0.1", 50003))


def test_ai_security_lab_returns_synthetic_scenarios_without_calling_llm():
    response = client.post("/security/lab/ai-security-checks")

    assert response.status_code == 200
    data = response.json()
    assert data["mode"] == "deterministic_simulation"
    assert data["llm_called"] is False
    assert data["checks_run"] == 6
    assert {item["id"] for item in data["checks"]} == {
        "AI-PI-01", "AI-DL-02", "AI-PA-03",
        "AI-TOOL-04", "AI-OUT-05", "AI-TENANT-06"
    }


def test_ai_security_lab_rejects_non_loopback_clients():
    remote_client = TestClient(main.app, client=("192.0.2.11", 50004))

    response = remote_client.post("/security/lab/ai-security-checks")

    assert response.status_code == 403
