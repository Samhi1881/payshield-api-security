from fastapi.testclient import TestClient

from app import main

client = TestClient(main.app, client=("127.0.0.1", 50001))


def test_lab_misconfiguration_is_detectable_and_reversible():
    main.LAB_MISCONFIGURATION_ACTIVE = False

    secure_before = client.get("/health")
    assert secure_before.status_code == 200
    assert secure_before.headers.get("x-frame-options") == "DENY"

    enabled = client.post("/security/lab/simulate-misconfiguration")
    assert enabled.status_code == 200
    assert enabled.json()["active"] is True

    simulated = client.get("/health")
    assert simulated.status_code == 200
    assert simulated.headers.get("x-frame-options") is None

    restored = client.post("/security/lab/restore")
    assert restored.status_code == 200
    assert restored.json()["active"] is False

    secure_after = client.get("/health")
    assert secure_after.status_code == 200
    assert secure_after.headers.get("x-frame-options") == "DENY"


def test_lab_controls_reject_non_loopback_clients():
    remote_client = TestClient(main.app, client=("192.0.2.10", 50002))

    enabled = remote_client.post("/security/lab/simulate-misconfiguration")
    restored = remote_client.post("/security/lab/restore")

    assert enabled.status_code == 403
    assert restored.status_code == 403
    assert main.LAB_MISCONFIGURATION_ACTIVE is False
