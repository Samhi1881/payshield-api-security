from fastapi.testclient import TestClient

from app.main import app, record_security_event

client = TestClient(app, client=("127.0.0.1", 50000))


def test_security_analytics_returns_24_hour_counts_and_detection_rule():
    record_security_event("login_failed", "warning", "Synthetic failed login event for test.")
    response = client.get("/security/analytics")
    assert response.status_code == 200
    data = response.json()
    assert data["window_hours"] == 24
    assert data["failed_logins_24h"] >= 1
    assert "5 or more failed login attempts" in data["detection_rule"]


def test_security_events_support_severity_and_type_filters():
    record_security_event("monitoring_filter_test", "warning", "Synthetic monitoring filter test.")
    response = client.get("/security/events?severity=warning&event_type=monitoring_filter_test")
    assert response.status_code == 200
    assert response.json()["count"] >= 1
    assert all(item["severity"] == "warning" for item in response.json()["events"])
    assert all(item["event_type"] == "monitoring_filter_test" for item in response.json()["events"])


def test_security_event_csv_export_has_safe_columns():
    response = client.get("/security/events/export")
    assert response.status_code == 200
    assert "text/csv" in response.headers["content-type"]
    assert "created_at_utc,event_type,severity,description" in response.text
    assert "password_hash" not in response.text
