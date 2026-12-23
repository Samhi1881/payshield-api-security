import pytest

from tools.owasp_api_scanner import validate_target, finding, server_banner_discloses_version


def test_scanner_allows_loopback_http_targets():
    assert validate_target("http://127.0.0.1:8000") == "http://127.0.0.1:8000"
    assert validate_target("http://localhost:8000/") == "http://localhost:8000"


def test_scanner_rejects_non_loopback_target():
    with pytest.raises(ValueError):
        validate_target("https://example.com")


def test_finding_contains_actionable_fields():
    item = finding("TEST-001", "medium", "Example", "Observed evidence",
                   "Apply a secure configuration.", "Configuration")
    assert item["id"] == "TEST-001"
    assert item["severity"] == "medium"
    assert item["evidence"]
    assert item["remediation"]


def test_generic_server_name_without_version_is_not_flagged():
    assert server_banner_discloses_version("uvicorn") is False


def test_server_banner_with_numeric_version_is_flagged():
    assert server_banner_discloses_version("uvicorn/0.30.1") is True
