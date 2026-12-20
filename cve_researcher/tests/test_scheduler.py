import json

import pytest

from cve_researcher import scheduler


class FakeResponse:
    def __init__(self, payload: dict):
        self.payload = json.dumps(payload).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self, _limit):
        return self.payload


def test_run_scan_posts_target_and_api_key(monkeypatch):
    captured = {}

    def fake_urlopen(request, timeout):
        captured["request"] = request
        captured["timeout"] = timeout
        return FakeResponse({
            "report_id": "report-123",
            "summary": {"hosts_discovered": 3, "nuclei_findings": 2},
        })

    monkeypatch.setattr(scheduler.urllib.request, "urlopen", fake_urlopen)

    result = scheduler.run_scan(
        "http://api:8000/",
        "admin-secret",
        "10.10.0.0/24",
        1800,
    )

    request = captured["request"]
    assert request.full_url == "http://api:8000/api/v1/cve/network-scan"
    assert request.get_method() == "POST"
    assert json.loads(request.data) == {"target": "10.10.0.0/24"}
    assert request.get_header("X-api-key") == "admin-secret"
    assert captured["timeout"] == 1800
    assert result["report_id"] == "report-123"


def test_run_scan_rejects_plain_http_remote_api():
    with pytest.raises(RuntimeError, match="HTTPS"):
        scheduler.run_scan(
            "http://platform.example",
            "admin-secret",
            "10.10.0.10",
            60,
        )


def test_run_scan_rejects_missing_api_key():
    with pytest.raises(RuntimeError, match="CVE_ADMIN_API_KEY"):
        scheduler.run_scan(
            "http://api:8000",
            "",
            "10.10.0.10",
            60,
        )
