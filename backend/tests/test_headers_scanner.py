"""Header checks respect transport and response content type."""
import asyncio
import httpx
import pytest
from app.models import Endpoint, Target
from app.scanners.headers import HeaderScanner


def scan(monkeypatch, url="https://target.test", headers=None, status=200):
    original = httpx.AsyncClient
    transport = httpx.MockTransport(lambda request: httpx.Response(status, headers=headers or {}, text="ok"))
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: original(transport=transport, **kw))
    return asyncio.run(HeaderScanner().scan(Target(base_url=url), Endpoint(path="/", method="GET"), None))


def test_secure_json_does_not_require_html_headers(monkeypatch):
    findings = scan(monkeypatch, headers={"content-type": "application/json", "strict-transport-security": "max-age=31536000", "x-content-type-options": "nosniff"})
    assert findings == []


def test_http_does_not_report_missing_hsts(monkeypatch):
    assert scan(monkeypatch, url="http://target.test", headers={"content-type": "application/json", "x-content-type-options": "nosniff"}) == []


def test_missing_https_hsts_is_reported(monkeypatch):
    findings = scan(monkeypatch, headers={"content-type": "application/json", "x-content-type-options": "nosniff"})
    assert [f.title for f in findings] == ["Missing Strict-Transport-Security"]


def test_vulnerable_html_reports_applicable_headers(monkeypatch):
    findings = scan(monkeypatch, headers={"content-type": "text/html"})
    assert {f.title for f in findings} == {"Missing Strict-Transport-Security", "Missing X-Content-Type-Options", "Missing Content-Security-Policy", "Missing X-Frame-Options"}


def test_frame_ancestors_supersedes_x_frame_options(monkeypatch):
    findings = scan(monkeypatch, headers={"content-type": "text/html", "strict-transport-security": "max-age=31536000", "x-content-type-options": "nosniff", "content-security-policy": "frame-ancestors 'none'"})
    assert findings == []


@pytest.mark.parametrize("status", [401, 403, 404, 429, 500])
def test_error_pages_are_not_assessed_as_success(monkeypatch, status):
    result = scan(monkeypatch, status=status)
    assert result.status == "error"
    assert result == []
