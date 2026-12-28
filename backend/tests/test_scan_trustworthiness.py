"""Acceptance tests for coverage and context-aware findings."""
import asyncio
import json

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.core.config import settings
from app.models import Endpoint, Target
from app.scanners.headers import HeaderScanner
from app.scanners.cors import CORSScanner
from app.scanners.http_methods import HTTPMethodScanner
from app.scanners.idor_bola import IDORScanner
from app.scanners.jwt_config import JWTScanner
from app.scanners.sqli_indicators import SQLiScanner
from app.services.orchestrator import ScanOrchestrator
from tests.test_orchestrator_defaults import _register, _create_target


def mock_http(monkeypatch, handler):
    original = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: original(transport=httpx.MockTransport(handler), **kw))


def test_unreachable_target_is_failed_and_reported(client, unique_email):
    _, token = _register(client, unique_email)
    target_id = _create_target(client, token, "http://127.0.0.1:1")

    async def run():
        engine = create_async_engine(settings.database_url, poolclass=NullPool)
        try:
            async with AsyncSession(engine) as session:
                target = await session.get(Target, target_id)
                return await ScanOrchestrator().run_scan(target, session)
        finally:
            await engine.dispose()

    result = asyncio.run(run())
    assert result.status == "failed"
    assert result.findings == []
    headers = {"Authorization": f"Bearer {token}"}
    report = client.get(f"/scans/{result.scan_id}/report.json", headers=headers).json()
    assert report["metadata"]["status"] == "failed"
    assert report["coverage"]["completed"] == 0
    assert report["coverage"]["errors"] == 4
    assert report["coverage"]["skipped"] == 9  # Two existing + seven unconfigured assessments.
    assert all(c["reason"] for c in report["coverage"]["checks"])
    html = client.get(f"/scans/{result.scan_id}/report.html", headers=headers).text
    assert "Assessment incomplete" in html
    assert "Target request failed" in html


@pytest.mark.parametrize("status", [401, 403, 404, 405, 500])
def test_rejected_methods_are_not_enabled_findings(monkeypatch, status):
    mock_http(monkeypatch, lambda req: httpx.Response(200 if req.method == "GET" else status, json={"ok": True}, headers={"Allow": "GET, PUT, DELETE"}))
    result = asyncio.run(HTTPMethodScanner().scan(Target(base_url="https://target.test"), Endpoint(path="/", method="GET"), None))
    assert result == []
    if status == 500:
        assert result.status == "error"


def test_documented_write_methods_and_allow_header_are_not_vulnerabilities(monkeypatch):
    mock_http(monkeypatch, lambda req: httpx.Response(405 if req.method == "TRACE" else 200, json={"ok": True}, headers={"Allow": "GET, PUT, DELETE"}))
    scanner = HTTPMethodScanner()
    scanner.endpoints = [Endpoint(path="/", method=m) for m in ("GET", "PUT", "DELETE")]
    assert asyncio.run(scanner.scan(Target(base_url="https://target.test"), scanner.endpoints[0], None)) == []


def test_bola_without_expectations_skips_even_for_shared_sensitive_data(http_idor_target):
    from tests.test_idor_bola_scanner import _credential
    from tests.scanner_harness import run_scanner_against_target
    base_url, hits = http_idor_target(mode="bola")
    scanner = IDORScanner()
    scanner.credentials = [_credential("a", "a"), _credential("b", "b")]
    result = asyncio.run(run_scanner_against_target(scanner, base_url, path="/users/{user_id}"))
    assert result == []
    assert result.status == "skipped"
    assert not hits


def test_partial_sqli_transport_failure_retains_findings(monkeypatch):
    count = 0
    def handler(request):
        nonlocal count
        count += 1
        if count == 1:
            raise httpx.ConnectError("connection failed", request=request)
        return httpx.Response(500, text="SQLSTATE[42601]")
    mock_http(monkeypatch, handler)
    result = asyncio.run(SQLiScanner().scan(Target(base_url="https://target.test"), Endpoint(path="/users/{id}", method="GET"), None))
    assert result.status == "error"
    assert len(result) == 1
    assert "1 of" in result.reason


@pytest.mark.parametrize("scanner", [JWTScanner(), SQLiScanner(), IDORScanner()])
def test_inapplicable_checks_have_skip_reasons(monkeypatch, scanner):
    mock_http(monkeypatch, lambda req: httpx.Response(200, json={"ok": True}))
    result = asyncio.run(scanner.scan(Target(base_url="https://target.test"), Endpoint(path="/", method="GET"), None))
    assert result.status == "skipped"
    assert result.reason


def test_secure_fixture_has_no_findings_and_explicit_coverage(client, unique_email, http_target_factory):
    base_url = http_target_factory({"X-Content-Type-Options": "nosniff", "Access-Control-Allow-Origin": "*"})
    _, token = _register(client, unique_email)
    target_id = _create_target(client, token, base_url)
    async def run():
        engine = create_async_engine(settings.database_url, poolclass=NullPool)
        try:
            async with AsyncSession(engine) as session:
                return await ScanOrchestrator().run_scan(await session.get(Target, target_id), session)
        finally:
            await engine.dispose()
    result = asyncio.run(run())
    assert result.status == "completed"
    assert result.findings == []
    report = client.get(f"/scans/{result.scan_id}/report.json", headers={"Authorization": f"Bearer {token}"}).json()
    assert report["coverage"]["completed"] == 3
    assert report["coverage"]["skipped"] == 10  # Three existing + seven unconfigured assessments.
    assert report["coverage"]["errors"] == 0


def test_legacy_evidence_is_unknown_not_success(client, unique_email):
    from app.models import Evidence
    from tests.report_fixtures import create_target_with_endpoint, run_scan
    from tests.test_html_report import NoopScanner
    from sqlalchemy import update
    _, token = _register(client, unique_email)
    target_id = create_target_with_endpoint(client, token)
    scan_id = run_scan(target_id, NoopScanner())
    async def legacy():
        engine = create_async_engine(settings.database_url, poolclass=NullPool)
        try:
            async with AsyncSession(engine) as session:
                await session.execute(update(Evidence).where(Evidence.scan_id == scan_id).values(response_data='{"findings_count": 0}'))
                await session.commit()
        finally:
            await engine.dispose()
    asyncio.run(legacy())
    report = client.get(f"/scans/{scan_id}/report.json", headers={"Authorization": f"Bearer {token}"}).json()
    assert report["coverage"]["unknown"] == 1
    assert report["coverage"]["completed"] == 0
