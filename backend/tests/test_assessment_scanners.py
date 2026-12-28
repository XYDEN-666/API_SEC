"""Acceptance tests for policy-driven OWASP assessments."""
import asyncio
import json
from types import SimpleNamespace

import httpx
import pytest

from app.core.crypto import encrypt_value
from app.scanners import assessment as a
from app.services.orchestrator import _DEFAULT_SCANNER_CLASSES
from app.services.owasp_mapping import category_for_scanner

MARKER = "fixture-only-marker-9f381a"
CASES = [
    (a.PropertyAuthorizationScanner, {"identity": "reader", "forbidden_fields": ["private.email"]}, "GET", [(200, {"private": {"email": "secret"}})], [(200, {"id": 1})], "api3:2023"),
    (a.ResourceLimitsScanner, {"parameter": "limit", "maximum": 2}, "GET", [(200, [1, 2]), (200, [1, 2, 3])], [(200, [1, 2]), (422, {})], "api4:2023"),
    (a.FunctionAuthorizationScanner, {"allowed_identity": "admin", "denied_identity": "reader", "success_field": "report"}, "GET", [(200, {"report": "private"}), (200, {"report": "private"})], [(200, {"report": "private"}), (403, {})], "api5:2023"),
    (a.BusinessFlowScanner, {"allow_mutation": True, "maximum_successes": 1, "success_field": "accepted", "body": {"fixture": "test"}}, "POST", [(200, {"accepted": True}), (200, {"accepted": True})], [(200, {"accepted": True}), (409, {})], "api6:2023"),
    (a.SSRFScanner, {"parameter": "url", "fixture_url": "https://fixture.example/probe", "marker": MARKER, "response_field": "result"}, "GET", [(200, {}), (200, {"result": MARKER})], [(200, {}), (403, {})], "api7:2023"),
    (a.InventoryScanner, {"retired": True}, "GET", [(200, {"legacy": True})], [(410, {})], "api9:2023"),
    (a.UpstreamValidationScanner, {"parameter": "source", "fixture_url": "https://fixture.example/invalid", "marker": MARKER, "response_field": "result"}, "GET", [(200, {}), (200, {"result": MARKER})], [(200, {}), (422, {})], "api10:2023"),
]


def run_case(monkeypatch, case, responses, policy=None):
    cls, config, method, *_ = case
    requests = []
    queue = list(responses)
    def handler(request):
        requests.append(request)
        status, body = queue.pop(0)
        return httpx.Response(status, json=body)
    original = httpx.AsyncClient
    monkeypatch.setattr(a.httpx, "AsyncClient", lambda **kwargs: original(transport=httpx.MockTransport(handler), **kwargs))
    scanner = cls()
    scanner.credentials = [SimpleNamespace(identity_name=name, auth_type="api_key", encrypted_value=encrypt_value(name + "-credential-secret")) for name in ("admin", "reader")]
    endpoint = SimpleNamespace(path="/operation", method=method, parameters=[], assessment={cls.name: config if policy is None else policy})
    result = asyncio.run(scanner.scan(SimpleNamespace(base_url="https://target.example"), endpoint, scanner.credentials[1]))
    return result, requests


@pytest.mark.parametrize("case", CASES, ids=lambda c: c[0].name)
@pytest.mark.parametrize("vulnerable", [True, False])
def test_assessment_detects_violation_or_enforcement(monkeypatch, case, vulnerable):
    result, requests = run_case(monkeypatch, case, case[3] if vulnerable else case[4])
    assert result.status == "completed"
    assert len(result) == int(vulnerable)
    if result:
        assert result[0].owasp_category == case[5]
        assert MARKER not in result[0].evidence
        assert "credential-secret" not in result[0].evidence
    assert len(requests) <= 5
    assert all(r.url.host == "target.example" for r in requests)
    if case[0] is a.FunctionAuthorizationScanner:
        assert [r.headers["x-api-key"] for r in requests] == ["admin-credential-secret", "reader-credential-secret"]
    if case[0] is a.ResourceLimitsScanner:
        assert [r.url.params["limit"] for r in requests] == ["2", "3"]


@pytest.mark.parametrize("case", CASES, ids=lambda c: c[0].name)
def test_missing_policy_sends_no_requests(case):
    endpoint = SimpleNamespace(method=case[2], assessment=None)
    result = asyncio.run(case[0]().scan(None, endpoint, None))
    assert result.status == "skipped"
    assert not result


@pytest.mark.parametrize("case", CASES, ids=lambda c: c[0].name)
def test_invalid_policy_is_error_without_network(monkeypatch, case):
    result, requests = run_case(monkeypatch, case, [], policy={"unexpected": "secret"})
    assert result.status == "error"
    assert not requests
    assert "secret" not in result.reason


@pytest.mark.parametrize("case", CASES, ids=lambda c: c[0].name)
def test_server_errors_are_not_passes(monkeypatch, case):
    result, _ = run_case(monkeypatch, case, [(500, {})])
    assert result.status == "error"
    assert not result


def test_mutation_requires_explicit_opt_in(monkeypatch):
    result, requests = run_case(monkeypatch, CASES[3], [], {**CASES[3][1], "allow_mutation": False})
    assert result.status == "skipped"
    assert not requests


def test_insufficient_pagination_data_is_inconclusive(monkeypatch):
    result, _ = run_case(monkeypatch, CASES[1], [(200, [1]), (200, [1])])
    assert result.status == "error"
    assert not result


@pytest.mark.parametrize("index", [4, 6])
def test_baseline_marker_cannot_prove_fetch(monkeypatch, index):
    result, requests = run_case(monkeypatch, CASES[index], [(200, {"result": MARKER})])
    assert result.status == "error"
    assert len(requests) == 1


@pytest.mark.parametrize("index", [4, 6])
def test_reflected_url_cannot_prove_fetch(monkeypatch, index):
    case = CASES[index]
    result, _ = run_case(monkeypatch, case, [(200, {}), (200, {"result": case[1]["fixture_url"]})])
    assert result.status == "error"
    assert not result


def test_registered_scanners_span_all_ten_categories():
    assert len(_DEFAULT_SCANNER_CLASSES) == 13
    assert {category_for_scanner(c.name) for c in _DEFAULT_SCANNER_CLASSES} == {f"api{i}:2023" for i in range(1, 11)}


def test_deprecated_import_and_operation_parameter_override():
    from app.routers.targets import _extract_endpoints
    spec = {"paths": {"/old": {"parameters": [{"in": "query", "name": "limit", "example": 1}], "get": {"deprecated": True, "parameters": [{"in": "query", "name": "limit", "example": 2}]}}}}
    endpoint = _extract_endpoints(spec)[0]
    assert endpoint["assessment"] == {"inventory": {"retired": True}}
    assert endpoint["parameters"][0]["example"] == 2


@pytest.mark.parametrize("policy", [
    {"resource_limits": {"parameter": "limit", "maximum": 100000}},
    {"business_flows": {"allow_mutation": True, "maximum_successes": 99, "success_field": "ok", "body": {}}},
    {"ssrf": {"parameter": "url", "fixture_url": "file:///secret", "marker": MARKER, "response_field": "result"}},
    {"unknown": {}},
])
def test_import_rejects_invalid_assessment(policy):
    from app.routers.targets import _extract_endpoints
    from fastapi import HTTPException
    with pytest.raises(HTTPException) as exc:
        _extract_endpoints({"paths": {"/test": {"get": {"x-apishield": policy}}}})
    assert exc.value.status_code == 400
    assert "file:///secret" not in exc.value.detail


def test_missing_identity_skips_without_network():
    endpoint = SimpleNamespace(method="GET", assessment={"property_authorization": CASES[0][1]})
    result = asyncio.run(a.PropertyAuthorizationScanner().scan(None, endpoint, None))
    assert result.status == "skipped"


def test_numeric_success_is_not_a_success_boolean(monkeypatch):
    result, requests = run_case(monkeypatch, CASES[3], [(200, {"accepted": 1})])
    assert result.status == "error"
    assert len(requests) == 1


def test_large_responses_stop_at_budget(monkeypatch):
    with pytest.raises(ValueError, match="size budget"):
        run_case(monkeypatch, CASES[5], [(200, {"large": "x" * 1_048_576})])


def test_redirects_are_not_followed(monkeypatch):
    result, requests = run_case(monkeypatch, CASES[5], [(302, {})])
    assert result.status == "error"
    assert len(requests) == 1


def test_import_persists_policy_and_reports_scanner_evidence(client, monkeypatch):
    from tests.test_openapi_import import _register, _email, _auth, _create_project_with_target
    from app.core.config import settings
    from app.models import Target
    from app.services.orchestrator import ScanOrchestrator
    from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
    from sqlalchemy.pool import NullPool

    _, token = _register(client, _email("assessment"))
    target_id = _create_project_with_target(client, token)
    policy = {"inventory": {"retired": True}}
    spec = {"openapi": "3.0.3", "info": {"title": "Assessment", "version": "1"}, "paths": {"/legacy": {"get": {"x-apishield": policy, "responses": {"200": {"description": "ok"}}}}}}
    imported = client.post(f"/targets/{target_id}/import-openapi", files={"file": ("api.json", json.dumps(spec), "application/json")}, headers=_auth(token))
    assert imported.status_code == 200
    endpoints = client.get(f"/targets/{target_id}/endpoints", headers=_auth(token)).json()
    assert endpoints[0]["assessment"] == policy
    spec["paths"]["/legacy"]["get"]["x-apishield"] = {"unknown": {}}
    rejected = client.post(f"/targets/{target_id}/import-openapi", files={"file": ("api.json", json.dumps(spec), "application/json")}, headers=_auth(token))
    assert rejected.status_code == 400
    assert client.get(f"/targets/{target_id}/endpoints", headers=_auth(token)).json() == endpoints
    original = httpx.AsyncClient
    monkeypatch.setattr(a.httpx, "AsyncClient", lambda **kwargs: original(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"legacy": True})), **kwargs))
    async def scan():
        engine = create_async_engine(settings.database_url, poolclass=NullPool)
        try:
            async with AsyncSession(engine) as session:
                target = await session.get(Target, target_id)
                return await ScanOrchestrator([c[0]() for c in CASES]).run_scan(target, session)
        finally:
            await engine.dispose()
    result = asyncio.run(scan())
    report = client.get(f"/scans/{result.scan_id}/report.json", headers=_auth(token))
    assert report.status_code == 200
    data = report.json()
    assert data["findings"][0]["owasp_category"] == "api9:2023"
    assert data["coverage"]["completed"] == 1
    assert data["coverage"]["skipped"] == 6
    assert {c["scanner"] for c in data["coverage"]["checks"]} == {c[0].name for c in CASES}
    html = client.get(f"/scans/{result.scan_id}/report.html", headers=_auth(token))
    assert html.status_code == 200
    assert "Deprecated or retired" in html.text
    assert "property_authorization" in html.text
    pdf = client.get(f"/scans/{result.scan_id}/report.pdf", headers=_auth(token))
    assert pdf.status_code == 200
    assert pdf.content.startswith(b"%PDF")
