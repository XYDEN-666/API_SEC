"""Opt-in worker smoke test: DEMO_TARGET_URL must point to our local fixture."""
import os
import time

import httpx
import pytest

from app.services.orchestrator import _DEFAULT_SCANNER_CLASSES
from tests.test_openapi_import import _register, _auth


@pytest.mark.skipif(not os.environ.get("DEMO_TARGET_URL"), reason="Local demo fixture not configured")
def test_live_demo_worker_covers_all_ten_categories(client, unique_email):
    base_url = os.environ["DEMO_TARGET_URL"]
    _, token = _register(client, unique_email)
    headers = _auth(token)
    project = client.post("/projects", json={"name": "All-category worker acceptance"}, headers=headers)
    assert project.status_code == 201
    project_id = project.json()["id"]
    authorization = client.post(f"/projects/{project_id}/authorization-records", json={"description": "Local disposable APIShield demo only"}, headers=headers)
    assert authorization.status_code == 201
    target = client.post(f"/projects/{project_id}/targets", json={"name": "Thirteen-scanner fixture", "base_url": base_url}, headers=headers)
    assert target.status_code == 201
    target_id = target.json()["id"]
    document = httpx.get(base_url + "/openapi.json", timeout=10)
    document.raise_for_status()
    imported = client.post(f"/targets/{target_id}/import-openapi", files={"file": ("demo.json", document.content, "application/json")}, headers=headers)
    assert imported.status_code == 200, imported.text
    for name in ("demo-user-a", "demo-user-b"):
        response = client.post(f"/targets/{target_id}/credentials", json={"identity_name": name, "auth_type": "bearer", "value": name + "-fixture-secret"}, headers=headers)
        assert response.status_code == 201
    response = client.post(f"/targets/{target_id}/scans", headers=headers)
    assert response.status_code == 202
    scan_id = response.json()["scan_id"]
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        scans = client.get(f"/targets/{target_id}/scans", headers=headers).json()
        scan = next(s for s in scans if s["id"] == scan_id)
        if scan["status"] not in ("queued", "running"):
            break
        time.sleep(0.25)
    assert scan["status"] == "completed", scan
    report = client.get(f"/scans/{scan_id}/report.json", headers=headers)
    assert report.status_code == 200
    data = report.json()
    assert {f["owasp_category"] for f in data["findings"]} == {f"api{i}:2023" for i in range(1, 11)}
    assert {f["evidence"]["scanner_name"] for f in data["findings"]} == {s.name for s in _DEFAULT_SCANNER_CLASSES}
    assert data["coverage"]["errors"] == 0
    assert "fixture-secret" not in report.text
