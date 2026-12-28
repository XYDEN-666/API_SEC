# Demo scan target

`insecure_api.py` is a deliberately vulnerable API used to demonstrate that
APIShield's scanners find real issues. It is a demo fixture, not product code.

What it trips, in one scan:

| Scanner | Findings | Severity | OWASP |
| --- | --- | --- | --- |
| `headers` | 1 for this HTTP/JSON fixture | medium | API8:2023 |
| `cors` | wildcard origin + credentials (browser-blocked configuration) | low | API8:2023 |
| `http_methods` | TRACE enabled / PUT, DELETE / OPTIONS advertises | high + medium | API8:2023 |
| `jwt` | weak secret, `alg:none`, missing `exp` | high + medium | API2:2023 |
| `idor_bola` | same object readable as two identities | medium | API1:2023 |
| `sqli_indicators` | path and query injection | high | API10:2023 |
| `property_authorization` | forbidden private property exposed | high | API3:2023 |
| `resource_limits` | declared pagination cap exceeded | medium | API4:2023 |
| `function_authorization` | denied identity reads admin result | high | API5:2023 |
| `business_flows` | repeat simulated redemption accepted | medium | API6:2023 |
| `ssrf` | forbidden local fixture fetched | high | API7:2023 |
| `inventory` | retired operation still reachable | low | API9:2023 |
| `upstream_validation` | invalid upstream fixture value propagated | high | API10:2023 |

The demo emits low, medium and high findings. Exact counts depend on completed
checks; review coverage and errors alongside the findings.

## Run it

```powershell
docker run --rm -d --name apishield-demo-target `
  --network mini_project_api_default -p 8765:8765 `
  -v "D:\Mini_project_Api\demo:/app:ro" -w /app `
  mini_project_api-backend:latest `
  uvicorn insecure_api:app --host 0.0.0.0 --port 8765
```

Check it is up: <http://localhost:8765/openapi.json>

## Scan it

1. Sign in at <http://localhost:5173>.
2. Create a project, then add a target with base URL
   `http://apishield-demo-target:8765` (the container name — the scan worker
   resolves it on the compose network, `localhost` would not work).
3. Import the OpenAPI document from `http://localhost:8765/openapi.json`.
4. Add **two** credentials named exactly **demo-user-a** and **demo-user-b**,
   type `bearer`, with distinct demo values. The spec declares that user A may
   read object 1 and user B must be denied; the fixture violates this policy.
5. Run the scan, then open the results and the HTML/PDF/JSON report.

Stop the fixture when done:

```powershell
docker rm -f apishield-demo-target
```

BOLA policy and coverage details: [scan coverage](../docs/scan-coverage.md).
Re-download and re-import the demo spec after updating an existing installation.

The `/assessment/*` operations provide explicit policies for the seven new
checks; see [configuration and limitations](../docs/scanners/assessment.md).
The SSRF and upstream demonstrations make real HTTP requests to a fixture in
the same demo container on port 8765. They accept only that exact local URL.
The business-flow fixture simulates redemptions without storing real purchases.
SQLi's historical API10 label alone is not evidence of upstream validation.

To verify a real Celery scan against the running demo container:

```powershell
docker compose exec -T -e DEMO_TARGET_URL=http://apishield-demo-target:8765 backend pytest -q tests/test_demo_live.py
```

The acceptance test imports the demo spec, creates disposable test identities,
queues a worker scan, and requires findings from all 13 scanners across all ten
OWASP categories with zero scan errors. It cleans up its test account and data.
