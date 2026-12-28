# Additional OWASP API assessments

APIShield registers 13 scanners. The seven additional scanners use explicit
operation-level `x-apishield` policies imported from OpenAPI 3.x. Re-import your
document to update policies. Existing endpoints without policies remain usable;
the additional checks report `skipped`. Invalid policies are rejected with HTTP
400 before replacing endpoints. Credential values belong in the credential UI,
never in this document. Identity names must exactly match stored credentials.

The scan dialog shows how many operations have policies. Findings and check
outcomes appear in the results page and HTML/PDF/JSON reports. `completed` means
the stated check ran, not that the entire OWASP category is secure. Unexpected
responses, insufficient evidence, connection failures and timeouts are errors
(inconclusive), not clean passes.

## Supported checks and boundaries

| Scanner | Category | Assessed behavior | Boundary |
| --- | --- | --- | --- |
| `property_authorization` | API3 | Forbidden JSON fields exposed to a named identity | GET object reads; no mass-assignment probing |
| `resource_limits` | API4 | Pagination returns more items than a configured maximum | Two requests, cap 1–100; no load/rate-limit/payload/batch testing |
| `function_authorization` | API5 | Denied identity receives the allowed function result | GET only; explicit identity rules and success field |
| `business_flows` | API6 | More successful operations than the declared per-flow budget | Explicit POST opt-in; at most five sequential attempts; no general bot-abuse assessment |
| `ssrf` | API7 | A forbidden controlled destination's response reaches the client | In-band JSON evidence; no blind callback polling or network discovery |
| `inventory` | API9 | A deprecated/retired imported operation still serves JSON | Known inventory only; no undisclosed-host discovery |
| `upstream_validation` | API10 | A deliberately invalid upstream value is accepted downstream | Requires an assessor-controlled upstream fixture and its declared validation contract |

The original scanners cover API1, API2 and API8. SQLi keeps its historical API10
report label, but direct SQLi does not prove unsafe upstream consumption.
See OWASP's [API7 definition](https://api-security.owasp.org/editions/2023/en/0xa7-server-side-request-forgery/)
and [API10 definition](https://api-security.owasp.org/editions/2023/en/0xaa-unsafe-consumption-of-apis/).

## Configuration examples

Place each relevant policy under the corresponding operation, as below. Omit
policies that do not apply. Dot-separated field paths address nested JSON object
properties; array traversal and property names containing dots are not supported.
Use an explicit `example` for every path parameter and required query parameter.
The scanners use these sample values and do not infer ownership or permissions.

```yaml
openapi: 3.0.3
info: {title: Assessment example, version: '1.0'}
paths:
  /profile:
    get:
      x-apishield:
        property_authorization:
          identity: reader
          forbidden_fields: [private.ssn, internal_notes]
      responses: {'200': {description: Profile}}
  /admin/report:
    get:
      x-apishield:
        function_authorization:
          allowed_identity: admin
          denied_identity: reader
          success_field: report.private_summary
      responses: {'200': {description: Administrative report}}
  /items:
    get:
      parameters:
        - {name: limit, in: query, schema: {type: integer}, example: 10}
      x-apishield:
        resource_limits:
          parameter: limit
          maximum: 10
          items_field: items
      responses: {'200': {description: Paginated items}}
  /test/redeem:
    post:
      x-apishield:
        business_flows:
          allow_mutation: true
          maximum_successes: 1
          success_field: accepted
          body: {test_account: disposable-account, coupon: disposable-coupon}
      responses: {'200': {description: Redemption result}}
  /preview:
    get:
      x-apishield:
        ssrf:
          parameter: url
          fixture_url: https://controlled-fixture.example/forbidden-destination
          marker: unique-fixture-response-9f381a
          response_field: result
      responses: {'200': {description: Preview result}}
  /legacy:
    get:
      deprecated: true
      responses: {'200': {description: Legacy operation}}
  /test/enrich:
    get:
      x-apishield:
        upstream_validation:
          parameter: source
          fixture_url: https://controlled-fixture.example/invalid-data
          marker: invalid-upstream-value-9f381a
          response_field: result
      responses: {'200': {description: Enriched result}}
```

`inventory: {retired: true, response_field: legacy_version}` can alternatively
declare a retired operation and require a response fingerprint. `deprecated:
true` automatically enables the inventory check unless an explicit policy
overrides it. A reachable deprecated endpoint is an inventory review finding
(low severity, medium confidence), not proof that all
deprecated APIs are vulnerable.

For pagination, `items_field: ""` selects a top-level array. Requests ask for
`maximum` then `maximum + 1`. A 400/413/422 rejection demonstrates enforcement
for that input; an oversized array demonstrates violation. A smaller array is
inconclusive because the dataset might simply be exhausted.

For function checks, choose a stable private result field that proves the
function ran, not a generic `status: ok`. The allowed baseline must succeed.
An explicit denied identity returning 401/403/404 demonstrates rejection;
successful matching function data demonstrates policy violation. Different
data is inconclusive. Property reads rejected entirely are skipped because
property-level access could not be assessed.

For business flows, use disposable test state and reset it before every scan.
Each successful attempt must return the configured field as JSON boolean
`true`. The first `maximum_successes` requests must succeed; only the excess
attempt returning 409/422/429 counts as enforcement. These requests may mutate
state. No scanner automatically cleans up or retries the flow.

For SSRF, the fixture destination must be one the API is **not permitted** to
fetch under your policy. Fetching a permitted URL is normal functionality and
must not be configured as a violation. For upstream validation, the fixture
must return a value that the consuming API's contract requires it to reject.
An arbitrary marker from a valid upstream response is not a vulnerability.
Both checks require a baseline request that returns a JSON object. The marker
(16–200 characters) must exist only in the fixture's response, not its URL or
the baseline; the probe response must contain that exact marker at
`response_field`. URL reflection alone cannot produce a finding. Use distinct
markers for each assessment run where practical. The scanner does not poll an
external callback service, so absent in-band evidence is inconclusive.

All new requests disable redirects, use a ten-second HTTP timeout, and stop
reading at 1 MiB. Orchestration also enforces its existing per-check timeout.
Evidence omits response values, credentials, request bodies and fixture markers.

## Try the included demo

Follow [the demo guide](../../demo/README.md), re-download its OpenAPI document,
and store `demo-user-a` and `demo-user-b` credentials. The demo document contains
policies for all seven new scanners. Never reuse its intentionally incorrect
policies against a production service.
