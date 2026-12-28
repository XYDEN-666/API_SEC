# Interpreting scan coverage

Every scanner-operation invocation persists one outcome in the existing evidence
table. All report formats and the results page include outcomes, even when no
finding references them. No database migration is required.

- `completed`: the implemented checks ran. This does not establish that the API
  is secure or that all possible vulnerabilities were tested.
- `skipped`: prerequisites were missing or the operation was not applicable.
  Examples: no JWT returned, no SQLi parameters, or no BOLA access policy.
- `error`: connection/DNS/TLS failure, timeout, unsuccessful baseline, or an
  inconclusive response. Partial SQLi findings remain available after probe errors.
- `unknown`: older evidence does not record coverage. Re-run the scan.

A scan with no completed checks is `failed`. Mixed successful and errored checks
produce `completed_with_errors`. Successful checks with some skipped checks may
finish as `completed`, but coverage explicitly lists what was not assessed.
Counts represent scanner-operation invocations, not HTTP requests or percentage
coverage of the OWASP Top 10.

Thirteen scanners now provide targeted assessments across all ten categories.
The seven additional scanners require operation-level assessment policies;
see [configuration, examples, and assessment boundaries](scanners/assessment.md).
Missing policies are skipped, and incomplete evidence is inconclusive. Re-import
the OpenAPI document after adding policies to existing targets.

## Explicit BOLA expectations

Import an OpenAPI 3.x file with this extension on one path parameter:

```yaml
paths:
  /users/{user_id}:
    get:
      parameters:
        - name: user_id
          in: path
          required: true
          schema:
            type: string
          example: "1"
          x-apishield-access:
            demo-user-a: allow
            demo-user-b: deny
      responses:
        "200":
          description: User object
```

Create credentials with exactly those identity names. The policy declares that
user A may read object 1 and user B must be denied. It is supplied by the assessor,
not inferred from names, roles, or matching response data. For nested paths,
provide an explicit example for every path parameter.

BOLA replays GET only. The allowed identity must return a nonempty successful
JSON object. A denied identity returning 401/403/404 is correct enforcement and
does not generate a finding. A finding requires a successful denied response
sharing private field values with the allowed response. Other responses are
inconclusive. Missing policy or credentials are skipped with a reason. Public or
shared access cannot be inferred to be a vulnerability from identical responses.

This implementation only assesses the configured object, identities, and known
sensitive fields. It does not prove access control for all objects or validate
the accuracy of the assessor's policy.

## Context-aware checks

- Headers sample one imported GET operation. HSTS applies only to HTTPS;
  CSP and framing headers apply only to HTML. CSP `frame-ancestors` can replace
  X-Frame-Options. JSON responses do not require HTML-only protections.
- Public wildcard CORS without credentials is not a finding. Wildcard plus
  credentials is a low-severity invalid configuration: browsers reject that
  credentialed read. Untrusted origin reflection with credentials remains high.
- HTTP method findings require successful probes; a 401/403 or an Allow header
  alone is not proof. Documented PUT/DELETE operations are expected. Server
  failures are inconclusive, and TRACE remains flagged when successful.
- JWT checks inspect returned tokens, not whether a forged token is accepted.
  SQLi checks detect error signatures, not confirmed database exploitation.
