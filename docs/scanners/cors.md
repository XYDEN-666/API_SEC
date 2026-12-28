# CORS scanner

- Public wildcard origin without credentials: no finding.
- Wildcard plus credentials: low-severity invalid configuration. Browsers block
  credentialed wildcard reads; this is not proof of private-data disclosure.
- Untrusted reflected origin with credentials: high severity.
- Null origin with credentials: medium severity.

Tests the operation and preflight with an untrusted origin. Failed baselines and
network errors appear in coverage. See [coverage](../scan-coverage.md).
