# HTTP methods scanner

A finding requires a successful 2xx probe. Documented PUT/DELETE operations are
expected; 401/403 responses and Allow headers alone do not prove exposure.
Unexpected successful PUT/DELETE are medium; successful TRACE is high. Server
failures appear as inconclusive coverage errors.

Probes can send modifying methods: use an authorized disposable target.
See [coverage](../scan-coverage.md).
