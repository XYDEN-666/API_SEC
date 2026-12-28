# Security headers scanner

Samples one imported GET operation per target. Checks nosniff on responses,
HSTS only over HTTPS, and CSP/framing protections only for HTML. A CSP
frame-ancestors directive can replace X-Frame-Options. JSON APIs do not require
HTML-only headers. Missing applicable protections produce medium findings.

An unsuccessful baseline or transport failure is an error, not a clean result.
See [coverage](../scan-coverage.md) for the sampling limitations.
