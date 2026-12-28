# IDOR/BOLA scanner

BOLA requires explicit access expectations for a sample object. See
[coverage and configuration](../scan-coverage.md#explicit-bola-expectations)
for the OpenAPI parameter extension and its limitations.

A correct 200/403 split is not a vulnerability. Shared data without an expected
access policy is not classified as BOLA. A denied identity must return a
successful JSON object sharing sensitive data with the allowed identity.

Missing policy or credentials are skipped; inconclusive responses are errors.
Findings remain medium severity/high confidence, mapped to API1:2023.
