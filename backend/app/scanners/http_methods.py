"""HTTP Methods scanner: probes for unexpectedly enabled methods."""

import logging

import httpx

from app.scanners.auth import auth_headers
from app.scanners.outcomes import errored, response_error, sample_path
from app.scanners.base import BaseScanner, Confidence, Finding, Severity
from app.services.owasp_mapping import category_for_scanner

logger = logging.getLogger("apishield.scanners.http_methods")

_OWASP_CATEGORY = category_for_scanner("http_methods")


class HTTPMethodScanner(BaseScanner):
    """Probe OPTIONS/TRACE/PUT/DELETE and flag unexpectedly enabled methods.

    Only successful 2xx probes establish that a method was enabled. Documented
    PUT/DELETE operations are expected. Rejected requests and Allow headers alone
    are not evidence of a vulnerability; server failures are inconclusive.
    """

    name = "http_methods"
    description = "Probes for unexpectedly enabled HTTP methods."

    _PROBED_METHODS = ("OPTIONS", "TRACE", "PUT", "DELETE")
    _DANGEROUS_ADVERTISED = {"TRACE", "PUT", "DELETE", "PATCH", "DEBUG"}

    async def scan(self, target, endpoint, credentials):
        url = f"{target.base_url}{sample_path(endpoint)}"
        request_headers = auth_headers(credentials)
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                baseline = await client.request(endpoint.method, url, headers=request_headers)
                failure = response_error(baseline)
                if failure is not None:
                    return failure
                responses = {
                    method: await client.request(
                        method, url, headers=request_headers
                    )
                    for method in self._PROBED_METHODS
                }
        except httpx.RequestError as exc:
            logger.warning(
                "HTTPMethodScanner could not reach %s: %s", url, exc
            )
            raise

        findings: list[Finding] = []
        documented = {endpoint.method.upper()} | {
            e.method.upper() for e in getattr(self, "endpoints", []) if e.path == endpoint.path
        }
        incomplete = []
        for method in ("TRACE", "PUT", "DELETE"):
            response = responses[method]
            if method in documented and method != "TRACE":
                continue
            if response.status_code >= 500 and response.status_code != 501:
                incomplete.append(f"{method}: HTTP {response.status_code}")
            if not 200 <= response.status_code < 300:
                continue
            severity = Severity.HIGH if method == "TRACE" else Severity.MEDIUM
            findings.append(
                self._finding(
                    f"{method} method enabled",
                    url,
                    f"{method} {url} -> {response.status_code}",
                    severity,
                )
            )

        allow = responses["OPTIONS"].headers.get("allow", "")
        advertised = [
            method
            for method in self._DANGEROUS_ADVERTISED
            if method in {value.strip().upper() for value in allow.split(",")}
            and method not in documented
            and method in responses and 200 <= responses[method].status_code < 300
        ]
        if advertised:
            findings.append(
                self._finding(
                    "OPTIONS advertises dangerous methods",
                    url,
                    f"Allow: {allow}",
                    Severity.MEDIUM,
                )
            )
        if incomplete:
            return errored("Method probes inconclusive: " + "; ".join(incomplete), findings)
        return findings

    @staticmethod
    def _finding(
        title: str, url: str, evidence: str, severity: Severity
    ) -> Finding:
        return Finding(
            title=title,
            description=(
                f"{title} on {url}. This is a security misconfiguration "
                "(OWASP API8)."
            ),
            severity=severity,
            evidence=f"{title}: {evidence}",
            owasp_category=_OWASP_CATEGORY,
            confidence=Confidence.HIGH,
        )
