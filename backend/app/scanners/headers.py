"""Security Headers scanner (OWASP API8: Security Misconfiguration)."""

import logging
import re

import httpx

from app.scanners.auth import auth_headers
from app.scanners.outcomes import ScanOutcome, response_error, sample_path
from app.scanners.base import BaseScanner, Confidence, Finding, Severity
from app.services.owasp_mapping import category_for_scanner

logger = logging.getLogger("apishield.scanners.headers")

_OWASP_CATEGORY = category_for_scanner("headers")
_HSTS_MAX_AGE = re.compile(r"max-age=(\d+)", re.IGNORECASE)
_ALLOWED_X_FRAME_OPTIONS = {"deny", "sameorigin"}


class HeaderScanner(BaseScanner):
    """Check security response headers for the API as a whole.

    Verifies presence and basic correctness of:
    * Strict-Transport-Security (must include a positive ``max-age``)
    * X-Content-Type-Options (must be exactly ``nosniff``)
    * Content-Security-Policy (must be present and non-empty)
    * X-Frame-Options (must be ``DENY`` or ``SAMEORIGIN``)

    Samples one GET operation per target to avoid duplicate findings. Header
    configuration can differ by route; this sample is not exhaustive coverage.
    HSTS is checked only over HTTPS, and CSP/framing checks only for HTML.

    Missing or misconfigured headers produce MEDIUM/HIGH-confidence findings
    mapped to OWASP API8 (Security Misconfiguration).
    """

    name = "headers"
    description = "Checks for missing or misconfigured security response headers."
    target_level = True

    async def scan(self, target, endpoint, credentials):
        if endpoint is None:
            endpoint = next((e for e in getattr(self, "endpoints", []) if e.method == "GET"), None)
        url = _probe_url(target, endpoint)
        try:
            async with httpx.AsyncClient(
                follow_redirects=True, timeout=10.0
            ) as client:
                response = await client.request(
                    endpoint.method if endpoint is not None else "GET",
                    url,
                    headers=auth_headers(credentials),
                )
        except httpx.RequestError as exc:
            logger.warning("HeaderScanner could not reach %s: %s", url, exc)
            raise

        failure = response_error(response)
        if failure is not None:
            return failure
        headers = response.headers
        findings: list[Finding] = []

        hsts = headers.get("strict-transport-security")
        is_https = response.url.scheme == "https"
        is_html = "text/html" in headers.get("content-type", "").lower()
        if is_https and hsts is None:
            findings.append(
                self._finding("Missing Strict-Transport-Security", url, "not present")
            )
        elif is_https:
            match = _HSTS_MAX_AGE.search(hsts)
            if match is None or int(match.group(1)) <= 0:
                findings.append(
                    self._finding(
                        "Misconfigured Strict-Transport-Security", url, hsts
                    )
                )

        xcto = headers.get("x-content-type-options")
        if xcto is None:
            findings.append(
                self._finding("Missing X-Content-Type-Options", url, "not present")
            )
        elif xcto.strip().lower() != "nosniff":
            findings.append(
                self._finding("Misconfigured X-Content-Type-Options", url, xcto)
            )

        csp = headers.get("content-security-policy")
        if is_html and (csp is None or not csp.strip()):
            findings.append(
                self._finding(
                    "Missing Content-Security-Policy",
                    url,
                    "not present" if csp is None else "empty value",
                )
            )

        xfo = headers.get("x-frame-options")
        frame_ancestors = bool(csp and re.search(r"(?:^|;)\s*frame-ancestors\s+", csp, re.I))
        if is_html and not frame_ancestors and xfo is None:
            findings.append(
                self._finding("Missing X-Frame-Options", url, "not present")
            )
        elif is_html and not frame_ancestors and xfo is not None and xfo.strip().lower() not in _ALLOWED_X_FRAME_OPTIONS:
            findings.append(
                self._finding("Misconfigured X-Frame-Options", url, xfo)
            )

        return ScanOutcome(findings, reason="Checked nosniff; HSTS applies only to HTTPS; CSP/framing checks apply only to HTML. Sampled one GET operation.")

    @staticmethod
    def _finding(title: str, url: str, evidence: str) -> Finding:
        return Finding(
            title=title,
            description=(
                f"{title} on {url}. This is a security misconfiguration "
                "(OWASP API8)."
            ),
            severity=Severity.MEDIUM,
            evidence=f"{title}: {evidence}",
            owasp_category=_OWASP_CATEGORY,
            confidence=Confidence.HIGH,
        )


def _probe_url(target, endpoint) -> str:
    """URL to inspect: the endpoint's own path, or the target's base URL.

    The orchestrator calls a target-level scanner with ``endpoint=None``;
    direct calls (and the scanner test harness) still pass an endpoint, and
    both behaviours are supported.
    """
    if endpoint is None:
        return target.base_url
    return f"{target.base_url}{sample_path(endpoint)}"
