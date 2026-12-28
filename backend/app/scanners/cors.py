"""CORS scanner: detects overly permissive cross-origin configurations."""

import logging

import httpx

from app.scanners.auth import auth_headers
from app.scanners.outcomes import errored, response_error, sample_path
from app.scanners.base import BaseScanner, Confidence, Finding, Severity
from app.services.owasp_mapping import category_for_scanner

logger = logging.getLogger("apishield.scanners.cors")

_OWASP_CATEGORY = category_for_scanner("cors")
_ATTACKER_ORIGIN = "https://evil.example"


class CORSScanner(BaseScanner):
    """Check Access-Control-Allow-* headers for overly permissive configs.

    Sends a simple request and an OPTIONS preflight with an attacker-controlled
    Origin and flags:
    * ``Access-Control-Allow-Origin: *`` combined with credentials (LOW: invalid browser configuration)
    * Public wildcard origins without credentials are not flagged.
    * ``Access-Control-Allow-Origin: null`` with credentials (MEDIUM)
    * A reflected/attacker origin combined with credentials (LOW: invalid browser configuration)

    Properly restricted configs (specific allowed origins, no credentials with
    wildcards) produce no findings.
    """

    name = "cors"
    description = "Checks CORS headers for overly permissive configurations."

    async def scan(self, target, endpoint, credentials):
        url = f"{target.base_url}{sample_path(endpoint)}"
        origin_headers = {**auth_headers(credentials), "Origin": _ATTACKER_ORIGIN}
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                simple = await client.request(
                    endpoint.method, url, headers=origin_headers
                )
                preflight = await client.options(
                    url,
                    headers={
                        **origin_headers,
                        "Access-Control-Request-Method": endpoint.method,
                    },
                )
        except httpx.RequestError as exc:
            logger.warning("CORSScanner could not reach %s: %s", url, exc)
            raise

        failure = response_error(simple)
        if failure is not None:
            return failure
        findings = _evaluate_cors(simple, url)
        seen = {finding.evidence for finding in findings}
        for finding in _evaluate_cors(preflight, url) if 200 <= preflight.status_code < 300 else []:
            if finding.evidence not in seen:
                findings.append(finding)
                seen.add(finding.evidence)
        if preflight.status_code >= 500:
            return errored(f"Preflight returned HTTP {preflight.status_code}.", findings)
        return findings


def _evaluate_cors(response: httpx.Response, url: str) -> list[Finding]:
    """Return findings for one HTTP response's CORS headers."""
    acao = response.headers.get("access-control-allow-origin")
    if acao is None:
        return []
    acao = acao.strip()
    acac = (
        response.headers.get("access-control-allow-credentials", "")
        .strip()
        .lower()
    )
    credentials_allowed = acac == "true"

    findings: list[Finding] = []
    if acao == "*":
        if credentials_allowed:
            findings.append(
                _finding(
                    "Wildcard CORS origin combined with credentials",
                    url,
                    f"ACAO: * | ACAC: {acac}",
                    Severity.LOW,
                )
            )
    elif acao.lower() == "null" and credentials_allowed:
        findings.append(
            _finding(
                "Null CORS origin",
                url,
                f"ACAO: null | ACAC: {acac}",
                Severity.MEDIUM,
            )
        )
    elif acao == _ATTACKER_ORIGIN and credentials_allowed:
        findings.append(
            _finding(
                "Reflected CORS origin combined with credentials",
                url,
                f"ACAO: {acao} | ACAC: true",
                Severity.HIGH,
            )
        )
    return findings


def _finding(title: str, url: str, evidence: str, severity: Severity) -> Finding:
    return Finding(
        title=title,
        description=(
            f"{title} on {url}. "
            + ("Browsers reject credentialed reads with a wildcard origin; this is an invalid configuration, not evidence of credential theft."
               if "Wildcard" in title else "An untrusted origin is allowed with credentials. Review whether sensitive responses are exposed.")
        ),
        severity=severity,
        evidence=f"{title}: {evidence}",
        owasp_category=_OWASP_CATEGORY,
        confidence=Confidence.HIGH,
    )
