"""BOLA replay against explicit per-object allow/deny identity expectations.

Configure x-apishield-access on a path parameter with an explicit example.
A status difference alone is never a vulnerability. Denied identities must
receive overlapping private data from the allowed baseline to raise a finding.
Missing policy is skipped; uncomparable responses are reported as inconclusive.
"""

import logging
import re

import httpx

from app.scanners.auth import auth_headers
from app.scanners.outcomes import ScanOutcome, skipped, errored, sample_path
from app.scanners.base import BaseScanner, Confidence, Finding, Severity
from app.services.owasp_mapping import category_for_scanner

logger = logging.getLogger("apishield.scanners.idor")

_OWASP_CATEGORY = category_for_scanner("idor_bola")

DEFAULT_SENSITIVE_FIELDS = {
    "email",
    "ssn",
    "social_security_number",
    "account_number",
    "card_number",
    "credit_card",
    "password",
    "secret",
    "private_key",
    "token",
    "phone",
    "dob",
}

DEFAULT_NOISE_FIELDS = {
    "timestamp",
    "created_at",
    "updated_at",
    "expires_at",
    "cursor",
    "next_cursor",
    "page_token",
    "request_id",
    "trace_id",
    "correlation_id",
}


class IDORScanner(BaseScanner):
    """Replay object-identifier requests across identities."""

    name = "idor_bola"
    description = "Replays object-identifier requests across identities (IDOR/BOLA)."

    def __init__(self) -> None:
        self.credentials: list = []
        self.evidence_summary: str | None = None
        self.sensitive_fields: set[str] = set(DEFAULT_SENSITIVE_FIELDS)
        # Known-noisy fields (timestamps, cursors, request ids) are excluded
        # from the sensitive-field comparison so they can't cause false
        # positives. Configurable per scanner instance.
        self.ignore_fields: set[str] = set(DEFAULT_NOISE_FIELDS)

    async def scan(self, target, endpoint, credentials):
        self.evidence_summary = None
        if endpoint is None or endpoint.method.upper() != "GET":
            return skipped("BOLA replay supports GET object reads only.")
        path_params = re.findall(r"\{([^}]+)\}", endpoint.path or "")
        if not path_params:
            return skipped("No object identifier in the path.")
        parameters = [p for p in (endpoint.parameters or []) if isinstance(p, dict)]
        rules = [p["x-apishield-access"] for p in parameters if p.get("in") == "path" and p.get("name") in path_params and "x-apishield-access" in p]
        if len(rules) != 1 or not isinstance(rules[0], dict):
            return skipped("Configure one x-apishield-access identity expectation map on a path parameter.")
        expectations = rules[0]
        if not expectations or any(v not in ("allow", "deny") for v in expectations.values()):
            return errored("Invalid BOLA expectations; values must be allow or deny.")
        if "allow" not in expectations.values() or "deny" not in expectations.values():
            return skipped("BOLA requires both an allowed and a denied identity for the sample object.")
        for name in path_params:
            parameter = next((p for p in parameters if p.get("in") == "path" and p.get("name") == name), {})
            if "example" not in parameter:
                return skipped("BOLA requires an explicit example for every path parameter.")
        identities = list(getattr(self, "credentials", []) or [])
        if not identities and credentials is not None:
            identities = [credentials]
        by_name = {i.identity_name: i for i in identities}
        if any(name not in by_name for name in expectations):
            return skipped("A configured BOLA identity has no stored credential.")
        url = f"{target.base_url}{sample_path(endpoint)}"
        outcomes = []
        async with httpx.AsyncClient(timeout=10.0) as client:
            for name, expected in expectations.items():
                response = await client.get(url, headers=auth_headers(by_name[name]))
                outcomes.append({"name": name, "expected": expected, "status": response.status_code, "body": _parse_json(response)})
        self.evidence_summary = "; ".join(f"{o['name']} -> {o['status']} (expected {o['expected']})" for o in outcomes)
        allowed = [o for o in outcomes if o["expected"] == "allow"]
        if any(not 200 <= o["status"] < 300 or not isinstance(o["body"], dict) or not o["body"] for o in allowed):
            return errored("Allowed identity did not return a successful JSON object; validate credentials and sample ownership.")
        findings = []
        incomplete = False
        for outcome in outcomes:
            if outcome["expected"] != "deny":
                continue
            if outcome["status"] in (401, 403, 404):
                continue
            if not 200 <= outcome["status"] < 300 or not isinstance(outcome["body"], dict):
                incomplete = True
                continue
            overlaps = sorted({field for baseline in allowed for field in _sensitive_overlap(baseline["body"], outcome["body"], self.sensitive_fields, self.ignore_fields)})
            if not overlaps:
                incomplete = True
                continue
            findings.append(Finding(
                title="Access-control anomaly detected (IDOR/BOLA)",
                description=f"Identity {outcome['name']} was explicitly expected to be denied access to the sample object, but received overlapping private data. Validate the supplied access policy before remediation.",
                severity=Severity.MEDIUM,
                evidence=f"{self.evidence_summary}; overlapping sensitive fields: {', '.join(overlaps)}; object: {url}",
                owasp_category=_OWASP_CATEGORY,
                confidence=Confidence.HIGH,
            ))
        if incomplete:
            return errored("Denied identity response was inconclusive (unexpected status or no comparable private object).", findings)
        return ScanOutcome(findings, reason="Compared explicit allow/deny expectations for the supplied sample object.")



def _parse_json(response: httpx.Response) -> object:
    if "json" not in response.headers.get("content-type", ""):
        return None
    try:
        return response.json()
    except ValueError:
        return None


def _collect_sensitive(
    body: object,
    sensitive: set[str],
    ignore: set[str],
) -> dict[str, set]:
    """Recursively collect values for sensitive keys, skipping noisy ones."""
    collected: dict[str, set] = {}
    if isinstance(body, dict):
        for key, value in body.items():
            if key in ignore:
                continue
            if key in sensitive and isinstance(
                value, (str, int, float, bool)
            ):
                collected.setdefault(key, set()).add(value)
            collected.update(_collect_sensitive(value, sensitive, ignore))
    elif isinstance(body, list):
        for item in body:
            collected.update(_collect_sensitive(item, sensitive, ignore))
    return collected


def _sensitive_overlap(
    body_a: dict,
    body_b: dict,
    sensitive: set[str],
    ignore: set[str],
) -> list[str]:
    """Return sensitive field names whose values overlap between two bodies."""
    values_a = _collect_sensitive(body_a, sensitive, ignore)
    values_b = _collect_sensitive(body_b, sensitive, ignore)
    return sorted(
        key
        for key in values_a
        if key in values_b and bool(values_a[key] & values_b[key])
    )
