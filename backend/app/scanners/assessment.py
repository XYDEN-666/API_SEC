"""Policy-driven API checks. All network work stays inside BaseScanner.scan().

Policies arrive through operation-level x-apishield in OpenAPI. Missing policy
is never interpreted as proof that a category is secure. Responses and secrets
are deliberately excluded from persisted evidence.
"""
import json
import re
from urllib.parse import urlsplit

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from app.scanners.auth import auth_headers
from app.scanners.base import BaseScanner, Confidence, Finding, Severity
from app.scanners.outcomes import ScanOutcome, errored, skipped, sample_path
from app.services.owasp_mapping import category_for_scanner


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class PropertyPolicy(Policy):
    identity: str = Field(min_length=1)
    forbidden_fields: list[str] = Field(min_length=1, max_length=30)


class FunctionPolicy(Policy):
    allowed_identity: str = Field(min_length=1)
    denied_identity: str = Field(min_length=1)
    success_field: str = Field(min_length=1)

    @model_validator(mode="after")
    def distinct(self):
        if self.allowed_identity == self.denied_identity:
            raise ValueError("Use distinct identities")
        return self


class ResourcePolicy(Policy):
    parameter: str = Field(min_length=1)
    maximum: int = Field(ge=1, le=100)
    items_field: str = ""


class BusinessPolicy(Policy):
    allow_mutation: bool
    maximum_successes: int = Field(ge=1, le=4)
    success_field: str = Field(min_length=1)
    body: dict


class FetchPolicy(Policy):
    parameter: str = Field(min_length=1)
    fixture_url: str = Field(min_length=1)
    marker: str = Field(min_length=16, max_length=200)
    response_field: str = Field(min_length=1)

    @model_validator(mode="after")
    def fixture(self):
        parsed = urlsplit(self.fixture_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("Fixture must be an HTTP URL without credentials")
        if self.marker in self.fixture_url:
            raise ValueError("Marker must be available only in the fixture response")
        return self


class InventoryPolicy(Policy):
    retired: bool
    response_field: str | None = None


def policy_for(endpoint, key, model):
    config = getattr(endpoint, "assessment", None) or {}
    if key not in config:
        return skipped(f"Configure operation x-apishield.{key}; this check was not assessed.")
    try:
        return model.model_validate(config[key])
    except ValidationError:
        return errored(f"Invalid x-apishield.{key} policy; see assessment configuration documentation.")


def field(body, path):
    """Read a dot-separated JSON path; empty path selects the whole document."""
    for part in path.split(".") if path else []:
        if not isinstance(body, dict) or part not in body:
            return False, None
        body = body[part]
    return True, body


def identity(scanner, name, fallback):
    return next((c for c in (getattr(scanner, "credentials", []) or [fallback])
                 if c is not None and c.identity_name == name), None)


def request_parts(target, endpoint):
    if not endpoint.path.startswith("/") or endpoint.path.startswith("//") or "?" in endpoint.path or "#" in endpoint.path:
        raise ValueError("Invalid operation path")
    params = {}
    definitions = endpoint.parameters or []
    for name in re.findall(r"\{([^}]+)\}", endpoint.path):
        if not any(p.get("in") == "path" and p.get("name") == name and "example" in p for p in definitions):
            raise ValueError("Explicit path examples required")
    for p in definitions:
        if p.get("in") == "query":
            if "example" in p:
                params[p["name"]] = p["example"]
            elif p.get("required"):
                raise ValueError("Required query example missing")
    return target.base_url.rstrip("/") + sample_path(endpoint), params


async def fetch(client, target, endpoint, credential, *, query=None, body=None):
    url, params = request_parts(target, endpoint)
    params.update(query or {})
    async with client.stream(endpoint.method, url, params=params,
                             headers=auth_headers(credential), json=body) as response:
        chunks = bytearray()
        async for chunk in response.aiter_bytes():
            chunks.extend(chunk)
            if len(chunks) > 1_048_576:
                raise ValueError("Response exceeds assessment size budget")
        try:
            data = json.loads(chunks)
        except (ValueError, UnicodeDecodeError):
            data = None
        return response.status_code, data


def finding(scanner, title, evidence, severity=Severity.HIGH, confidence=Confidence.HIGH):
    return Finding(title=title, description=title + ". Observed against the assessor's configured policy; validate that policy before remediation.",
                   severity=severity, evidence=evidence,
                   owasp_category=category_for_scanner(scanner.name), confidence=confidence)


def get_only(endpoint):
    if endpoint is None or endpoint.method.upper() != "GET":
        return skipped("This assessment supports imported GET operations only.")
    return None


class PropertyAuthorizationScanner(BaseScanner):
    name = "property_authorization"
    description = "Checks explicitly forbidden JSON properties for a configured identity."

    async def scan(self, target, endpoint, credentials):
        guard = get_only(endpoint)
        if guard is not None:
            return guard
        policy = policy_for(endpoint, self.name, PropertyPolicy)
        if isinstance(policy, ScanOutcome):
            return policy
        credential = identity(self, policy.identity, credentials)
        if credential is None:
            return skipped("Configured property-policy identity has no credential.")
        async with httpx.AsyncClient(timeout=10, follow_redirects=False) as client:
            status, data = await fetch(client, target, endpoint, credential)
        if status in (401, 403, 404):
            return skipped("Identity cannot read the object; property-level access was not assessed.")
        if not 200 <= status < 300 or not isinstance(data, dict):
            return errored("Expected a successful JSON object for property assessment.")
        exposed = [p for p in policy.forbidden_fields if field(data, p)[0]]
        return ScanOutcome([finding(self, "Forbidden object properties exposed", f"HTTP {status}; {len(exposed)} configured forbidden properties present (values omitted).")]
                           if exposed else [], reason="Checked configured forbidden properties on one object.")


class FunctionAuthorizationScanner(BaseScanner):
    name = "function_authorization"
    description = "Compares explicit allowed/denied identities on a read-only function."

    async def scan(self, target, endpoint, credentials):
        guard = get_only(endpoint)
        if guard is not None:
            return guard
        policy = policy_for(endpoint, self.name, FunctionPolicy)
        if isinstance(policy, ScanOutcome):
            return policy
        allowed = identity(self, policy.allowed_identity, credentials)
        denied = identity(self, policy.denied_identity, credentials)
        if allowed is None or denied is None:
            return skipped("Both configured function-policy credentials are required.")
        async with httpx.AsyncClient(timeout=10, follow_redirects=False) as client:
            status, data = await fetch(client, target, endpoint, allowed)
            exists, value = field(data, policy.success_field)
            if not 200 <= status < 300 or not exists or value in (None, False, "", [], {}):
                return errored("Allowed identity did not establish the configured function success baseline.")
            status, data = await fetch(client, target, endpoint, denied)
        if status in (401, 403, 404):
            return ScanOutcome(reason="Configured denied identity was rejected.")
        exists, observed = field(data, policy.success_field)
        if 200 <= status < 300 and exists and observed == value:
            return ScanOutcome([finding(self, "Function authorization policy bypassed", "Denied identity returned the same configured success field as the allowed baseline; values omitted.")])
        return errored("Denied identity response was inconclusive for the configured success field.")


class ResourceLimitsScanner(BaseScanner):
    name = "resource_limits"
    description = "Checks a configured pagination cap with two bounded requests."

    async def scan(self, target, endpoint, credentials):
        guard = get_only(endpoint)
        if guard is not None:
            return guard
        policy = policy_for(endpoint, self.name, ResourcePolicy)
        if isinstance(policy, ScanOutcome):
            return policy
        async with httpx.AsyncClient(timeout=10, follow_redirects=False) as client:
            status, data = await fetch(client, target, endpoint, credentials, query={policy.parameter: policy.maximum})
            exists, items = field(data, policy.items_field)
            if not 200 <= status < 300 or not exists or not isinstance(items, list) or not items:
                return errored("Pagination baseline must return a nonempty JSON array.")
            status, data = await fetch(client, target, endpoint, credentials, query={policy.parameter: policy.maximum + 1})
        if status in (400, 413, 422):
            return ScanOutcome(reason="Above-limit pagination request was rejected.")
        exists, items = field(data, policy.items_field)
        if not 200 <= status < 300 or not exists or not isinstance(items, list):
            return errored("Pagination probe returned an inconclusive response.")
        if len(items) > policy.maximum:
            return ScanOutcome([finding(self, "Configured pagination resource cap exceeded", f"Requested {policy.maximum + 1}; received {len(items)} items; configured cap {policy.maximum}.", Severity.MEDIUM)])
        return errored("Response stayed within the cap, but dataset exhaustion cannot be distinguished from enforcement.")


class BusinessFlowScanner(BaseScanner):
    name = "business_flows"
    description = "Checks an explicitly authorized test flow against a small success budget."

    async def scan(self, target, endpoint, credentials):
        if endpoint is None or endpoint.method.upper() != "POST":
            return skipped("Business-flow assessment requires a configured POST test operation.")
        policy = policy_for(endpoint, self.name, BusinessPolicy)
        if isinstance(policy, ScanOutcome):
            return policy
        if not policy.allow_mutation:
            return skipped("Business-flow requests require explicit allow_mutation in the imported policy.")
        async with httpx.AsyncClient(timeout=10, follow_redirects=False) as client:
            for attempt in range(policy.maximum_successes + 1):
                status, data = await fetch(client, target, endpoint, credentials, body=policy.body)
                if attempt == policy.maximum_successes and status in (409, 422, 429):
                    return ScanOutcome(reason="Configured flow budget enforced on the excess attempt.")
                exists, accepted = field(data, policy.success_field)
                if not 200 <= status < 300 or not exists or accepted is not True:
                    return errored("Flow did not match its configured success baseline or explicit excess-attempt rejection.")
        return ScanOutcome([finding(self, "Configured business-flow success budget exceeded", f"All {policy.maximum_successes + 1} sequential test attempts succeeded; expected at most {policy.maximum_successes}.", Severity.MEDIUM)])


async def fetch_assessment(scanner, target, endpoint, credentials, title):
    guard = get_only(endpoint)
    if guard is not None:
        return guard
    policy = policy_for(endpoint, scanner.name, FetchPolicy)
    if isinstance(policy, ScanOutcome):
        return policy
    async with httpx.AsyncClient(timeout=10, follow_redirects=False) as client:
        status, data = await fetch(client, target, endpoint, credentials)
        if not 200 <= status < 300 or not isinstance(data, dict):
            return errored("Controlled-fetch baseline must return a successful JSON object.")
        if field(data, policy.response_field) == (True, policy.marker):
            return errored("Fixture marker is already present in the baseline; evidence is not discriminating.")
        status, data = await fetch(client, target, endpoint, credentials, query={policy.parameter: policy.fixture_url})
    if status in (400, 403, 422):
        return ScanOutcome(reason="Configured controlled-fixture input was rejected.")
    if 200 <= status < 300 and field(data, policy.response_field) == (True, policy.marker):
        return ScanOutcome([finding(scanner, title, "Controlled fixture response marker appeared in the configured JSON field only after the probe; response values omitted.")])
    return errored("No discriminating fixture-response evidence; blind/asynchronous fetches are not assessed.")


class SSRFScanner(BaseScanner):
    name = "ssrf"
    description = "Checks in-band fetching of an assessor-controlled forbidden destination."

    async def scan(self, target, endpoint, credentials):
        return await fetch_assessment(self, target, endpoint, credentials, "Server fetched a configured forbidden destination")


class UpstreamValidationScanner(BaseScanner):
    name = "upstream_validation"
    description = "Checks propagation of an assessor-controlled invalid upstream value."

    async def scan(self, target, endpoint, credentials):
        return await fetch_assessment(self, target, endpoint, credentials, "Configured invalid upstream value accepted")


class InventoryScanner(BaseScanner):
    name = "inventory"
    description = "Checks whether imported deprecated or explicitly retired operations remain exposed."

    async def scan(self, target, endpoint, credentials):
        guard = get_only(endpoint)
        if guard is not None:
            return guard
        policy = policy_for(endpoint, self.name, InventoryPolicy)
        if isinstance(policy, ScanOutcome):
            return policy
        if not policy.retired:
            return skipped("Operation is not marked retired/deprecated.")
        async with httpx.AsyncClient(timeout=10, follow_redirects=False) as client:
            status, data = await fetch(client, target, endpoint, credentials)
        if status in (404, 410):
            return ScanOutcome(reason="Retired operation returned not found/gone.")
        if 200 <= status < 300 and isinstance(data, (dict, list)) and data:
            if policy.response_field and not field(data, policy.response_field)[0]:
                return errored("Response did not match the configured inventory fingerprint.")
            return ScanOutcome([finding(self, "Deprecated or retired API operation remains reachable", f"Imported retired/deprecated operation returned HTTP {status} and nonempty JSON; review inventory and retirement policy.", Severity.LOW, Confidence.MEDIUM)])
        return errored("Could not establish whether the retired API operation remains available.")


POLICY_MODELS = {
    "property_authorization": PropertyPolicy,
    "resource_limits": ResourcePolicy,
    "function_authorization": FunctionPolicy,
    "business_flows": BusinessPolicy,
    "ssrf": FetchPolicy,
    "inventory": InventoryPolicy,
    "upstream_validation": FetchPolicy,
}


def validate_assessment(config):
    """Validate imports before replacing stored endpoints; never echo values."""
    for key, value in config.items():
        if key not in POLICY_MODELS:
            raise ValueError("Unknown x-apishield assessment policy")
        try:
            POLICY_MODELS[key].model_validate(value)
        except ValidationError:
            raise ValueError(f"Invalid x-apishield.{key} policy; see assessment configuration documentation") from None
