"""Scanner outcomes and request sampling, independent of persistence."""

import re
from urllib.parse import quote


class ScanOutcome(list):
    """List-compatible findings with an explicit coverage outcome."""

    def __init__(self, findings=(), *, status="completed", reason=None):
        super().__init__(findings)
        self.status = status
        self.reason = reason


def skipped(reason):
    return ScanOutcome(status="skipped", reason=reason)


def errored(reason, findings=()):
    return ScanOutcome(findings, status="error", reason=reason)


def response_error(response):
    if not 200 <= response.status_code < 300:
        return errored(f"Baseline returned HTTP {response.status_code}; check not assessed.")
    return None


def sample_path(endpoint):
    """Resolve path parameters using spec examples/defaults, then a sample 1."""
    path = endpoint.path
    parameters = {p.get("name"): p for p in (endpoint.parameters or []) if isinstance(p, dict) and p.get("in") == "path"}
    for name in re.findall(r"\{([^}]+)\}", path):
        parameter = parameters.get(name, {})
        schema = parameter.get("schema") or {}
        value = parameter.get("example", schema.get("example", schema.get("default", "1")))
        path = path.replace("{" + name + "}", quote(str(value), safe=""))
    return path
