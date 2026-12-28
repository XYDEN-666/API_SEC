"""OWASP API Security Top 10 category mapping (single source of truth).

Edition verification
--------------------
The current OWASP API Security Top 10 edition is **2023** (API1:2023 through
API10:2023) -- see https://owasp.org/API-Security/. The API-specific list was
last revised in 2023; the 2025/2026 "Top 10" updates apply to the general
web-application list, not the API list. Category identifiers therefore follow
the ``apiX:2023`` convention so persisted findings stay tied to a specific
edition.

Injection adjacency for SQLi
----------------------------
Injection (API8:2019) is not a standalone category in the 2023 revision.
The legacy SQLi mapping is retained for report compatibility, but direct
SQLi indicators do not establish API10 coverage. The upstream_validation
scanner separately assesses configured invalid data from an upstream fixture.
"""

OWASP_API_TOP_10_2023: dict[str, str] = {
    # Broken Object Level Authorization -- multi-identity replay detects
    # access-control anomalies where an object is reachable by a
    # lower-privileged identity.
    "idor_bola": "api1:2023",
    # Broken Authentication -- JWT configuration weaknesses (alg:none,
    # missing exp, weak signing secrets).
    "jwt": "api2:2023",
    # Security Misconfiguration -- missing/misconfigured security headers,
    # overly permissive CORS, and unexpectedly enabled HTTP methods.
    "headers": "api8:2023",
    "cors": "api8:2023",
    "http_methods": "api8:2023",
    # Historical adjacency only; SQLi alone is not an API10 assessment.
    "sqli_indicators": "api10:2023",
    "property_authorization": "api3:2023",
    "resource_limits": "api4:2023",
    "function_authorization": "api5:2023",
    "business_flows": "api6:2023",
    "ssrf": "api7:2023",
    "inventory": "api9:2023",
    "upstream_validation": "api10:2023",
}

OWASP_API_TOP_10_2023_LABELS: dict[str, str] = {
    "api1:2023": "API1:2023 Broken Object Level Authorization",
    "api2:2023": "API2:2023 Broken Authentication",
    "api3:2023": "API3:2023 Broken Object Property Level Authorization",
    "api4:2023": "API4:2023 Unrestricted Resource Consumption",
    "api5:2023": "API5:2023 Broken Function Level Authorization",
    "api6:2023": "API6:2023 Unrestricted Access to Sensitive Business Flows",
    "api7:2023": "API7:2023 Server-Side Request Forgery",
    "api8:2023": "API8:2023 Security Misconfiguration",
    "api9:2023": "API9:2023 Improper Inventory Management",
    "api10:2023": "API10:2023 Unsafe Consumption of APIs",
}


def category_for_scanner(scanner_name: str) -> str:
    """Return the OWASP API Top 10 (2023) category for a scanner name.

    Raises:
        ValueError: If the scanner name has no registered category. This is
            deliberate: a finding must never persist without a category, so
            unregistered scanners fail loudly instead of silently writing a
            null/invalid row.
    """
    try:
        return OWASP_API_TOP_10_2023[scanner_name]
    except KeyError:
        raise ValueError(
            f"No OWASP API Top 10 category registered for scanner "
            f"{scanner_name!r}"
        ) from None


def category_label(category: str) -> str:
    """Return a human-readable label for an OWASP category identifier."""
    return OWASP_API_TOP_10_2023_LABELS.get(category, category)
