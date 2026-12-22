from __future__ import annotations

import json
from pathlib import Path

from .utils import http_request, make_finding


API_PATHS = [
    "/api", "/api/v1", "/api/v2", "/graphql", "/graphiql",
    "/swagger", "/swagger-ui.html", "/swagger/index.html",
    "/openapi.json", "/api-docs", "/docs", "/redoc",
    "/actuator", "/actuator/env", "/.env", "/api/users",
]

GRAPHQL_INTROSPECTION = {
    "query": """
    query IntrospectionQuery {
      __schema {
        queryType { name }
        mutationType { name }
        types { name kind fields { name } }
      }
    }
    """
}

SQLI_ERRORS = [
    # Error-context patterns only; bare product names appear in normal page content.
    "sql syntax", "error in your sql syntax", "syntax error in sql",
    "unclosed quotation", "quoted string not properly terminated",
    "warning: mysql", "mysql error", "mariadb error", "ora-",
    "psql:", "org.postgresql.util.psqlexception", "postgres error",
    "sqlite3.operationalerror", "sqlite error",
    "odbc driver", "odbc error", "microsoft odbc", "java.sql.sqlexception",
    "jdbc exception",
]

STACK_ERRORS = ["traceback", "exception", "stack trace", "at ", "runtimeerror", "nullpointerexception"]


def _sev_to_cvss(sev: str) -> tuple[str, str]:
    return {
        "Critical": ("9.8", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
        "High": ("8.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L"),
        "Medium": ("5.3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"),
        "Low": ("3.7", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"),
        "Informational": ("0.0", "N/A"),
    }.get(sev, ("0.0", "N/A"))


def _base(target: dict) -> str:
    return target["url"].rstrip("/")


def _is_spa_fallback(candidate: dict, baseline: dict | None) -> bool:
    """Detect SPA wildcard/soft-404 responses (200 HTML app shell for unknown routes)."""
    if not baseline:
        return False
    if candidate.get("status") != 200 or baseline.get("status") != 200:
        return False
    ctype = (candidate.get("response_headers") or {}).get("content-type", "").lower()
    btype = (baseline.get("response_headers") or {}).get("content-type", "").lower()
    cbody = (candidate.get("body") or "").strip()
    bbody = (baseline.get("body") or "").strip()
    if not cbody or not bbody:
        return False
    # Exact or near-identical HTML shell for a random route is a strong SPA fallback signal.
    if "text/html" in ctype and "text/html" in btype:
        if cbody == bbody:
            return True
        # Same length + same title/root markers is also very likely the same shell.
        if abs(len(cbody) - len(bbody)) < 32:
            ctitle = cbody.lower().split("<title>",1)[-1].split("</title>",1)[0][:120]
            btitle = bbody.lower().split("<title>",1)[-1].split("</title>",1)[0][:120]
            if ctitle and ctitle == btitle:
                return True
    return False


def _looks_like_swagger(r: dict) -> bool:
    body = (r.get("body") or "")
    low = body.lower()
    ctype = (r.get("response_headers") or {}).get("content-type", "").lower()
    # Require real Swagger/OpenAPI markers, not just any 200 HTML page containing words.
    strong = [
        "swagger-ui", "\"swagger\"", "\"openapi\"", "openapi.json",
        "swaggereditor", "x-swagger-router-controller", "swaggerui-bundle",
        "swagger-ui-bundle", "swagger-ui.css", "swagger-ui-standalone-preset",
    ]
    if any(s in low for s in strong):
        # Avoid flagging plain app shells that merely mention swagger in a bundle name.
        if "text/html" in ctype and "swagger-ui" not in low and "openapi" not in low:
            return False
        return True
    # JSON OpenAPI spec
    if ("application/json" in ctype or body.lstrip().startswith("{")) and ("\"openapi\"" in low or "\"swagger\"" in low):
        return True
    return False


def _looks_like_actuator(r: dict) -> bool:
    body = (r.get("body") or "")
    low = body.lower()
    ctype = (r.get("response_headers") or {}).get("content-type", "").lower()
    # Real actuator responses are JSON and contain known keys/links.
    actuator_markers = ["\"_links\"", "\"self\"", "\"health\"", "\"status\":\"up\"", "\"beans\"", "\"env\"", "actuator"]
    if "application/json" in ctype or "application/vnd.spring-boot.actuator" in ctype:
        return any(m in low for m in actuator_markers)
    # Some actuator endpoints return plain text, but require explicit actuator structure.
    return ("\"_links\"" in low and "actuator" in low)


def run_api_checks(
    target: dict,
    raw_dir: Path,
    tools: dict,
    skip: set[str],
    timeout: int,
    profile: str,
    auth=None,
) -> dict:
    results: dict = {"checks": [], "findings": [], "evidence": {}}
    base = _base(target)
    findings = results["findings"]
    to = min(timeout, 25)
    aheaders = auth.headers() if auth and auth.enabled else {}

    # Baseline random path to detect SPA/soft-404 wildcard responses.
    baseline = http_request(base + "/__vapt_auto_not_found_9f3c__", headers=aheaders, timeout=to)
    results["evidence"]["wildcard_baseline"] = {
        "status": baseline.get("status"),
        "content_type": (baseline.get("response_headers") or {}).get("content-type", ""),
        "length": len((baseline.get("body") or "")),
    }

    # --- API endpoint discovery (shallow, authorized) ---
    discovered = []
    for p in API_PATHS:
        u = base + p
        r = http_request(u, headers=aheaders, timeout=to)
        status = r["status"]
        body_l = r["body"].lower()
        spa_fallback = _is_spa_fallback(r, baseline)
        looks_api = (
            status == 200
            and not spa_fallback
            and (
                ('"' in r["body"][:200] and "text/html" not in (r.get("response_headers") or {}).get("content-type", "").lower())
                or _looks_like_swagger(r)
                or "graphql" in body_l
                or _looks_like_actuator(r)
                or (p == "/openapi.json" and ("\"openapi\"" in body_l or "\"swagger\"" in body_l))
            )
        )
        results["checks"].append({"name": f"endpoint:{p}", "status": str(status), "api_like": bool(looks_api), "spa_fallback": spa_fallback})
        if looks_api:
            discovered.append({"path": p, "status": status, "snippet": r["body"][:500]})
            if p in ("/swagger", "/swagger-ui.html", "/swagger/index.html", "/api-docs", "/docs", "/redoc", "/openapi.json"):
                if not _looks_like_swagger(r):
                    continue
                cvss, vector = _sev_to_cvss("Medium")
                findings.append(
                    make_finding(
                        fid=f"API-DOCS-{p.strip('/').replace('/', '_').upper()}",
                        title=f"API Documentation Exposed: {p}",
                        severity="Medium",
                        cvss=cvss,
                        cvss_vector=vector,
                        cwe="CWE-200",
                        owasp="A5:2021 Security Misconfiguration",
                        affected=u,
                        parameter="URL path",
                        description="API documentation/Swagger/OpenAPI definition is publicly accessible and may reveal internal endpoints, parameters, and authentication schemes.",
                        evidence=r["body"][:1500],
                        impact="Information disclosure that accelerates targeted attacks against APIs.",
                        remediation="Restrict API docs to authenticated/internal users or disable in production.",
                        reference="https://cwe.mitre.org/data/definitions/200.html",
                    )
                )
            if p.startswith("/actuator"):
                if not _looks_like_actuator(r):
                    continue
                cvss, vector = _sev_to_cvss("High")
                findings.append(
                    make_finding(
                        fid=f"API-ACTUATOR-{p.strip('/').replace('/', '_').upper()}",
                        title=f"Spring Boot Actuator Endpoint Exposed: {p}",
                        severity="High",
                        cvss=cvss,
                        cvss_vector=vector,
                        cwe="CWE-16",
                        owasp="A5:2021 Security Misconfiguration",
                        affected=u,
                        parameter="URL path",
                        description="Spring Boot Actuator endpoint is reachable without authentication and may expose environment/configuration data.",
                        evidence=r["body"][:2000],
                        impact="Exposure of secrets, configuration, and internal application state.",
                        remediation="Restrict actuator endpoints via Spring Security and expose only health/info over the internet.",
                        reference="https://docs.spring.io/spring-boot/docs/current/reference/html/actuator.html",
                    )
                )
    results["evidence"]["discovered_endpoints"] = discovered

    # --- GraphQL introspection ---
    gql_url = base + "/graphql"
    gql_headers = dict(aheaders)
    gql_headers["Content-Type"] = "application/json"
    gql = http_request(
        gql_url,
        method="POST",
        headers=gql_headers,
        data=json.dumps(GRAPHQL_INTROSPECTION),
        timeout=to,
    )
    results["evidence"]["graphql"] = {"status": gql["status"], "body": gql["body"][:2000]}
    if gql["status"] == 200 and "__schema" in gql["body"]:
        cvss, vector = _sev_to_cvss("Medium")
        findings.append(
            make_finding(
                fid="API-GQL-INTROSPECTION",
                title="GraphQL Introspection Enabled",
                severity="Medium",
                cvss=cvss,
                cvss_vector=vector,
                cwe="CWE-200",
                owasp="A5:2021 Security Misconfiguration",
                affected=gql_url,
                parameter="GraphQL query",
                description="GraphQL introspection is enabled, allowing anyone to enumerate the full schema, types, fields, and mutations.",
                evidence=gql["body"][:2000],
                impact="Information disclosure that enables targeted field-level attacks (including BOLA testing).",
                remediation="Disable introspection in production or restrict it to authenticated contexts.",
                reference="https://graphql.org/learn/introspection/",
            )
        )

    # --- HTTP method check (OPTIONS) ---
    opt = http_request(base + "/", method="OPTIONS", headers=aheaders, timeout=to)
    allow = opt["response_headers"].get("allow", "")
    results["evidence"]["options"] = {"status": opt["status"], "allow": allow}
    dangerous_methods = [m for m in ("PUT", "DELETE", "PATCH", "TRACE") if m in allow.upper()]
    if dangerous_methods:
        cvss, vector = _sev_to_cvss("Medium")
        findings.append(
            make_finding(
                fid="API-METHODS",
                title="Dangerous HTTP Methods Allowed",
                severity="Medium",
                cvss=cvss,
                cvss_vector=vector,
                cwe="CWE-650",
                owasp="A5:2021 Security Misconfiguration",
                affected=base + "/",
                parameter="OPTIONS Allow header",
                description=f"The server advertises dangerous HTTP methods: {', '.join(dangerous_methods)}.",
                evidence=f"Allow: {allow}",
                impact="Potential file modification/deletion or request reflection (TRACE) if methods are actually enabled.",
                remediation="Disable unused HTTP methods at the web server/framework level.",
                reference="https://cwe.mitre.org/data/definitions/650.html",
            )
        )

    # --- Verbose error / stack trace probe (standard/full only) ---
    if profile != "quick":
        err_url = base + "/?id='"
        r = http_request(err_url, headers=aheaders, timeout=to)
        low = r["body"].lower()
        hit = None
        if any(e in low for e in SQLI_ERRORS):
            hit = "sql"
        elif any(e in low for e in STACK_ERRORS):
            hit = "stack"
        results["checks"].append({"name": "verbose_error", "status": "hit" if hit else "clean"})
        if hit:
            cvss, vector = _sev_to_cvss("Medium" if hit == "sql" else "Low")
            findings.append(
                make_finding(
                    fid=f"API-ERR-{hit.upper()}",
                    title=("SQL Error Disclosure on API/App Parameter" if hit == "sql" else "Stack Trace / Verbose Error Disclosure"),
                    severity="Medium" if hit == "sql" else "Low",
                    cvss=cvss,
                    cvss_vector=vector,
                    cwe="CWE-209",
                    owasp="A5:2021 Security Misconfiguration",
                    affected=err_url,
                    parameter="id",
                    description="Error-triggering input caused verbose error output from the application/API.",
                    evidence=r["body"][:2000],
                    impact="Leakage of internal implementation details useful for further exploitation.",
                    remediation="Return generic error messages to clients; log detailed errors server-side only.",
                    reference="https://cwe.mitre.org/data/definitions/209.html",
                )
            )

    return results
