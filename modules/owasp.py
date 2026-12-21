from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlencode

from .utils import http_request, make_finding


SECURITY_HEADERS = {
    "strict-transport-security": ("Missing HSTS", "Medium", "A3:2021 Security Misconfiguration", "CWE-319"),
    "x-content-type-options": ("Missing X-Content-Type-Options", "Low", "A5:2021 Security Misconfiguration", "CWE-16"),
    "x-frame-options": ("Missing X-Frame-Options (Clickjacking)", "Medium", "A5:2021 Security Misconfiguration", "CWE-1021"),
    "content-security-policy": ("Missing Content-Security-Policy", "Medium", "A3:2021 Injection", "CWE-1021"),
    "referrer-policy": ("Missing Referrer-Policy", "Low", "A5:2021 Security Misconfiguration", "CWE-200"),
    "permissions-policy": ("Missing Permissions-Policy", "Low", "A5:2021 Security Misconfiguration", "CWE-16"),
}

BAD_SERVER_HEADERS = ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"]

SQLI_ERRORS = [
    # Require database-error context, not bare technology names (marketing pages
    # often list "PostgreSQL"/"MySQL" as stack items without any error).
    "sql syntax", "error in your sql syntax", "syntax error in sql",
    "unclosed quotation", "quoted string not properly terminated",
    "warning: mysql", "mysql error", "mariadb error", "ora-",
    "psql:", "org.postgresql.util.psqlexception", "postgres error",
    "sqlite3.operationalerror", "sqlite error",
    "odbc driver", "odbc error", "microsoft odbc", "java.sql.sqlexception",
    "jdbc exception",
]

XSS_PAYLOAD = "<script>alert('VAPTAuto')</script>"


def _sev_to_cvss(sev: str) -> tuple[str, str]:
    return {
        "Critical": ("9.8", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
        "High": ("8.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L"),
        "Medium": ("5.3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"),
        "Low": ("3.7", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"),
        "Informational": ("0.0", "N/A"),
    }.get(sev, ("0.0", "N/A"))


def run_owasp_checks(
    target: dict,
    raw_dir: Path,
    tools: dict,
    skip: set[str],
    timeout: int,
    profile: str,
    auth=None,
) -> dict:
    results: dict = {"checks": [], "findings": [], "evidence": {}}
    url = target["url"]
    findings = results["findings"]
    aheaders = auth.headers() if auth and auth.enabled else {}

    # Baseline response
    base = http_request(url, headers=aheaders, timeout=min(timeout, 30))
    results["evidence"]["baseline"] = {
        "status": base["status"],
        "headers": base["response_headers"],
        "body_length": len(base["body"]),
        "error": base.get("error"),
    }

    # If the target is unreachable, do not emit false "missing header" findings.
    if base["status"] is None:
        results["checks"].append(
            {"name": "baseline", "status": "skipped", "reason": "no HTTP response from target; OWASP checks skipped"}
        )
        return results

    # --- Security header checks ---
    for hname, (title, sev, owasp, cwe) in SECURITY_HEADERS.items():
        present = hname in base["response_headers"]
        results["checks"].append({"name": f"header:{hname}", "status": "pass" if present else "missing"})
        if not present:
            cvss, vector = _sev_to_cvss(sev)
            findings.append(
                make_finding(
                    fid=f"OWASP-HDR-{hname.upper().replace('-', '')}",
                    title=title,
                    severity=sev,
                    cvss=cvss,
                    cvss_vector=vector,
                    cwe=cwe,
                    owasp=owasp,
                    affected=url,
                    parameter="HTTP response header",
                    description=f"The response from the target does not include the `{hname}` header. This may expose the application to specific attack classes.",
                    evidence=f"Response headers observed: {json.dumps(base['response_headers'], indent=2)[:2000]}",
                    impact="Reduced defense-in-depth; increased exposure to clickjacking, MIME-sniffing, downgrade, or information disclosure depending on the header.",
                    remediation=f"Configure the web server/application to emit the `{hname}` header with an appropriate policy.",
                    reference="https://owasp.org/www-project-secure-headers/",
                )
            )

    # --- Information disclosure via server headers ---
    for h in BAD_SERVER_HEADERS:
        if h in base["response_headers"]:
            val = base["response_headers"][h]
            cvss, vector = _sev_to_cvss("Low")
            findings.append(
                make_finding(
                    fid=f"OWASP-DISCL-{h.upper().replace('-', '')}",
                    title=f"Technology Disclosure via `{h}` Header",
                    severity="Low",
                    cvss=cvss,
                    cvss_vector=vector,
                    cwe="CWE-200",
                    owasp="A5:2021 Security Misconfiguration",
                    affected=url,
                    parameter=h,
                    description=f"The application discloses technology information through the `{h}` response header.",
                    evidence=f"{h}: {val}",
                    impact="Attackers can fingerprint the stack and target version-specific exploits.",
                    remediation=f"Remove or genericize the `{h}` header at the reverse proxy or application level.",
                    reference="https://cwe.mitre.org/data/definitions/200.html",
                )
            )

    # --- Cookie attributes ---
    set_cookie = base["response_headers"].get("set-cookie", "")
    if set_cookie:
        cookie_report = {}
        for cookie in set_cookie.split(","):
            parts = cookie.strip().split(";")
            name = parts[0].split("=")[0] if parts else "(unnamed)"
            flags = [p.strip().lower() for p in parts[1:]]
            cookie_report[name] = flags
            missing = [flag for flag in ("httponly", "secure", "samesite") if flag not in " ".join(flags)]
            if missing:
                cvss, vector = _sev_to_cvss("Medium" if "httponly" in missing else "Low")
                findings.append(
                    make_finding(
                        fid=f"OWASP-COOKIE-{name[:20].replace('-', '_')}",
                        title=f"Cookie Missing Security Attributes: {name}",
                        severity="Medium" if "httponly" in missing else "Low",
                        cvss=cvss,
                        cvss_vector=vector,
                        cwe="CWE-614",
                        owasp="A5:2021 Security Misconfiguration",
                        affected=url,
                        parameter="Cookie: " + name,
                        description=f"Session cookie `{name}` is missing: {', '.join(missing)}.",
                        evidence=set_cookie[:1500],
                        impact="Session theft via XSS, transport interception, or CSRF depending on the missing attribute.",
                        remediation="Set HttpOnly, Secure, and SameSite=Lax/Strict on all session cookies.",
                        reference="https://owasp.org/www-community/HttpOnly",
                    )
                )
        results["evidence"]["cookies"] = cookie_report

    # --- CORS misconfiguration ---
    origin = "https://evil.example"
    cors_headers = dict(aheaders)
    cors_headers["Origin"] = origin
    cors = http_request(url, headers=cors_headers, timeout=min(timeout, 30))
    acao = cors["response_headers"].get("access-control-allow-origin", "")
    acac = cors["response_headers"].get("access-control-allow-credentials", "")
    results["evidence"]["cors"] = {"origin_sent": origin, "acao": acao, "acac": acac}
    if acao == "*" and acac.lower() == "true":
        cvss, vector = _sev_to_cvss("High")
        findings.append(
            make_finding(
                fid="OWASP-CORS-001",
                title="CORS Misconfiguration: Wildcard Origin with Credentials",
                severity="High",
                cvss=cvss,
                cvss_vector=vector,
                cwe="CWE-942",
                owasp="A5:2021 Security Misconfiguration",
                affected=url,
                parameter="Origin header / Access-Control-Allow-Origin",
                description="The application reflects `Access-Control-Allow-Origin: *` together with `Access-Control-Allow-Credentials: true`, which browsers reject but indicates unsafe CORS intent; if a reflect-origin configuration is used, cross-origin data theft is possible.",
                evidence=f"Origin: {origin}\nAccess-Control-Allow-Origin: {acao}\nAccess-Control-Allow-Credentials: {acac}",
                impact="Potential cross-origin data disclosure if combined with origin reflection.",
                remediation="Use an explicit allowlist of trusted origins and never combine wildcard origin with credentials.",
                reference="https://cwe.mitre.org/data/definitions/942.html",
            )
        )
    elif acao == origin:
        cvss, vector = _sev_to_cvss("Medium")
        findings.append(
            make_finding(
                fid="OWASP-CORS-002",
                title="CORS Reflects Arbitrary Origin",
                severity="Medium",
                cvss=cvss,
                cvss_vector=vector,
                cwe="CWE-942",
                owasp="A5:2021 Security Misconfiguration",
                affected=url,
                parameter="Origin header / Access-Control-Allow-Origin",
                description="The application reflects an arbitrary Origin header in Access-Control-Allow-Origin, enabling any site to read responses from the target (especially if credentials are accepted).",
                evidence=f"Origin: {origin}\nAccess-Control-Allow-Origin: {acao}\nAccess-Control-Allow-Credentials: {acac}",
                impact="Cross-origin data leakage from authenticated endpoints.",
                remediation="Implement a strict origin allowlist and validate against a normalized whitelist.",
                reference="https://portswigger.net/web-security/cors",
            )
        )

    # --- Reflected XSS heuristic (safe, single probe) ---
    probe_params = ["q", "search", "query", "keyword", "name", "id", "term"]
    for param in probe_params:
        probe_url = url + "?" + urlencode({param: XSS_PAYLOAD})
        r = http_request(probe_url, headers=aheaders, timeout=min(timeout, 20))
        results["checks"].append({"name": f"xss_probe:{param}", "status": str(r["status"])})
        if XSS_PAYLOAD in r["body"] or "<script>alert('VAPTAuto')" in r["body"]:
            cvss, vector = _sev_to_cvss("High")
            findings.append(
                make_finding(
                    fid=f"OWASP-XSS-{param.upper()}",
                    title=f"Reflected XSS in `{param}` Parameter",
                    severity="High",
                    cvss=cvss,
                    cvss_vector=vector,
                    cwe="CWE-79",
                    owasp="A3:2021 Injection",
                    affected=probe_url,
                    parameter=param,
                    description="The supplied script payload was reflected unencoded in the response body, indicating reflected cross-site scripting.",
                    evidence=r["body"][:2000],
                    impact="Session hijacking, credential theft, or forced actions in the context of a victim user.",
                    remediation="Apply context-aware output encoding, validate input, and enforce a strict CSP.",
                    reference="https://owasp.org/www-community/attacks/xss/",
                )
            )
            break

    # --- SQL error leakage heuristic (quick profile skips deeper probes) ---
    if profile != "quick":
        for param in ("id", "cat", "page", "product", "user"):
            probe_url = url + "?" + urlencode({param: "'"})
            r = http_request(probe_url, headers=aheaders, timeout=min(timeout, 20))
            low = r["body"].lower()
            if any(err in low for err in SQLI_ERRORS):
                cvss, vector = _sev_to_cvss("High")
                findings.append(
                    make_finding(
                        fid=f"OWASP-SQLI-{param.upper()}",
                        title=f"SQL Error Disclosure via `{param}` Parameter",
                        severity="High",
                        cvss=cvss,
                        cvss_vector=vector,
                        cwe="CWE-89",
                        owasp="A3:2021 Injection",
                        affected=probe_url,
                        parameter=param,
                        description="A single quote in the parameter triggered a database error message, suggesting SQL injection risk.",
                        evidence=r["body"][:2000],
                        impact="Potential unauthorized database access, data exfiltration, or authentication bypass.",
                        remediation="Use parameterized queries/prepared statements and suppress detailed database errors in production.",
                        reference="https://owasp.org/www-community/attacks/SQL_Injection",
                    )
                )
                break

    return results
