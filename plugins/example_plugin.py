"""Example VAPT Auto plugin.

Every plugin exposes run(ctx) and returns a dict with checks/findings/evidence.
The ctx dict contains: target, tools, skip, timeout, profile, auth, scope,
raw_dir, and helper functions http_request/make_finding.
"""

from modules.utils import http_request, make_finding


def run(ctx):
    target = ctx["target"]
    ready = ctx.get("http_request", http_request)
    finding = ctx.get("make_finding", make_finding)
    auth = ctx.get("auth")
    headers = auth.headers() if auth and auth.enabled else {}

    url = target["url"]
    resp = ready(url + "/", headers=headers, timeout=min(ctx.get("timeout", 600), 20))
    h = {k.lower(): v for k, v in resp.get("response_headers", {}).items()}

    checks = [{"name": "example_server_banner", "status": "ok" if "server" in h else "missing"}]
    findings = []
    if "server" in h:
        findings.append(finding(
            fid="PLUGIN-SERVER-BANNER",
            title="Server Banner Disclosed (Example Plugin)",
            severity="Low",
            cvss="3.7",
            cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
            cwe="CWE-200",
            owasp="A5:2021 Security Misconfiguration",
            affected=url,
            parameter="Server header",
            description="Example plugin observed a Server banner in the response.",
            evidence=f"Server: {h['server']}",
            impact="Minor technology disclosure.",
            remediation="Remove or genericize the Server header.",
        ))
    return {"checks": checks, "findings": findings, "evidence": {"server": h.get("server")}}
