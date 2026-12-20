from __future__ import annotations

from pathlib import Path

from .utils import severity_counts, SEVERITY_ORDER
from .findings import risk_score


SEV_ICON = {
    "Critical": "🔴",
    "High": "🟠",
    "Medium": "🟡",
    "Low": "🔵",
    "Informational": "⚪",
}


def _status_icon(status: str | None) -> str:
    return {
        "ok": "✅", "error": "⚠️", "timeout": "⏱️", "missing": "❌",
        "skipped": "⏭️", "exception": "❌", "pass": "✅", "missing_header": "⚠️",
        "hit": "⚠️", "clean": "✅",
    }.get(status or "", "•")


def _render_steps(steps: list[dict]) -> str:
    if not steps:
        return "_No steps recorded._"
    out = []
    for s in steps:
        name = s.get("name", "step")
        status = s.get("status", "unknown")
        detail = s.get("cmd_str") or s.get("reason") or s.get("error") or ""
        rc = s.get("returncode")
        rc_txt = f", rc={rc}" if rc is not None else ""
        out.append(f"- {_status_icon(status)} **{name}** — `{status}`{rc_txt}")
        if detail:
            out.append(f"  - {detail}")
        if s.get("output_file"):
            out.append(f"  - output: `{s['output_file']}`")
    return "\n".join(out)


def _render_checks(checks: list[dict]) -> str:
    if not checks:
        return "_No checks recorded._"
    out = []
    for c in checks:
        name = c.get("name") or c.get("param") or c.get("path_probe") or "check"
        status = c.get("status", "")
        extra = []
        for k in ("reason", "api_like", "hit", "payload", "status"):
            if k in c and k not in ("status",):
                extra.append(f"{k}={c[k]}")
        out.append(f"- {_status_icon(str(status))} `{name}`" + (f" ({', '.join(extra)})" if extra else ""))
    return "\n".join(out[:120])


def _severity_table(findings: list[dict]) -> str:
    counts = severity_counts(findings)
    lines = ["| Severity | Count |", "|---|---:|"]
    for sev in SEVERITY_ORDER:
        lines.append(f"| {SEV_ICON.get(sev, '')} {sev} | {counts.get(sev, 0)} |")
    lines.append(f"| **Total** | **{len(findings)}** |")
    return "\n".join(lines)


def _findings_table(findings: list[dict]) -> str:
    if not findings:
        return "_No findings were produced by automated checks. Manual testing is still required._"
    lines = [
        "| ID | Finding | Severity | CVSS | OWASP | Affected | Status |",
        "|---|---|---|---|---|---|---|",
    ]
    for f in findings:
        title = str(f.get("title", "")).replace("|", "\\|")
        affected = str(f.get("affected_url", "")).replace("|", "\\|")
        lines.append(
            f"| {f.get('id','')} | {title} | {SEV_ICON.get(f.get('severity'), '')} {f.get('severity','')} "
            f"| {f.get('cvss','N/A')} | {f.get('owasp','N/A')} | `{affected}` | {f.get('status','Open')} |"
        )
    return "\n".join(lines)


def _findings_detail(findings: list[dict]) -> str:
    if not findings:
        return "_No findings to detail._"
    blocks = []
    for i, f in enumerate(findings, 1):
        blocks.append(
            f"""### {i}. {f.get('id','')} — {f.get('title','')}

- **Severity:** {SEV_ICON.get(f.get('severity'), '')} {f.get('severity','')}
- **CVSS:** {f.get('cvss','N/A')} ({f.get('cvss_vector','N/A')})
- **CWE:** {f.get('cwe','N/A')}
- **OWASP:** {f.get('owasp','N/A')}
- **Affected URL/Asset:** `{f.get('affected_url','')}`
- **Parameter:** `{f.get('parameter','')}`
- **Status:** {f.get('status','Open')}

**Description:** {f.get('description','')}

**Evidence:**
```text
{f.get('evidence','')}
```

**Impact:** {f.get('impact','')}

**Remediation:** {f.get('remediation','')}

**Reference:** {f.get('reference','')}
"""
        )
    return "\n".join(blocks)


def _render_list(items: list[str], empty: str = "_None._") -> str:
    if not items:
        return empty
    return "\n".join(f"- `{i}`" for i in items)


def generate_report(report_path: Path, meta: dict, results: dict, template_path: Path, findings: list[dict] | None = None) -> None:
    target = meta.get("target", {})
    recon = results.get("recon", {})
    network = results.get("network", {})
    web = results.get("web", {})
    vuln = results.get("vuln", {})
    owasp = results.get("owasp", {})
    api = results.get("api", {})
    traversal = results.get("traversal", {})
    trivy = results.get("trivy", {})
    tls = results.get("tls", {})
    api_deep = results.get("api_deep", {})
    dns = results.get("dns", {})
    desync = results.get("desync", {})
    waf = results.get("waf", {})
    infra = results.get("infra", {})
    imported = results.get("imported", {})
    plugins = results.get("plugins", {})
    auth = meta.get("auth", {})
    auth_preflight = results.get("auth", {})
    errors = results.get("errors", [])

    if findings is not None:
        all_findings = list(findings)
    else:
        all_findings = []
        for section in (owasp, api, traversal, trivy, tls, api_deep, dns, desync, waf, infra, imported, plugins):
            all_findings.extend(section.get("findings", []) or [])

    nuclei_hits = vuln.get("nuclei_hits", []) or []
    open_ports = network.get("open_ports_preview", []) or []

    template = template_path.read_text(encoding="utf-8") if template_path.exists() else ""
    if not template:
        template = "CERT-In Style VAPT Report\n\n{{exec_summary}}\n\n{{severity_table}}\n\n{{findings_table}}\n\n{{findings_detail}}"

    tools = meta.get("tool_inventory", {})
    tools_lines = "\n".join(
        f"- {'✅' if ok else '❌'} `{name}`" for name, ok in tools.items()
    ) or "_No inventory_"

    replacement = {
        "{{generated_at}}": meta.get("finished_at") or meta.get("started_at", ""),
        "{{started_at}}": meta.get("started_at", ""),
        "{{target_url}}": target.get("url", ""),
        "{{target_host}}": target.get("host", ""),
        "{{client}}": meta.get("client", "Authorized Entity"),
        "{{profile}}": meta.get("profile", ""),
        "{{status}}": meta.get("status", ""),
        "{{output_dir}}": meta.get("output_dir", ""),
        "{{scope}}": (
            f"Single target: `{target.get('url','')}` (resolved host: `{target.get('host','')}`). "
            f"Scan profile: `{meta.get('profile','')}`. Authorized testing only. "
            f"Authenticated session: **{'Yes' if auth.get('enabled') else 'No'}**. "
            f"Configured scope: {meta.get('scope','all authorized targets')}."
        ),
        "{{methodology}}": (
            "1. Reconnaissance and technology fingerprinting\n"
            "2. Network/service enumeration (Nmap)\n"
            "3. Web server and content checks (Nikto, directory discovery)\n"
            "4. OWASP-oriented header, CORS, cookie, and injection probes\n"
            "5. API endpoint discovery, GraphQL introspection, and error analysis\n"
            "6. Path traversal / LFI probes\n"
            "7. Vulnerability scanning (Nuclei) and dependency/container scanning (Trivy, when configured)\n"
            "8. TLS/SSL configuration review (testssl.sh, or Nmap/openssl fallback)\n"
            "9. Deep API checks: JS endpoint extraction, JWT analysis, BOLA-style ID probing, method/content-type tampering\n"
            "10. DNS and email-security checks: AXFR, SPF, DMARC, DKIM, CAA, security.txt\n"
            "11. HTTP desync/request-smuggling heuristics and WAF detection\n"
            "12. Infrastructure service hardening checks (Nmap NSE)\n"
            "13. Optional plugin checks and external Burp/ZAP finding imports\n"
            "14. Manual validation of all automated findings (required before final sign-off)"
        ),
        "{{tools}}": tools_lines,
        "{{auth_context}}": (
            f"- **Authenticated scan:** {'Yes' if auth.get('enabled') else 'No'}\n"
            f"- **Sources:** {', '.join(auth.get('sources', [])) or 'None'}\n"
            f"- **Cookie (masked):** `{auth.get('cookie_string','None')}`\n"
            f"- **Headers (masked):**\n"
            + "\n".join(f"  - `{k}`: `{v}`" for k, v in (auth.get("headers") or {}).items())
            + "\n"
            + (f"- **Form login:** status={auth.get('login', {}).get('status')}, "
               f"cookies={len(auth.get('login', {}).get('cookies', []))}, "
               f"error={auth.get('login', {}).get('error') or 'none'}\n"
               if auth.get("login") else "")
            + f"- **Preflight:** {auth_preflight.get('assessment','not run')} "
              f"(status={auth_preflight.get('status')}, "
              f"looks_like_login_page={auth_preflight.get('looks_like_login_page')})\n"
            + "\n> **Note:** Raw tool logs under `raw/` may contain live session material. "
              "Redact before sharing the report package."
        ),
        "{{exec_summary}}": (
            f"An authorized automated VAPT was performed against `{target.get('url','')}` on "
            f"{meta.get('finished_at') or meta.get('started_at','')} using profile `{meta.get('profile','')}`. "
            f"The automated phase produced **{len(all_findings)} structured finding(s)** across OWASP, API, "
            f"path traversal, and dependency/container checks, plus signature-based results from Nuclei. "
            f"All findings require manual validation before inclusion in a final CERT-In submission."
        ),
        "{{severity_table}}": _severity_table(all_findings),
        "{{risk_summary}}": (
            f"- **Risk score:** {risk_score(all_findings)['score']}/100 "
            f"({risk_score(all_findings)['level']})\n"
            f"- **Scope:** {meta.get('scope','All authorized targets')}"
        ),
        "{{scope_description}}": meta.get("scope", "All authorized targets"),
        "{{findings_table}}": _findings_table(all_findings),
        "{{findings_detail}}": _findings_detail(all_findings),
        "{{open_ports}}": _render_list(open_ports, "_No open-port lines parsed (see raw Nmap output)._"),
        "{{nuclei_hits}}": _render_list(nuclei_hits, "_No Nuclei findings parsed (or Nuclei not run)._"),
        "{{recon_steps}}": _render_steps(recon.get("steps", [])),
        "{{network_steps}}": _render_steps(network.get("steps", [])),
        "{{web_steps}}": _render_steps(web.get("steps", [])),
        "{{vuln_steps}}": _render_steps(vuln.get("steps", [])),
        "{{owasp_checks}}": _render_checks(owasp.get("checks", [])),
        "{{api_checks}}": _render_checks(api.get("checks", [])),
        "{{traversal_checks}}": _render_checks(traversal.get("checks", [])),
        "{{trivy_checks}}": _render_checks(trivy.get("checks", [])),
        "{{tls_checks}}": _render_checks(tls.get("checks", [])),
        "{{api_deep_checks}}": _render_checks(api_deep.get("checks", [])),
        "{{dns_checks}}": _render_checks(dns.get("checks", [])),
        "{{desync_checks}}": _render_checks(desync.get("checks", [])),
        "{{waf_checks}}": _render_checks(waf.get("checks", [])),
        "{{infra_checks}}": _render_checks(infra.get("checks", [])),
        "{{imported_checks}}": _render_checks(imported.get("checks", [])) if imported else "_No external reports imported._",
        "{{plugin_checks}}": (
            "\n".join(f"- **{k}**: {_render_checks(v.get('checks', []))}" for k, v in plugins.items())
            if plugins else "_No plugins loaded._"
        ),
        "{{whatweb_preview}}": (recon.get("whatweb_preview") or "_No WhatWeb output._").strip(),
        "{{nmap_preview}}": (network.get("nmap_preview") or "_No Nmap output._").strip(),
        "{{nikto_preview}}": (web.get("nikto_preview") or "_No Nikto output._").strip(),
        "{{nuclei_preview}}": (vuln.get("nuclei_preview") or "_No Nuclei output._").strip(),
        "{{trivy_preview}}": (trivy.get("evidence", {}).get("preview") or "_No Trivy output (configure --trivy-target)._").strip(),
        "{{tls_preview}}": (
            tls.get("evidence", {}).get("nmap_ciphers_preview")
            or tls.get("evidence", {}).get("testssl_preview")
            or tls.get("evidence", {}).get("openssl_cert_preview")
            or "_No TLS output (target may not be HTTPS)._"
        ).strip(),
        "{{api_deep_preview}}": (
            "Discovered API paths:\n"
            + "\n".join(f"- `{p}`" for p in api_deep.get("evidence", {}).get("discovered_api_paths", [])[:30])
            + "\n\nJWT analysis:\n"
            + "\n".join(f"- source={t.get('source')}, decoded={t.get('decoded')}" for t in api_deep.get("evidence", {}).get("jwt_tokens", []))
            + "\n\nMethod matrix:\n"
            + "\n".join(f"- {m.get('method')}: {m.get('status')}" for m in api_deep.get("evidence", {}).get("method_matrix", []))
        ).strip(),
        "{{dns_preview}}": (
            "Nameservers:\n" + str(dns.get("evidence", {}).get("nameservers", ""))
            + "\n\nSPF:\n" + str(dns.get("evidence", {}).get("spf", ""))
            + "\n\nDMARC:\n" + str(dns.get("evidence", {}).get("dmarc", ""))
            + "\n\nDKIM selectors: " + str(dns.get("evidence", {}).get("dkim_selectors_found", []))
            + "\n\nCAA:\n" + str(dns.get("evidence", {}).get("caa", ""))
            + "\n\nsecurity.txt:\n"
            + "\n".join(f"- {e.get('path')}: status={e.get('status')}, contact={e.get('contact')}"
                        for e in dns.get("evidence", {}).get("security_txt", []))
        ).strip(),
        "{{desync_preview}}": (
            "\n".join(f"{k}: status={v.get('status')}, diff={v.get('differs_from_baseline')}"
                      for k, v in desync.get("evidence", {}).get("variants", {}).items())
            or "_No desync probes run._"
        ),
        "{{waf_preview}}": (
            f"Fingerprints: {waf.get('evidence', {}).get('fingerprints', [])}\n"
            + "\n".join(f"{p.get('probe')}: status={p.get('status')}, blocked={p.get('blocked')}"
                        for p in waf.get("evidence", {}).get("probes", []))
        ),
        "{{infra_preview}}": (infra.get("evidence", {}).get("nse_preview") or "_No NSE output._").strip(),
        "{{errors}}": _render_list(errors, "_No execution errors recorded._"),
        "{{notes}}": "\n".join(f"- {n}" for n in meta.get("notes", [])) or "- None",
        "{{declaration}}": (
            "This report was generated by an automated VAPT assist tool. The undersigned confirms that testing was "
            "performed only against systems for which explicit written authorization was provided. Automated results "
            "are preliminary and must be independently verified by a qualified tester before submission."
        ),
    }

    out = template
    for key, value in replacement.items():
        out = out.replace(key, value)
    report_path.write_text(out, encoding="utf-8")
