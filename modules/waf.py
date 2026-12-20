from __future__ import annotations

from pathlib import Path

from .utils import http_request, make_finding


SIGNATURES = {
    "Cloudflare": ["cf-ray", "cloudflare-nginx", "server: cloudflare"],
    "Akamai": ["x-akamai", "akamaighost", "x-cache-remote"],
    "AWS WAF": ["x-amzn-requestid", "awswaf", "x-amz-cf-id"],
    "ModSecurity": ["mod_security", "modsecurity"],
    "Sucuri": ["x-sucuri-id", "sucuri"],
    "Imperva/Incapsula": ["x-iinfo", "incapsula", "incap-ses"],
    "F5/BIG-IP": ["x-f5", "bigip", "mrssession"],
    "Wordfence": ["wordfence"],
    "StackPath": ["x-stackpath"],
}

BLOCK_MARKERS = ["blocked", "forbidden", "firewall", "access denied", "not acceptable", "request rejected", "waf"]

SUSPICIOUS = [
    ("xss", "?vapt_probe=%3Cscript%3Ealert(1)%3C%2Fscript%3E"),
    ("sqli", "?vapt_probe=1%27%20OR%20%271%27%3D%271"),
    ("traversal", "?vapt_probe=..%2F..%2Fetc%2Fpasswd"),
]


def _finding(fid, title, severity, affected, description, evidence, remediation):
    return make_finding(
        fid=fid, title=title, severity=severity,
        cvss="0.0" if severity == "Informational" else "3.7",
        cvss_vector="N/A" if severity == "Informational" else "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        cwe="CWE-16", owasp="A5:2021 Security Misconfiguration",
        affected=affected, parameter="WAF / request filtering",
        description=description, evidence=evidence[:2500],
        impact="WAF presence changes test strategy; bypass hints require manual validation.",
        remediation="Do not rely solely on WAF; fix underlying application vulnerabilities. Test filtering rules manually.",
        reference="https://owasp.org/www-community/Web_Application_Firewall",
    )


def run_waf_checks(target, raw_dir, tools, skip, timeout, auth=None) -> dict:
    results = {"checks": [], "findings": [], "evidence": {}}
    if "waf" in skip:
        results["checks"].append({"name": "waf", "status": "skipped", "reason": "skipped"})
        return results

    base = target["url"].rstrip("/")
    to = min(timeout, 20)
    aheaders = auth.headers() if auth and auth.enabled else {}

    baseline = http_request(base + "/", headers=aheaders, timeout=to)
    header_blob = "\n".join(f"{k}: {v}" for k, v in baseline.get("response_headers", {}).items()).lower()
    body_l = baseline.get("body", "").lower()

    detected = []
    for name, markers in SIGNATURES.items():
        if any(m.lower() in header_blob or m.lower() in body_l[:3000] for m in markers):
            detected.append(name)
    results["evidence"]["fingerprints"] = detected
    results["checks"].append({"name": "waf_fingerprint", "detected": detected})
    if detected:
        results["findings"].append(_finding(
            "WAF-DETECTED", f"WAF / Reverse Proxy Detected: {', '.join(detected)}", "Informational",
            base, f"Response characteristics match known WAF/reverse-proxy signatures: {', '.join(detected)}.",
            header_blob[:2000], "Keep the WAF signature in mind when interpreting blocked payloads.",
        ))

    probe_results = []
    blocked = []
    for name, suffix in SUSPICIOUS:
        r = http_request(base + suffix, headers=aheaders, timeout=to)
        status = r.get("status")
        body = r.get("body", "").lower()
        is_blocked = (status in (403, 406, 429) or any(m in body for m in BLOCK_MARKERS))
        probe_results.append({
            "probe": name, "status": status, "blocked": bool(is_blocked),
            "length": len(r.get("body", "")), "preview": r.get("body", "")[:400],
        })
        if is_blocked:
            blocked.append(name)
    results["evidence"]["probes"] = probe_results
    results["checks"].append({"name": "waf_blocking", "blocked": blocked})

    if detected and blocked:
        results["findings"].append(_finding(
            "WAF-BLOCKING", f"WAF Blocked {len(blocked)} Suspicious Probe(s)", "Informational",
            base, f"The detected WAF blocked payload probes ({', '.join(blocked)}).",
            "\n".join(f"{p['probe']}: {p['status']}" for p in probe_results),
            "Use manual, controlled bypass testing only within authorized scope.",
        ))

    # Passive bypass hint: encoded variants that are NOT blocked while plain ones are
    if blocked:
        hints = []
        for name, suffix in SUSPICIOUS[:2]:
            encoded = suffix.replace("%3Cscript%3E", "%253Cscript%253E").replace("%27", "%2527")
            r = http_request(base + encoded, headers=aheaders, timeout=to)
            if r.get("status") not in (403, 406, 429):
                hints.append({"probe": name, "encoded_status": r.get("status")})
        if hints:
            results["findings"].append(_finding(
                "WAF-BYPASS-HINT", "Double-Encoding May Evade Request Filtering", "Low",
                base, "Some double-encoded payloads were not blocked while plain payloads were. This is a passive hint only; manual validation is required.",
                "\n".join(f"{h['probe']}: status={h['encoded_status']}" for h in hints),
                "Validate filtering with normalized and decoded input server-side.",
            ))
            results["evidence"]["bypass_hints"] = hints

    return results
