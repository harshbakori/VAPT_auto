from __future__ import annotations

import base64
import json
import re
from pathlib import Path
from urllib.parse import urljoin, urlparse

from .utils import http_request, make_finding


JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")
JS_SRC_RE = re.compile(r'<script[^>]+src=["\']([^"\']+\.js[^"\']*)["\']', re.I)
API_PATH_RE = re.compile(r"[\"'`]?(/(?:api|rest|graphql|v1|v2|v3|internal|admin)[A-Za-z0-9_/{}?=&.\-]{2,120})")


def _sev(sev: str) -> tuple[str, str]:
    return {
        "Critical": ("9.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
        "High": ("8.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L"),
        "Medium": ("5.9", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"),
        "Low": ("3.7", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"),
        "Informational": ("0.0", "N/A"),
    }.get(sev, ("0.0", "N/A"))


def _finding(fid, title, severity, cwe, owasp, affected, parameter, description, evidence, impact, remediation, reference=""):
    cvss, vector = _sev(severity)
    return make_finding(
        fid=fid, title=title, severity=severity, cvss=cvss, cvss_vector=vector,
        cwe=cwe, owasp=owasp, affected=affected, parameter=parameter,
        description=description, evidence=evidence, impact=impact,
        remediation=remediation, reference=reference,
    )


def _same_host(url: str, host: str) -> bool:
    return (urlparse(url).hostname or "").lower() == host.lower()


def _decode_jwt(token: str) -> dict | None:
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        def decode(seg):
            seg += "=" * (-len(seg) % 4)
            return json.loads(base64.urlsafe_b64decode(seg).decode(errors="replace"))
        return {"header": decode(parts[0]), "payload": decode(parts[1]), "signature_present": bool(parts[2])}
    except Exception:
        return None


def run_api_deep(target, raw_dir, tools, skip, timeout, profile, auth=None, jwt_token: str = "") -> dict:
    results = {"checks": [], "findings": [], "evidence": {}}
    if "api_deep" in skip:
        results["checks"].append({"name": "api_deep", "status": "skipped", "reason": "skipped"})
        return results

    base = target["url"].rstrip("/")
    host = target["host"]
    to = min(timeout, 25)
    aheaders = auth.headers() if auth and auth.enabled else {}
    findings = results["findings"]

    # ---------- 1. Endpoint extraction from JavaScript ----------
    page = http_request(base + "/", headers=aheaders, timeout=to)
    html = page.get("body", "")
    js_urls = []
    for src in JS_SRC_RE.findall(html):
        absolute = urljoin(base + "/", src.split("?")[0])
        if _same_host(absolute, host) and absolute not in js_urls:
            js_urls.append(absolute)
    js_urls = js_urls[:10]
    results["evidence"]["js_files"] = js_urls

    discovered = []
    if profile != "quick":
        for js_url in js_urls:
            r = http_request(js_url, headers=aheaders, timeout=to)
            for path in API_PATH_RE.findall(r.get("body", "")):
                clean = path.rstrip("\"'`")
                if clean not in discovered:
                    discovered.append(clean)
            if len(discovered) >= 30:
                break
    results["checks"].append({"name": "js_endpoint_extraction", "js_files": len(js_urls), "endpoints": len(discovered)})
    results["evidence"]["discovered_api_paths"] = discovered[:40]

    # ---------- 2. JWT analysis ----------
    tokens = []
    if jwt_token:
        tokens.append(("cli", jwt_token))
    authz = aheaders.get("Authorization", "")
    if authz.lower().startswith("bearer "):
        tokens.append(("authorization_header", authz.split(None, 1)[1].strip()))
    set_cookie = aheaders.get("Cookie", "")
    for m in JWT_RE.finditer(set_cookie):
        tokens.append(("cookie", m.group(0)))
    for m in JWT_RE.finditer(html[:20000]):
        tokens.append(("response_body", m.group(0)))

    jwt_info = []
    for source, token in tokens[:5]:
        decoded = _decode_jwt(token)
        if not decoded:
            jwt_info.append({"source": source, "decoded": False})
            continue
        header, payload = decoded["header"], decoded["payload"]
        jwt_info.append({
            "source": source,
            "decoded": True,
            "header": header,
            "payload": payload,
            "signature_present": decoded["signature_present"],
        })
        alg = str(header.get("alg", ""))
        if alg.lower() == "none":
            findings.append(_finding(
                "API-JWT-ALG-NONE", "JWT Accepts 'alg: none'", "Critical", "CWE-347",
                "A7:2021 Identification and Authentication Failures", base, "Authorization token",
                "The token header uses `alg: none`, indicating unsigned tokens may be accepted.",
                json.dumps(header, indent=2)[:1500],
                "Attackers can forge arbitrary tokens and impersonate users.",
                "Reject `alg: none`; enforce an allowlist of strong signing algorithms server-side.",
                "https://cwe.mitre.org/data/definitions/347.html",
            ))
        if "exp" not in payload:
            findings.append(_finding(
                "API-JWT-NO-EXP", "JWT Missing Expiration Claim", "Medium", "CWE-613",
                "A7:2021 Identification and Authentication Failures", base, "Authorization token",
                "The decoded JWT does not contain an `exp` claim, so it may remain valid indefinitely.",
                json.dumps(payload, indent=2)[:1500],
                "Stolen tokens can be reused forever.",
                "Include short-lived `exp`, `iat`, and `nbf` claims and validate them on every request.",
                "https://cwe.mitre.org/data/definitions/613.html",
            ))
        else:
            try:
                exp = int(payload["exp"])
                if exp < __import__("time").time():
                    findings.append(_finding(
                        "API-JWT-EXPIRED", "Expired JWT Accepted or Replayed", "High", "CWE-613",
                        "A7:2021 Identification and Authentication Failures", base, "Authorization token",
                        "The decoded JWT `exp` claim is in the past, yet the token was supplied to the target.",
                        json.dumps(payload, indent=2)[:1500],
                        "Session validation may be flawed; expired tokens may still grant access.",
                        "Reject tokens whose `exp` is in the past and use short token lifetimes.",
                        "https://cwe.mitre.org/data/definitions/613.html",
                    ))
            except Exception:
                pass
        if "kid" in header:
            jwt_info[-1]["note"] = "kid header present - test for SQL/command injection or path traversal in key lookup"
    results["evidence"]["jwt_tokens"] = jwt_info
    results["checks"].append({"name": "jwt_analysis", "tokens_found": len(tokens), "decoded": sum(1 for t in jwt_info if t.get("decoded"))})

    # ---------- 3. BOLA-style ID probing ----------
    candidates = []
    for p in discovered[:12]:
        if re.search(r"/\d{1,6}(?:/|$)", p) or "id=" in p:
            candidates.append(urljoin(base + "/", p.lstrip("/")))
    for p in ("/api/v1/users/1", "/api/users/1", "/api/v1/orders/1"):
        u = base + p
        if u not in candidates:
            candidates.append(u)

    bola_checked = 0
    baseline_probe = http_request(base + "/__vapt_auto_not_found_9f3c__", headers=aheaders, timeout=to)
    for cand in candidates[:12]:
        parsed = urlparse(cand)
        if not _same_host(cand, host):
            continue
        m = re.search(r"/(\d{1,6})(?:/|$)", parsed.path)
        if not m:
            continue
        original_id = int(m.group(1))
        orig = http_request(cand, headers=aheaders, timeout=to)
        orig_body = (orig.get("body") or "")
        orig_ct = (orig.get("response_headers") or {}).get("content-type", "").lower()
        # Skip obvious SPA shell / HTML fallback / non-object responses.
        if orig.get("status") not in (200, 201) or len(orig_body) < 20:
            continue
        if "text/html" in orig_ct:
            # HTML is usually an app shell, not an object record.
            if baseline_probe.get("status") == 200 and abs(len(orig_body) - len((baseline_probe.get("body") or ""))) < 64:
                continue
        if not ("application/json" in orig_ct or orig_body.lstrip().startswith("{") or orig_body.lstrip().startswith("[")):
            continue
        if any(x in orig_body.lower() for x in ("unauthorized", "forbidden", "access denied", "not found", "login")):
            continue

        for alt_id in (original_id + 1, original_id - 1):
            if alt_id < 1:
                continue
            bola_checked += 1
            alt_path = parsed.path[:m.start(1)] + str(alt_id) + parsed.path[m.end(1):]
            alt_url = parsed._replace(path=alt_path).geturl()
            r = http_request(alt_url, headers=aheaders, timeout=to)
            body = (r.get("body") or "")
            body_l = body.lower()
            ct = (r.get("response_headers") or {}).get("content-type", "").lower()
            looks_object = ("application/json" in ct or body.lstrip().startswith("{") or body.lstrip().startswith("["))
            same_shell = baseline_probe.get("status") == 200 and abs(len(body) - len((baseline_probe.get("body") or ""))) < 64 and "text/html" in ct
            if (r.get("status") == 200 and looks_object and not same_shell
                    and body != orig_body
                    and not any(x in body_l for x in ("unauthorized", "forbidden", "access denied", "not found", "login", "<html"))):
                findings.append(_finding(
                    f"API-BOLA-{bola_checked}", "Potential BOLA / IDOR on API Object ID",
                    "Medium", "CWE-639", "A1:2021 Broken Access Control", alt_url, "object id in path",
                    f"Changing the object identifier from `{original_id}` to `{alt_id}` returned a distinct object-like HTTP 200 response. Manual confirmation required (may be public data).",
                    f"Original: {cand}\\nStatus: {orig.get('status')} CT={orig_ct} len={len(orig_body)}\\nModified: {alt_url}\\nStatus: {r.get('status')} CT={ct} len={len(body)}\\nBody preview: {body[:1200]}",
                    "If authorization is missing, an attacker can enumerate and read other users' objects.",
                    "Enforce object-level authorization checks server-side for every referenced object ID.",
                    "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/",
                ))
                break
        if len(findings) >= 5:
            break
    results["checks"].append({"name": "bola_id_probing", "probes": bola_checked, "findings": sum(1 for f in findings if "BOLA" in f.get("id", ""))})
    results["evidence"]["bola_candidates"] = candidates[:15]

    # ---------- 4. Method / content-type tampering ----------
    if profile != "quick" and candidates:
        test_url = candidates[0]
        method_results = []
        for method in ("GET", "POST", "PUT", "DELETE", "PATCH"):
            r = http_request(test_url, method=method, headers=aheaders, timeout=to)
            method_results.append({"method": method, "status": r.get("status")})
        results["evidence"]["method_matrix"] = method_results
        allowed = [m["method"] for m in method_results if m["status"] and 200 <= m["status"] < 300]
        dangerous = [m for m in allowed if m in ("PUT", "DELETE", "PATCH")]
        if dangerous:
            findings.append(_finding(
                "API-METHOD-TAMPER", "Dangerous HTTP Methods Accepted on API Endpoint",
                "High", "CWE-650", "A5:2021 Security Misconfiguration", test_url, "HTTP method",
                f"API endpoint accepted state-changing methods: {', '.join(dangerous)}.",
                json.dumps(method_results, indent=2),
                "Unauthenticated or unauthorized modification/deletion of resources may be possible.",
                "Restrict allowed HTTP methods per endpoint and enforce authorization on state-changing verbs.",
                "https://cwe.mitre.org/data/definitions/650.html",
            ))
        ct_results = []
        if profile == "full":
            for ct in ("application/json", "application/x-www-form-urlencoded", "text/plain"):
                h = dict(aheaders)
                h["Content-Type"] = ct
                r = http_request(test_url, method="POST", headers=h, data="{}", timeout=to)
                ct_results.append({"content_type": ct, "status": r.get("status"), "length": len(r.get("body", ""))})
            results["evidence"]["content_type_matrix"] = ct_results

    return results
