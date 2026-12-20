from __future__ import annotations

from pathlib import Path

from .utils import now_utc_iso


CHECKLISTS = {
    "Authentication & Session Management": [
        "Verify password policy, lockout, and account enumeration resistance",
        "Test session ID entropy, rotation after login, and invalidation on logout",
        "Check cookie attributes (HttpOnly, Secure, SameSite) in a real browser",
        "Test remember-me, password reset, and email-change flows for token reuse",
        "Confirm MFA enforcement and recovery-code handling",
    ],
    "Authorization (IDOR / BOLA / BFLA)": [
        "Map all object identifiers (numeric, UUID, encoded) across API and web routes",
        "Use two accounts and swap IDs to confirm object-level authorization",
        "Test function-level access: can a low-privilege user call admin endpoints?",
        "Check forced browsing to admin/ internal paths",
        "Verify tenant isolation in multi-tenant flows",
    ],
    "Business Logic": [
        "Test negative amounts, quantities, prices, and replayed requests",
        "Attempt workflow bypass (skip steps, direct POST to final endpoint)",
        "Test race conditions (parallel requests) on balances, coupons, and limits",
        "Check time-of-check/time-of-use issues and idempotency keys",
        "Review pagination, filtering, and export endpoints for over-disclosure",
    ],
    "Input Validation & Injection": [
        "Manually validate all automated XSS/SQLi/LFI findings with a proxy",
        "Test stored XSS in comments, profile fields, file names, and logs",
        "Test blind SQLi / time-based payloads where error-based probes were inconclusive",
        "Check SSRF via URL-fetching features and cloud metadata endpoints",
        "Test template injection in user-controlled fields",
    ],
    "File Upload & Path Handling": [
        "Test extension/content-type bypass, double extensions, and polyglot files",
        "Verify upload directory is not web-executable",
        "Check path traversal in download/export endpoints",
        "Test file size limits and DoS via decompression bombs",
    ],
    "API-Specific": [
        "Review discovered endpoints for undocumented parameters",
        "Test JWT handling: signature algorithm confusion, kid injection, token revocation",
        "Check rate limiting and pagination on list endpoints",
        "Test GraphQL depth/batching limits and field-level authorization",
        "Verify CORS policy against real browser origins",
    ],
    "TLS / DNS / Infrastructure": [
        "Confirm automated TLS findings in a browser and with ssltest external verifier",
        "Verify certificate chain, SAN coverage, and HSTS preload status",
        "Manually test DNS zone transfer from an external resolver",
        "Confirm SPF/DMARC/DKIM alignment with a mail testing tool",
        "Check exposed services from an external network perspective",
    ],
    "Evidence Capture for CERT-In": [
        "Record date/time (UTC) and tester identity for each confirmed finding",
        "Capture request/response pairs with parameter highlighting",
        "Attach screenshots showing impact (not just error text)",
        "Assign final CVSS 3.1 vector and CWE after manual validation",
        "Remove false positives and mark them as 'Not an issue' with justification",
    ],
}


def generate_manual_plan(path: Path, meta: dict, findings: list[dict]) -> None:
    target = meta.get("target", {})
    lines = [
        "# Manual VAPT Test Plan",
        "",
        f"- **Target:** {target.get('url', '')}",
        f"- **Host:** {target.get('host', '')}",
        f"- **Generated:** {now_utc_iso()}",
        f"- **Automated findings to validate:** {len(findings)}",
        "",
        "> This plan accompanies the automated report. Automated results are preliminary; "
        "each item below must be verified manually before CERT-In submission.",
        "",
        "## Findings Requiring Manual Validation",
        "",
    ]
    if findings:
        for f in findings:
            lines.append(
                f"- [{f.get('severity','Informational')}] **{f.get('id','')}** — "
                f"{f.get('title','')} (`{f.get('affected_url','')}`)"
            )
    else:
        lines.append("- No automated findings were produced. Manual testing is still mandatory.")

    for title, items in CHECKLISTS.items():
        lines += ["", f"## {title}", ""]
        for item in items:
            lines.append(f"- [ ] {item}")

    lines += [
        "",
        "## Sign-off",
        "",
        "- Tester name: ____________________",
        "- Date (UTC): ____________________",
        "- Reviewed by: ____________________",
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
