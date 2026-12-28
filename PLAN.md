# VAPT Auto — Remaining Work Plan

> **Alpha release** — ideally run on Kali Linux. See [LICENSE](LICENSE) and [README.md](README.md) for legal/usage notices.

## Batch 1 — Reporting & guards (implemented)
- [x] Scope enforcement: domain allowlist, CIDR allowlist, path exclusions
- [x] Finding deduplication + risk scoring
- [x] Normalized `findings.json` / `summary.json` for CI pipelines
- [x] `manual_test_plan.md` generator (authz, business logic, evidence capture)
- [x] HTML report export (self-contained CSS) + PDF via weasyprint/chromium

## Batch 2 — Additional active checks (implemented)
- [x] HTTP request smuggling / desync probes (CL.TE, TE.CL)
- [x] WAF fingerprinting + passive bypass hints
- [x] Infrastructure hardening checks (NSE: FTP/SSH/SMB/Redis/etc.)

## Batch 3 — Extensibility & integration (implemented)
- [x] Plugin system (`plugins/*.py` with `run(ctx)`)
- [x] Parallel module execution with worker limit + global HTTP rate limiting
- [x] Burp Suite XML / OWASP ZAP JSON report import

## Known limitations (require manual testing)
- Business-logic abuse, complex authz chains, multi-step flows
- CAPTCHA/MFA/SSO/JavaScript-heavy login portals
- WAF evasion beyond passive hints
- OS-level CIS benchmarking (host access required)
- Final CVSS adjudication and report sign-off under empanelment
