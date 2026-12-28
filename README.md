# VAPT Auto

> **ALPHA RELEASE — IDEALLY RUN ON KALI LINUX**
>
> This is an **alpha** version: expect breaking changes, incomplete coverage, and
> false positives. All findings need manual validation. It is designed and
> tested for **Kali Linux** (where the underlying security tools are packaged);
> on other distributions you may need to install tools manually.

## About

**VAPT Auto** is an alpha-stage, MIT-licensed automation scaffold for **authorized**
web, API, and infrastructure VAPT on **Kali Linux**. It combines modular DAST and
network checks with a CERT-In-style report, structured findings, raw evidence, and
a manual validation checklist. It is a starting point for security practitioners —
not a replacement for manual testing, and not a CERT-In certification.

> ⚠️ **Legal & Ethical Use Only**
> 
> Use this tool **only** on systems you own or have explicit written permission to test. Unauthorized scanning may be illegal.
> The tool requires `--authorized` to run.

## Features

- Single-command workflow: provide a target URL and run a structured VAPT scan
- Modular execution:
  - Recon (WhatWeb, headers, DNS)
  - Network (Nmap)
  - Web (Nikto, Gobuster/FFuf)
  - OWASP-oriented checks (security headers, cookies, CORS, XSS/SQL-error probes)
  - API checks (endpoint discovery, GraphQL introspection, methods, verbose errors)
  - Path traversal / LFI probes
  - Nuclei signature scans
  - Trivy (container image / filesystem / repo / IaC CVE scanning; optional)
  - TLS/SSL configuration (testssl.sh if installed, otherwise Nmap `ssl-enum-ciphers` + openssl certificate/protocol checks)
  - Deep API: JS endpoint extraction, JWT analysis (alg:none/missing exp/expired/kid), BOLA-style ID probing, method/content-type tampering
  - DNS/email security: zone transfer (AXFR), SPF, DMARC, DKIM, CAA, and security.txt
  - HTTP desync/request-smuggling heuristics (CL.TE, TE.CL, obfuscated TE)
  - WAF fingerprinting + passive bypass hints
  - Infrastructure hardening via Nmap NSE (FTP anon, SMB signing, Redis, MongoDB, Telnet)
  - Parallel module execution with worker limit and global HTTP rate limiting
  - Plugin system (`plugins/*.py`) and Burp Suite / OWASP ZAP report imports
- Organized evidence/output directory per target + timestamp
- **CERT-In–style Markdown report** with severity table, CVSS/CWE/OWASP mapping, detailed findings, evidence, and declaration
- Safe defaults (timeouts, scoped target host, authorization gate)

## Project Structure

```text
VAPT-auto/
├── vapt_auto.py          # Main CLI orchestrator
├── modules/
│   ├── utils.py          # Shared helpers (command exec, HTTP probes, findings)
│   ├── recon.py          # WhatWeb, HTTP headers, basic tech recon
│   ├── network.py        # Nmap port/service scan
│   ├── web.py            # Nikto / gobuster / ffuf (optional)
│   ├── vuln.py           # Nuclei scan
│   ├── owasp.py          # OWASP header/cookie/CORS/injection checks
│   ├── api.py            # API/GraphQL checks
│   ├── traversal.py      # Path traversal / LFI probes
│   ├── trivy.py          # Trivy image/fs/repo CVE scan
│   ├── tls.py            # TLS/SSL config checks
│   ├── api_deep.py       # JS endpoints, JWT, BOLA, method tampering
│   ├── dns_config.py     # AXFR, SPF/DMARC/DKIM/CAA, security.txt
│   ├── desync.py         # HTTP request smuggling heuristics
│   ├── waf.py            # WAF fingerprinting + passive bypass hints
│   ├── infra.py          # Nmap NSE service hardening checks
│   ├── scope.py          # Domain/CIDR allowlists, path exclusions
│   ├── findings.py       # Dedup, risk scoring, findings.json/summary.json
│   ├── manual_plan.py    # Manual validation checklist generator
│   ├── export.py         # HTML + PDF report export
│   ├── plugins.py        # Plugin loader/runner
│   ├── importers.py      # Burp XML / ZAP JSON importers
│   └── report.py         # CERT-In style report generator
├── plugins/
│   └── example_plugin.py  # Example custom check
├── templates/
│   └── report_template.md  # CERT-In style report template
├── wordlists/            # Optional custom wordlists
├── reports/              # Scan outputs (gitignored)
├── requirements.txt
└── install.sh
```

## Requirements

**Ideally run on Kali Linux** (alpha release; other distros are not officially supported). Recommended tools:

- `python3`
- `nmap`
- `whatweb`
- `nikto`
- `nuclei`
- `curl`
- `gobuster` (optional)
- `ffuf` (optional)
- `sqlmap` (optional/manual follow-up)

Check/install on Kali:

```bash
sudo apt update
sudo apt install -y nmap whatweb nikto nuclei curl gobuster ffuf sqlmap testssl.sh
```

The scanner also supports:

```bash
python3 vapt_auto.py --url https://target --authorized --install-missing
```

When tools are missing, an interactive run will ask whether to install them (best effort). `trivy` and `testssl.sh` can be installed without apt into `~/.local/bin`.

## Usage

```bash
# Full formatted help, grouped options, defaults, and examples
python3 vapt_auto.py --help

# Show version / list scan modules available for --skip
python3 vapt_auto.py --version
python3 vapt_auto.py --list-modules

# Basic authorized scan
python3 vapt_auto.py --url https://example.com --authorized
```

### CERT-In-style run with Trivy

```bash
# Scan a container image with Trivy
python3 vapt_auto.py --url https://example.com --authorized \
  --client "Client Name" \
  --trivy-mode image --trivy-target nginx:latest

# Scan a local source directory / checked-out repo with Trivy
python3 vapt_auto.py --url https://example.com --authorized \
  --client "Client Name" \
  --trivy-mode fs --trivy-target /path/to/app
```

### Authenticated scan (cookie from browser)

```bash
python3 vapt_auto.py --url https://example.com --authorized \
  --cookie "session=abc123; csrftoken=xyz789"
```

### Authenticated scan (bearer token + custom headers)

```bash
python3 vapt_auto.py --url https://example.com --authorized \
  --token "eyJhbGci..." \
  --header "X-API-Key: your-key" \
  --header "X-Tenant-ID: 42"
```

### Authenticated scan (cookie jar / auth file / form login)

```bash
# Netscape cookie jar exported from browser
python3 vapt_auto.py --url https://example.com --authorized \
  --cookie-file /path/to/cookies.txt

# JSON auth file (see format below)
python3 vapt_auto.py --url https://example.com --authorized \
  --auth-file /path/to/auth.json

# Basic form login (harvests Set-Cookie from the POST response)
python3 vapt_auto.py --url https://example.com --authorized \
  --login-url https://example.com/login \
  --login-data "username=admin&password=secret"
```

`auth.json` format:

```json
{
  "cookie": "session=abc123; csrftoken=xyz789",
  "headers": {
    "X-API-Key": "your-key",
    "X-Tenant-ID": "42"
  },
  "token": "optional-bearer-token"
}
```

### Parallel, plugins & imports

```bash
# Parallel execution with 6 workers and max 10 HTTP probes/sec
python3 vapt_auto.py --url https://target.tld --authorized \
  --parallel --max-workers 6 --rate-limit 10

# Custom plugins (plugins/*.py exposing run(ctx))
python3 vapt_auto.py --url https://target.tld --authorized \
  --plugins-dir ./plugins

# Merge external scanner findings into the same report
python3 vapt_auto.py --url https://target.tld --authorized \
  --import-burp burp-report.xml --import-zap zap-report.json
```

### Deep API / TLS / DNS options

```bash
# Analyse a JWT explicitly (also auto-detected in headers/body)
python3 vapt_auto.py --url https://target.tld --authorized \
  --jwt "eyJhbGciOi..." --profile full

# Skip the slower deep modules
python3 vapt_auto.py --url https://target.tld --authorized \
  --skip api_deep,dns,tls
```

Deep API module needs no extra tools. TLS module uses `testssl.sh` when available and falls back to `nmap` + `openssl`. DNS module uses `dig` (dnsutils). All are applied with your auth context where relevant.

Auth context is applied to curl-based recon, WhatWeb, Nikto, Gobuster/FFuf, Nuclei, and all OWASP/API/traversal HTTP probes. A preflight check records whether the session appears valid. Secrets are masked in `report.md`/`meta.json`, but **raw tool logs under `raw/` contain live session material — redact before sharing**.

### Options

- `--url` (required): Target URL (e.g. `https://target.tld`)
- `--authorized` (required): Confirms you have permission to test
- `--out DIR`: Output base directory (default: `reports`)
- `--profile quick|standard|full`: Scan depth (default: `standard`)
- `--wordlist PATH`: Wordlist for directory brute force (optional)
- `--threads N`: Threads for supported tools (default: 10)
- `--timeout SEC`: Per-command timeout seconds (default: 600)
- `--client NAME`: Client/entity name in the report header
- `--trivy-mode image|fs|repo`: Trivy scan mode (default: `image`)
- `--trivy-target PATH_OR_IMAGE`: Trivy target (image name, directory, or repo path)
- `--cookie STRING`: Cookie header string
- `--cookie-file PATH`: Netscape/Mozilla cookie jar
- `--auth-file PATH`: JSON file with cookie/headers/token
- `--token TOKEN`: Bearer token (`Authorization: Bearer ...`)
- `--header "Name: value"`: Custom header (repeatable)
- `--login-url URL` + `--login-data BODY`: Basic form login
- `--jwt TOKEN`: JWT to analyse in the deep API module
- `--parallel`, `--max-workers N`: Run modules concurrently
- `--rate-limit N`: Global HTTP probes per second (0 = unlimited)
- `--plugins-dir PATH`, `--no-plugins`: Plugin directory / disable plugins
- `--import-burp FILE`, `--import-zap FILE`: Import external findings
- `--no-pdf`: Skip PDF export
- `--allow-domain`, `--allow-cidr`, `--exclude-path`: Scope guards
- `--only-target-port`: Restrict network/infra port scans to the target URL port (single-app/staging scans)
- `--install-missing`: Install missing tools automatically without prompting
- `--skip ...`: Comma-separated modules/tools to skip (`--list-modules` lists names)
- `--version`, `--list-modules`, `--help`: CLI metadata and formatted help

### Examples

```bash
# Standard authorized scan
python3 vapt_auto.py --url https://demo.test --authorized

# Quick scan (faster, fewer checks)
python3 vapt_auto.py --url https://demo.test --authorized --profile quick

# Full scan with custom wordlist
python3 vapt_auto.py --url https://demo.test --authorized --profile full --wordlist /usr/share/wordlists/dirb/common.txt
```

## Output

Reports are saved to:

```text
reports/<target-host>/<YYYYmmdd_HHMMSS>/
├── raw/                  # Raw tool outputs and evidence
├── report.md             # CERT-In-style Markdown report
├── report.html           # HTML report
├── report.pdf            # PDF report (unless --no-pdf)
├── findings.json         # Structured findings
├── summary.json          # Severity counts and risk score
├── manual_test_plan.md   # Manual validation checklist
└── meta.json             # Scan metadata
```

## CERT-In Submission Note

This tool produces a **preliminary automated report** in a CERT-In–style structure. For an actual CERT-In empanelled VAPT submission you must still:

- Manually validate every automated finding and remove false positives
- Test authenticated flows, IDOR/BOLA, business logic, and session management by hand
- Capture screenshots, timestamps, and request/response evidence per finding
- Assign final CVSS vectors/severities after manual confirmation
- Sign and issue the report under your empanelment

## Planned Enhancements

- Authenticated VM/infrastructure vulnerability assessment (SSH-based checks)
- File upload and business-logic test helpers
- Source-code SAST integration alongside Trivy
- Reassessment/closure tracking and diffing between scans
- Evidence screenshots and per-finding request/response capture
- CI-friendly exit codes / policy thresholds

## Disclaimer

This is an **alpha**-stage security testing assistant, ideally run on **Kali Linux**, and is not a substitute for a full manual penetration test. Automated scans can miss business-logic flaws and may produce false positives.

## License

[MIT License](LICENSE) — Copyright (c) 2026 VAPT Auto contributors.

The MIT License permits use, modification, and redistribution of the code; it does **not** grant permission to test any system. Use only on systems you own or have explicit written permission to test, and comply with all applicable laws. See the legal notice above and the mandatory `--authorized` gate.
