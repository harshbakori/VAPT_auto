# VAPT Auto

**VAPT Auto** is a lightweight, modular automation scaffold for authorized web/application VAPT reconnaissance and scanning on Kali Linux.

> ⚠️ **Legal & Ethical Use Only**
> 
> Use this tool **only** on systems you own or have explicit written permission to test. Unauthorized scanning may be illegal.
> The tool requires `--authorized` to run.

## Features (MVP)

- Single-command workflow: provide a target URL and run a structured VAPT scan
- Modular tool execution (recon, port scan, web scan, nuclei templates)
- Organized evidence/output directory per target + timestamp
- Consolidated Markdown report with findings summary and raw tool logs
- Safe defaults (timeouts, scoped target host, authorization gate)

## Project Structure

```text
VAPT-auto/
├── vapt_auto.py          # Main CLI orchestrator
├── modules/
│   ├── utils.py          # Shared helpers (command exec, logging, parsing)
│   ├── recon.py          # WhatWeb, HTTP headers, basic tech recon
│   ├── network.py        # Nmap port/service scan
│   ├── web.py            # Nikto / gobuster / ffuf (optional)
│   ├── vuln.py           # Nuclei scan
│   └── report.py         # Markdown report generator
├── templates/
│   └── report_template.md
├── wordlists/            # Optional custom wordlists
├── reports/              # Scan outputs (gitignored)
├── requirements.txt
└── install.sh
```

## Requirements

Designed for Kali Linux. Recommended tools:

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
sudo apt install -y nmap whatweb nikto nuclei curl gobuster ffuf sqlmap
```

## Usage

```bash
python3 vapt_auto.py --url https://example.com --authorized
```

### Options

- `--url` (required): Target URL (e.g. `https://target.tld`)
- `--authorized` (required): Confirms you have permission to test
- `--out DIR`: Output base directory (default: `reports`)
- `--profile quick|standard|full`: Scan depth (default: `standard`)
- `--wordlist PATH`: Wordlist for directory brute force (optional)
- `--threads N`: Threads for supported tools (default: 10)
- `--timeout SEC`: Per-command timeout seconds (default: 600)
- `--skip nmap,nikto,gobuster,nuclei,whatweb`: Comma-separated modules/tools to skip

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
├── raw/                  # Raw tool outputs
├── report.md             # Consolidated report
└── meta.json             # Scan metadata
```

## Planned Enhancements

- HTML/PDF report export
- Authenticated scan support (cookies/headers/session replay)
- Scope enforcement (allowlist CIDR/domains, exclude paths)
- Risk scoring and deduped findings
- Plugin system for custom checks
- Parallel task execution with rate limiting
- Integration with Burp/ZAP exports
- CVE mapping and remediation guidance library
- CI-friendly JSON output for automation pipelines

## Disclaimer

This project is a security testing assistant, not a substitute for a full manual penetration test. Automated scans can miss business-logic flaws and may produce false positives.
