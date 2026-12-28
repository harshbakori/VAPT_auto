#!/usr/bin/env python3
"""
VAPT Auto - authorized VAPT automation scaffold for Kali Linux (alpha).

Ideally run on Kali Linux. Alpha version: expect false positives and incomplete
coverage; manually validate all findings.

Legal notice:
Use only on systems you own or have explicit written permission to test.
Licensed under the MIT License; see LICENSE.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import urlparse

from modules.utils import (
    ensure_dir, now_utc_iso, safe_slug, write_json,
    set_rate_limit, http_request, make_finding,
)
from modules.recon import run_recon
from modules.network import run_network_scan
from modules.web import run_web_scan
from modules.vuln import run_vuln_scan
from modules.owasp import run_owasp_checks
from modules.api import run_api_checks
from modules.traversal import run_traversal_checks
from modules.trivy import run_trivy_scan
from modules.tls import run_tls_scan
from modules.api_deep import run_api_deep
from modules.dns_config import run_dns_config
from modules.desync import run_desync_checks
from modules.waf import run_waf_checks
from modules.infra import run_infra_checks
from modules.auth import auth_from_args
from modules.scope import Scope
from modules.findings import collect_findings, dedupe_findings, write_finding_files
from modules.manual_plan import generate_manual_plan
from modules.export import export_html, export_pdf
from modules.plugins import load_plugins, run_plugins
from modules.importers import run_importers
from modules.report import generate_report


VERSION = "0.2.0-alpha"
SUPPORTED_PROFILES = ("quick", "standard", "full")
SUPPORTED_TRIVY_MODES = ("image", "fs", "repo")

SCAN_MODULES = (
    ("recon", "HTTP headers, body sample, WhatWeb, DNS"),
    ("network", "Nmap port/service/version discovery"),
    ("web", "Nikto and Gobuster/FFuf content discovery"),
    ("vuln", "Nuclei signature-based vulnerability scanning"),
    ("owasp", "Security headers, cookies, CORS, XSS/SQLi probes"),
    ("api", "API/docs/GraphQL discovery, HTTP methods, error probes"),
    ("traversal", "Path traversal / LFI probes"),
    ("trivy", "Dependency/secret/misconfig scan (image, fs, or repo)"),
    ("tls", "TLS/SSL config via testssl.sh or Nmap/openssl fallback"),
    ("api_deep", "JS endpoint extraction, JWT analysis, BOLA/method tampering"),
    ("dns", "AXFR, SPF, DMARC, DKIM, CAA, security.txt"),
    ("desync", "HTTP request smuggling / desync heuristics"),
    ("waf", "WAF fingerprinting and blocking probes"),
    ("infra", "Nmap NSE service hardening checks"),
)


class _HelpFormatter(argparse.RawDescriptionHelpFormatter, argparse.ArgumentDefaultsHelpFormatter):
    """Keep examples/description formatting while displaying meaningful option defaults."""

    def __init__(self, prog: str) -> None:
        super().__init__(prog, max_help_position=36, width=100)

    def _get_help_string(self, action: argparse.Action) -> str:
        help_text = action.help or ""
        if "%(default)" not in help_text and action.default not in (None, "", [], False, argparse.SUPPRESS):
            if action.option_strings or action.nargs == 0:
                help_text += " (default: %(default)s)"
        return help_text


def _list_modules() -> None:
    print("Available scan modules (disable with --skip name1,name2):")
    for name, desc in SCAN_MODULES:
        print(f"  {name:<12} {desc}")
    raise SystemExit(0)


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="vapt_auto.py",
        formatter_class=_HelpFormatter,
        description=r"""VAPT Auto - Authorized web/API/infrastructure VAPT automation (ALPHA).

Runs modular DAST and network checks with a CERT-In-style report, JSON findings,
raw tool evidence, and a manual validation checklist.

PLATFORM: Ideally run on Kali Linux (alpha version; manually validate findings).
LEGAL: --authorized is mandatory. Test only systems you own or have explicit
written permission to test. Licensed under MIT (see LICENSE).""",
        epilog=r"""examples:
  Basic authorized web scan
    python3 vapt_auto.py --url https://example.com --authorized

  Single-app staging scan (port-scoped; does not scan other host services)
    python3 vapt_auto.py --url http://192.168.10.77:8085 --authorized --only-target-port

  Fast parallel scan with rate limiting and automatic tool installation
    python3 vapt_auto.py --url https://example.com --authorized --parallel \
        --max-workers 4 --rate-limit 10 --install-missing

  Authenticated scan + Trivy source repository scan
    python3 vapt_auto.py --url https://example.com --authorized \
        --cookie "session=..." --trivy-mode fs --trivy-target /path/to/repo

  Import Burp/ZAP results and skip slow modules
    python3 vapt_auto.py --url https://example.com --authorized \
        --skip nuclei,infra --import-burp burp.xml --import-zap zap.json

output layout:
  reports/<host>/<timestamp>/
    report.md, report.html, report.pdf   CERT-In-style report
    findings.json, summary.json          structured findings and risk score
    manual_test_plan.md                  manual validation checklist
    raw/                                 command outputs and evidence
""",
    )

    p.add_argument(
        "--version", action="version", version=f"VAPT Auto {VERSION}",
        help="Show program version and exit",
    )
    p.add_argument(
        "--list-modules", action="store_true",
        help="List available scan modules and exit",
    )

    core = p.add_argument_group("target & authorization")
    core.add_argument("--url", help="Target URL (e.g. https://example.com or http://host:8085)")
    core.add_argument(
        "--authorized", action="store_true",
        help="Required confirmation of explicit written authorization to test the target",
    )
    core.add_argument("--client", default="Authorized Entity", help="Client/entity name for the report header")
    core.add_argument("--out", default="reports", help="Base output directory for scan reports")

    scan = p.add_argument_group("scan control")
    scan.add_argument("--profile", choices=SUPPORTED_PROFILES, default="standard", help="Scan depth profile")
    scan.add_argument("--wordlist", help="Wordlist for Gobuster/FFuf content discovery")
    scan.add_argument("--threads", type=int, default=10, help="Threads for tools that support concurrency")
    scan.add_argument("--timeout", type=int, default=600, help="Per-command timeout in seconds (minimum 30)")
    scan.add_argument(
        "--skip", default="",
        help="Comma-separated modules/tools to skip; use --list-modules for module names",
    )

    trivy = p.add_argument_group("Trivy options")
    trivy.add_argument("--trivy-mode", choices=SUPPORTED_TRIVY_MODES, default="image", help="Trivy scan mode")
    trivy.add_argument("--trivy-target", default="", help="Trivy target: image name, local directory, or repo URL/path")

    auth = p.add_argument_group("authenticated scan options")
    auth.add_argument("--cookie", default="", help="Cookie header string, e.g. 'session=abc; token=xyz'")
    auth.add_argument("--cookie-file", default="", help="Netscape/Mozilla cookie jar file")
    auth.add_argument("--auth-file", default="", help="JSON auth file: {'cookie': '...', 'headers': {...}, 'token': '...'}")
    auth.add_argument("--token", default="", help="Bearer token (sets Authorization: Bearer <token>)")
    auth.add_argument("--header", action="append", default=[], help="Custom header 'Name: value' (repeatable)")
    auth.add_argument("--login-url", default="", help="URL for a simple form login POST")
    auth.add_argument("--login-data", default="", help="POST body for form login, e.g. 'username=admin&password=pass'")

    deep = p.add_argument_group("deep scan options")
    deep.add_argument("--jwt", default="", help="JWT token to analyse in the deep API module")

    guard = p.add_argument_group("scope & output options")
    guard.add_argument("--allow-domain", action="append", default=[], help="Allowed domain/suffix (repeatable)")
    guard.add_argument("--allow-cidr", action="append", default=[], help="Allowed IP/CIDR (repeatable)")
    guard.add_argument("--exclude-path", action="append", default=[], help="Excluded URL path prefix (repeatable)")
    guard.add_argument(
        "--only-target-port", action="store_true",
        help="Restrict network/infra port scans to the target URL port (recommended for staging/single-app scans)",
    )
    guard.add_argument("--no-pdf", action="store_true", help="Skip PDF export (HTML is always generated)")

    ext = p.add_argument_group("execution & integration options")
    ext.add_argument("--parallel", action="store_true", help="Run independent modules concurrently")
    ext.add_argument("--max-workers", type=int, default=4, help="Worker count when --parallel is set")
    ext.add_argument("--rate-limit", type=float, default=0, help="Max HTTP probes/sec across all modules (0 = unlimited)")
    ext.add_argument("--plugins-dir", default="plugins", help="Directory containing plugin .py files")
    ext.add_argument("--no-plugins", action="store_true", help="Disable plugin loading")
    ext.add_argument("--import-burp", default="", help="Import findings from a Burp Suite XML report")
    ext.add_argument("--import-zap", default="", help="Import findings from an OWASP ZAP JSON report")
    ext.add_argument(
        "--install-missing", action="store_true",
        help="Automatically install missing tools (best effort) without prompting",
    )

    if len(sys.argv) == 1:
        p.print_help()
        raise SystemExit(0)

    args = p.parse_args()
    if args.list_modules:
        _list_modules()
    if not args.url:
        p.error("the following arguments are required: --url")
    return args


def validate_url(url: str) -> dict:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("Invalid URL. Use format like https://example.com")
    host = parsed.hostname
    if not host:
        raise ValueError("Could not extract hostname from URL")
    return {
        "url": url.rstrip("/"),
        "scheme": parsed.scheme,
        "host": host,
        "port": parsed.port or (443 if parsed.scheme == "https" else 80),
        "netloc": parsed.netloc,
        "path": parsed.path or "/",
    }


TOOL_INSTALL_HINTS = {
    "nmap": "sudo apt update && sudo apt install -y nmap",
    "whatweb": "sudo apt update && sudo apt install -y whatweb",
    "nikto": "sudo apt update && sudo apt install -y nikto",
    "nuclei": "sudo apt update && sudo apt install -y nuclei  (or download release from GitHub projectdiscovery/nuclei)",
    "curl": "sudo apt update && sudo apt install -y curl",
    "gobuster": "sudo apt update && sudo apt install -y gobuster",
    "ffuf": "sudo apt update && sudo apt install -y ffuf",
    "sqlmap": "sudo apt update && sudo apt install -y sqlmap",
    "trivy": "download official binary to ~/.local/bin/trivy",
    "getent": "sudo apt update && sudo apt install -y libc-bin",
    "dig": "sudo apt update && sudo apt install -y dnsutils",
    "openssl": "sudo apt update && sudo apt install -y openssl",
    "testssl.sh": "git clone --depth 1 https://github.com/testssl/testssl.sh.git ~/.local/share/testssl.sh && ln -sf ~/.local/share/testssl.sh/testssl.sh ~/.local/bin/testssl.sh",
    "testssl": "same as testssl.sh (alias)",
}

APT_PACKAGES = {
    "nmap": "nmap",
    "whatweb": "whatweb",
    "nikto": "nikto",
    "nuclei": "nuclei",
    "curl": "curl",
    "gobuster": "gobuster",
    "ffuf": "ffuf",
    "sqlmap": "sqlmap",
    "getent": "libc-bin",
    "dig": "dnsutils",
    "openssl": "openssl",
}


def tool_inventory() -> dict:
    tools = [
        "nmap", "whatweb", "nikto", "nuclei", "curl", "gobuster",
        "ffuf", "sqlmap", "trivy", "getent", "dig", "openssl", "testssl.sh", "testssl",
    ]
    return {t: bool(shutil.which(t)) for t in tools}


def _is_interactive() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def _install_tool(name: str) -> tuple[bool, str]:
    # Best-effort install for missing tools. Returns (success, message).
    home = Path.home()
    local_bin = home / ".local" / "bin"
    local_share = home / ".local" / "share"
    local_bin.mkdir(parents=True, exist_ok=True)
    local_share.mkdir(parents=True, exist_ok=True)

    if name == "trivy":
        url = "https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz"
        tgz = Path("/tmp/vapt-auto-trivy.tar.gz")
        cmds = [
            ["curl", "-fsSL", url, "-o", str(tgz)],
            ["tar", "-xzf", str(tgz), "-C", str(local_bin), "trivy"],
            ["chmod", "+x", str(local_bin / "trivy")],
        ]
        for cmd in cmds:
            p = subprocess.run(cmd, capture_output=True, text=True)
            if p.returncode != 0:
                return False, (p.stderr or p.stdout or "install failed").strip()[:400]
        return True, f"installed to {local_bin / 'trivy'}"

    if name in ("testssl.sh", "testssl"):
        dest = local_share / "testssl.sh"
        if not (dest / "testssl.sh").exists():
            p = subprocess.run(
                ["git", "clone", "--depth", "1", "https://github.com/testssl/testssl.sh.git", str(dest)],
                capture_output=True, text=True,
            )
            if p.returncode != 0:
                return False, (p.stderr or p.stdout or "git clone failed").strip()[:400]
        target = local_bin / "testssl.sh"
        try:
            if target.exists() or target.is_symlink():
                target.unlink()
            target.symlink_to(dest / "testssl.sh")
            target.chmod(0o755)
        except Exception as e:
            return False, str(e)
        return True, f"installed to {target}"

    pkg = APT_PACKAGES.get(name)
    if not pkg:
        return False, f"no automatic installer configured; install manually: {TOOL_INSTALL_HINTS.get(name, name)}"

    has_sudo = bool(shutil.which("sudo")) and subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0
    if has_sudo:
        sudo_prefix = ["sudo"]
    else:
        try:
            import os
            is_root = os.geteuid() == 0
        except Exception:
            is_root = False
        if is_root:
            sudo_prefix = []
        else:
            return False, f"needs sudo: sudo apt update && sudo apt install -y {pkg}"

    p = subprocess.run(sudo_prefix + ["apt", "update"], capture_output=True, text=True)
    if p.returncode != 0:
        return False, (p.stderr or p.stdout or "apt update failed").strip()[:400]
    p = subprocess.run(sudo_prefix + ["apt", "install", "-y", pkg], capture_output=True, text=True)
    if p.returncode != 0:
        return False, (p.stderr or p.stdout or "apt install failed").strip()[:400]
    return True, f"installed apt package {pkg}"


def maybe_offer_tool_installs(tools: dict, auto_yes: bool = False) -> dict:
    missing = [name for name, ok in tools.items() if not ok]
    # Don't nag about the testssl alias when testssl.sh is present
    if "testssl.sh" in missing and tools.get("testssl"):
        missing = [m for m in missing if m != "testssl.sh"]
    if "testssl" in missing and tools.get("testssl.sh"):
        missing = [m for m in missing if m != "testssl"]

    if not missing:
        return tools

    print("[*] Missing tools detected:")
    for name in missing:
        hint = TOOL_INSTALL_HINTS.get(name, "install manually")
        print(f"    - {name}: {hint}")

    if not _is_interactive() and not auto_yes:
        print("[*] Non-interactive session: skipping install prompt. Re-run with --install-missing to auto-install.")
        return tools

    if auto_yes:
        answer = "y"
    else:
        try:
            answer = input("[?] Install missing tools now? [y/N]: ").strip().lower()
        except EOFError:
            answer = "n"

    if answer not in ("y", "yes"):
        print("[*] Continuing without installing missing tools.")
        return tools

    for name in missing:
        print(f"[>] Installing {name}...")
        ok, msg = _install_tool(name)
        if ok:
            print(f"[+] {name}: {msg}")
        else:
            print(f"[!] {name}: {msg}")
    return tool_inventory()


def main() -> int:
    args = parse_args()

    if not args.authorized:
        print("[!] Refusing to run without --authorized.", file=sys.stderr)
        print("    You must have explicit written permission to test the target.", file=sys.stderr)
        return 2

    try:
        target = validate_url(args.url)
    except ValueError as e:
        print(f"[!] {e}", file=sys.stderr)
        return 2

    if args.threads < 1 or args.timeout < 30 or args.max_workers < 1:
        print("[!] --threads, --max-workers must be >=1 and --timeout must be >=30", file=sys.stderr)
        return 2
    if args.rate_limit < 0:
        print("[!] --rate-limit must be >=0", file=sys.stderr)
        return 2

    set_rate_limit(args.rate_limit)

    scope = Scope(args.allow_domain, args.allow_cidr, args.exclude_path)
    in_scope, scope_reason = scope.check_target(target)
    if not in_scope:
        print(f"[!] Scope check failed: {scope_reason}", file=sys.stderr)
        return 2

    skip = {s.strip().lower() for s in args.skip.split(",") if s.strip()}

    try:
        auth = auth_from_args(args)
    except (ValueError, OSError, json.JSONDecodeError) as e:
        print(f"[!] Auth setup failed: {e}", file=sys.stderr)
        return 2

    ts = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    host_slug = safe_slug(target["host"])
    base_out = Path(args.out).expanduser().resolve()
    scan_dir = base_out / host_slug / ts
    raw_dir = scan_dir / "raw"
    ensure_dir(raw_dir)

    tools = tool_inventory()
    tools = maybe_offer_tool_installs(tools, auto_yes=getattr(args, "install_missing", False))
    only_port = args.only_target_port
    meta = {
        "tool": "VAPT Auto",
        "version": VERSION,
        "started_at": now_utc_iso(),
        "client": args.client,
        "target": target,
        "profile": args.profile,
        "threads": args.threads,
        "timeout": args.timeout,
        "skip": sorted(skip),
        "trivy": {"mode": args.trivy_mode, "target": args.trivy_target or None},
        "auth": auth.masked(),
        "jwt_supplied": bool(args.jwt),
        "scope": scope.describe(),
        "execution": {
            "parallel": args.parallel,
            "max_workers": args.max_workers if args.parallel else 1,
            "rate_limit": args.rate_limit,
            "only_target_port": only_port,
        },
        "plugins_enabled": not args.no_plugins,
        "tool_inventory": tools,
        "output_dir": str(scan_dir),
        "notes": [
            "Automated scan only. Manual validation required before CERT-In submission.",
            "Run only with explicit written authorization.",
        ],
    }
    write_json(scan_dir / "meta.json", meta)

    print("=" * 74)
    print("VAPT Auto (authorized scan) - CERT-In style reporting")
    print(f"Target:  {target['url']}")
    print(f"Host:    {target['host']}")
    print(f"Port:    {target['port']}{' (port-scoped only)' if args.only_target_port else ''}")
    print(f"Profile: {args.profile}")
    print(f"Output:  {scan_dir}")
    print(f"Scope:   {scope.describe()}")
    print("=" * 74)
    print("[*] Tool availability:")
    for name, ok in tools.items():
        print(f"    - {name}: {'YES' if ok else 'NO'}")
    if skip:
        print(f"[*] Skipping: {', '.join(sorted(skip))}")
    if auth.enabled:
        print(f"[*] Authenticated scan: {', '.join(auth.sources)}")
        if auth.login_info:
            print(f"    - Form login status: {auth.login_info.get('status')} "
                  f"(cookies harvested: {len(auth.login_info.get('cookies', []))})")
            if auth.login_info.get("error"):
                print(f"    - Login warning: {auth.login_info['error']}")
    else:
        print("[*] Unauthenticated scan (no cookies/headers supplied)")

    results = {
        "recon": {}, "network": {}, "web": {}, "vuln": {},
        "owasp": {}, "api": {}, "traversal": {}, "trivy": {},
        "tls": {}, "api_deep": {}, "dns": {},
        "desync": {}, "waf": {}, "infra": {},
        "auth": {}, "errors": [],
    }

    # Auth preflight
    if "auth" not in skip:
        try:
            results["auth"] = auth.preflight(target["url"], timeout=args.timeout)
            print(f"[*] Auth preflight: {results['auth']['assessment']} "
                  f"(status={results['auth']['status']})")
        except Exception as e:
            results["errors"].append(f"auth_preflight: {e}")
            results["auth"] = {"assessment": f"preflight error: {e}"}
    else:
        results["auth"] = {"assessment": "skipped"}

    scan_steps = [
        ("recon", lambda: run_recon(
            target=target, raw_dir=raw_dir, tools=tools, skip=skip, timeout=args.timeout, auth=auth)),
        ("network", lambda: run_network_scan(
            target=target, raw_dir=raw_dir, tools=tools, skip=skip,
            timeout=args.timeout, profile=args.profile,
            only_target_port=args.only_target_port, auth=auth)),
        ("web", lambda: run_web_scan(
            target=target, raw_dir=raw_dir, tools=tools, skip=skip,
            timeout=args.timeout, threads=args.threads,
            profile=args.profile, wordlist=args.wordlist, auth=auth)),
        ("vuln", lambda: run_vuln_scan(
            target=target, raw_dir=raw_dir, tools=tools, skip=skip,
            timeout=args.timeout, profile=args.profile, auth=auth)),
        ("owasp", lambda: run_owasp_checks(
            target=target, raw_dir=raw_dir, tools=tools, skip=skip,
            timeout=args.timeout, profile=args.profile, auth=auth)),
        ("api", lambda: run_api_checks(
            target=target, raw_dir=raw_dir, tools=tools, skip=skip,
            timeout=args.timeout, profile=args.profile, auth=auth)),
        ("traversal", lambda: run_traversal_checks(
            target=target, raw_dir=raw_dir, tools=tools, skip=skip,
            timeout=args.timeout, profile=args.profile, auth=auth)),
        ("trivy", lambda: run_trivy_scan(
            target=target, raw_dir=raw_dir, tools=tools, skip=skip,
            timeout=args.timeout, mode=args.trivy_mode, scan_target=args.trivy_target, auth=auth)),
        ("tls", lambda: run_tls_scan(
            target=target, raw_dir=raw_dir, tools=tools, skip=skip,
            timeout=args.timeout, auth=auth)),
        ("api_deep", lambda: run_api_deep(
            target=target, raw_dir=raw_dir, tools=tools, skip=skip,
            timeout=args.timeout, profile=args.profile, auth=auth, jwt_token=args.jwt)),
        ("dns", lambda: run_dns_config(
            target=target, raw_dir=raw_dir, tools=tools, skip=skip,
            timeout=args.timeout, auth=auth)),
        ("desync", lambda: run_desync_checks(
            target=target, raw_dir=raw_dir, tools=tools, skip=skip,
            timeout=args.timeout, auth=auth)),
        ("waf", lambda: run_waf_checks(
            target=target, raw_dir=raw_dir, tools=tools, skip=skip,
            timeout=args.timeout, auth=auth)),
        ("infra", lambda: run_infra_checks(
            target=target, raw_dir=raw_dir, tools=tools, skip=skip,
            timeout=args.timeout, only_target_port=args.only_target_port, auth=auth)),
    ]

    pending = [(name, fn) for name, fn in scan_steps if name not in skip]
    for name, _ in scan_steps:
        if name in skip:
            print(f"[>] Skipping module: {name}")
            results[name] = {"checks": [{"name": name, "status": "skipped"}], "findings": []}

    def run_one(name: str, fn):
        if not args.parallel:
            print(f"[>] Running module: {name}")
        try:
            return name, fn(), None
        except Exception as e:
            return name, {"checks": [], "findings": [], "error": str(e)}, f"{name}: {e}"

    if args.parallel:
        print(f"[>] Running {len(pending)} modules in parallel (max_workers={args.max_workers})")
        with ThreadPoolExecutor(max_workers=args.max_workers) as pool:
            futures = {pool.submit(run_one, name, fn): name for name, fn in pending}
            for future in as_completed(futures):
                name, data, error = future.result()
                results[name] = data
                if error:
                    results["errors"].append(error)
                print(f"[<] Finished module: {name}")
    else:
        for name, fn in pending:
            _, data, error = run_one(name, fn)
            results[name] = data
            if error:
                results["errors"].append(error)

    # Imported findings from external scanners
    if args.import_burp or args.import_zap:
        print("[>] Importing external scanner reports")
        results["imported"] = run_importers(args.import_burp, args.import_zap)

    # User plugins
    plugins_dir = Path(args.plugins_dir).expanduser().resolve()
    if args.no_plugins:
        results["plugins"] = {"checks": [{"name": "plugins", "status": "skipped", "reason": "disabled"}], "findings": []}
    else:
        plugins = load_plugins(plugins_dir)
        if plugins:
            print(f"[>] Running {len(plugins)} plugin(s) from {plugins_dir}")
            ctx = {
                "target": target, "tools": tools, "skip": skip,
                "timeout": args.timeout, "profile": args.profile,
                "auth": auth, "scope": scope, "raw_dir": raw_dir,
                "http_request": http_request, "make_finding": make_finding,
            }
            results["plugins"] = run_plugins(plugins, ctx)
        else:
            results["plugins"] = {"checks": [], "findings": []}
    meta["plugins_loaded"] = sum(
        1 for k in results.get("plugins", {}) if k.startswith("plugin_")
    )

    # Findings: collect, dedupe, enforce scope
    raw_findings = collect_findings(results)
    deduped = dedupe_findings(raw_findings)
    if scope.enabled:
        deduped = [f for f in deduped if scope.finding_allowed(f)]
    results["findings_processed"] = {
        "raw_count": len(raw_findings),
        "deduplicated_count": len(deduped),
    }

    meta["finished_at"] = now_utc_iso()
    meta["status"] = "completed_with_errors" if results["errors"] else "completed"
    write_json(scan_dir / "meta.json", meta)
    write_json(scan_dir / "results.json", results)
    write_finding_files(scan_dir, deduped, meta)

    report_path = scan_dir / "report.md"
    generate_report(
        report_path=report_path,
        meta=meta,
        results=results,
        template_path=Path(__file__).parent / "templates" / "report_template.md",
        findings=deduped,
    )

    manual_path = scan_dir / "manual_test_plan.md"
    generate_manual_plan(manual_path, meta, deduped)

    html_path = scan_dir / "report.html"
    export_result = export_html(report_path, html_path, title=f"VAPT Report - {target['host']}")
    pdf_result = {"status": "skipped", "reason": "disabled by --no-pdf"}
    if not args.no_pdf and export_result.get("status") == "ok":
        pdf_result = export_pdf(html_path, scan_dir / "report.pdf")

    print("-" * 74)
    print(f"[+] Scan complete. Status: {meta['status']}")
    print(f"[+] Report:       {report_path}")
    print(f"[+] HTML:         {html_path}")
    print(f"[+] PDF:          {pdf_result.get('path') or pdf_result.get('reason', pdf_result.get('status'))}")
    print(f"[+] Findings:     {scan_dir / 'findings.json'}")
    print(f"[+] Manual plan:  {manual_path}")
    print(f"[+] Raw outputs:  {raw_dir}")
    if results["errors"]:
        print("[!] Errors:")
        for err in results["errors"]:
            print(f"    - {err}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
