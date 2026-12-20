#!/usr/bin/env python3
"""
VAPT Auto - authorized VAPT automation scaffold for Kali Linux.

Legal notice:
Use only on systems you own or have explicit written permission to test.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import shutil
import sys
from pathlib import Path
from urllib.parse import urlparse

from modules.utils import ensure_dir, now_utc_iso, safe_slug, write_json
from modules.recon import run_recon
from modules.network import run_network_scan
from modules.web import run_web_scan
from modules.vuln import run_vuln_scan
from modules.report import generate_report


SUPPORTED_PROFILES = {"quick", "standard", "full"}


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="VAPT Auto - Authorized web VAPT automation (Kali-friendly scaffold)"
    )
    p.add_argument("--url", required=True, help="Target URL (e.g. https://example.com)")
    p.add_argument(
        "--authorized",
        action="store_true",
        help="Confirm you have explicit permission to test this target (required)",
    )
    p.add_argument("--out", default="reports", help="Base output directory (default: reports)")
    p.add_argument(
        "--profile",
        default="standard",
        choices=sorted(SUPPORTED_PROFILES),
        help="Scan profile (default: standard)",
    )
    p.add_argument("--wordlist", help="Wordlist for directory brute force (gobuster/ffuf)")
    p.add_argument("--threads", type=int, default=10, help="Threads for supported tools")
    p.add_argument("--timeout", type=int, default=600, help="Per-command timeout in seconds")
    p.add_argument(
        "--skip",
        default="",
        help="Comma-separated tools/modules to skip (e.g. nikto,gobuster,nuclei)",
    )
    return p.parse_args()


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


def tool_inventory() -> dict:
    tools = ["nmap", "whatweb", "nikto", "nuclei", "curl", "gobuster", "ffuf", "sqlmap"]
    return {t: bool(shutil.which(t)) for t in tools}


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

    if args.threads < 1 or args.timeout < 30:
        print("[!] --threads must be >=1 and --timeout must be >=30", file=sys.stderr)
        return 2

    skip = {s.strip().lower() for s in args.skip.split(",") if s.strip()}
    ts = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    host_slug = safe_slug(target["host"])
    base_out = Path(args.out).expanduser().resolve()
    scan_dir = base_out / host_slug / ts
    raw_dir = scan_dir / "raw"
    ensure_dir(raw_dir)

    tools = tool_inventory()
    meta = {
        "tool": "VAPT Auto",
        "version": "0.1.0",
        "started_at": now_utc_iso(),
        "target": target,
        "profile": args.profile,
        "threads": args.threads,
        "timeout": args.timeout,
        "skip": sorted(skip),
        "tool_inventory": tools,
        "output_dir": str(scan_dir),
        "notes": [
            "Automated scan only. Manual validation required.",
            "Run only with explicit authorization.",
        ],
    }
    write_json(scan_dir / "meta.json", meta)

    print("=" * 72)
    print("VAPT Auto (authorized scan)")
    print(f"Target:  {target['url']}")
    print(f"Host:    {target['host']}")
    print(f"Profile: {args.profile}")
    print(f"Output:  {scan_dir}")
    print("=" * 72)
    print("[*] Tool availability:")
    for name, ok in tools.items():
        print(f"    - {name}: {'YES' if ok else 'NO'}")
    if skip:
        print(f"[*] Skipping: {', '.join(sorted(skip))}")

    results = {
        "recon": {},
        "network": {},
        "web": {},
        "vuln": {},
        "errors": [],
    }

    # Recon
    try:
        results["recon"] = run_recon(
            target=target,
            raw_dir=raw_dir,
            tools=tools,
            skip=skip,
            timeout=args.timeout,
        )
    except Exception as e:
        results["errors"].append(f"recon: {e}")

    # Network scan
    try:
        results["network"] = run_network_scan(
            target=target,
            raw_dir=raw_dir,
            tools=tools,
            skip=skip,
            timeout=args.timeout,
            profile=args.profile,
        )
    except Exception as e:
        results["errors"].append(f"network: {e}")

    # Web scan
    try:
        results["web"] = run_web_scan(
            target=target,
            raw_dir=raw_dir,
            tools=tools,
            skip=skip,
            timeout=args.timeout,
            threads=args.threads,
            profile=args.profile,
            wordlist=args.wordlist,
        )
    except Exception as e:
        results["errors"].append(f"web: {e}")

    # Vulnerability scan
    try:
        results["vuln"] = run_vuln_scan(
            target=target,
            raw_dir=raw_dir,
            tools=tools,
            skip=skip,
            timeout=args.timeout,
            profile=args.profile,
        )
    except Exception as e:
        results["errors"].append(f"vuln: {e}")

    meta["finished_at"] = now_utc_iso()
    meta["status"] = "completed_with_errors" if results["errors"] else "completed"
    write_json(scan_dir / "meta.json", meta)
    write_json(scan_dir / "results.json", results)

    report_path = scan_dir / "report.md"
    generate_report(
        report_path=report_path,
        meta=meta,
        results=results,
        template_path=Path(__file__).parent / "templates" / "report_template.md",
    )

    print("-" * 72)
    print(f"[+] Scan complete. Status: {meta['status']}")
    print(f"[+] Report: {report_path}")
    print(f"[+] Raw outputs: {raw_dir}")
    if results["errors"]:
        print("[!] Errors:")
        for err in results["errors"]:
            print(f"    - {err}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
