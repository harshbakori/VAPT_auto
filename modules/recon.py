from __future__ import annotations

from pathlib import Path

from .utils import run_command, read_text_if_exists


def run_recon(target: dict, raw_dir: Path, tools: dict, skip: set[str], timeout: int, auth=None) -> dict:
    results: dict = {"steps": []}
    url = target["url"]
    host = target["host"]
    auth_args = auth.curl_args() if auth and auth.enabled else []

    # HTTP headers / basic reachability
    if "curl" not in skip and tools.get("curl"):
        out = raw_dir / "recon_http_headers.txt"
        cmd = ["curl", "-sS", "-L", "-D", "-", "-o", "/dev/null", "--max-time", "30", *auth_args, url]
        results["steps"].append({"name": "http_headers", **run_command(cmd, out, timeout=min(timeout, 60))})
        # grab a small body title sample separately (safe, limited)
        out2 = raw_dir / "recon_http_body_sample.txt"
        cmd2 = ["curl", "-sS", "-L", "--max-time", "30", *auth_args, url]
        results["steps"].append({"name": "http_body_sample", **run_command(cmd2, out2, timeout=min(timeout, 60))})
    else:
        results["steps"].append({"name": "http_headers", "status": "skipped", "reason": "curl missing or skipped"})

    # WhatWeb
    if "whatweb" not in skip and tools.get("whatweb"):
        out = raw_dir / "recon_whatweb.txt"
        cmd = ["whatweb", "-a", "3", "--color=never"]
        if auth and auth.enabled and auth.cookie_string:
            cmd += [f"--cookie={auth.cookie_string}"]
        if auth and auth.enabled:
            for hs in auth.header_strings():
                if not hs.lower().startswith("cookie:"):
                    cmd += ["--header", hs]
        cmd.append(url)
        results["steps"].append({"name": "whatweb", **run_command(cmd, out, timeout=min(timeout, 300))})
        results["whatweb_preview"] = read_text_if_exists(out, max_chars=4000)
    else:
        results["steps"].append({"name": "whatweb", "status": "skipped", "reason": "whatweb missing or skipped"})

    # DNS/basic resolve info using getent (common on Linux)
    if "getent" not in skip:
        out = raw_dir / "recon_dns_getent.txt"
        cmd = ["getent", "ahosts", host]
        results["steps"].append({"name": "dns_getent", **run_command(cmd, out, timeout=min(timeout, 30))})
        results["dns_preview"] = read_text_if_exists(out, max_chars=2000)

    return results
