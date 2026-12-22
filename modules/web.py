from __future__ import annotations

from pathlib import Path

from .utils import run_command, read_text_if_exists, http_request


def run_web_scan(
    target: dict,
    raw_dir: Path,
    tools: dict,
    skip: set[str],
    timeout: int,
    threads: int,
    profile: str,
    wordlist: str | None,
    auth=None,
) -> dict:
    results: dict = {"steps": []}
    url = target["url"]
    auth_headers = auth.header_strings() if auth and auth.enabled else []

    # Nikto
    if "nikto" in skip or not tools.get("nikto"):
        results["steps"].append({"name": "nikto", "status": "skipped", "reason": "nikto missing or skipped"})
    else:
        out = raw_dir / "web_nikto.txt"
        cmd = ["nikto", "-host", url, "-ask", "no", "-nointeractive"]
        for hs in auth_headers:
            cmd += ["-header", hs]
        # quick profile trims nikto runtime a bit
        if profile == "quick":
            cmd += ["-maxtime", "120"]
        results["steps"].append({"name": "nikto", **run_command(cmd, out, timeout=timeout)})
        results["nikto_preview"] = read_text_if_exists(out, max_chars=5000)

    # Directory brute force (gobuster preferred, ffuf fallback) - optional but useful
    if profile == "quick":
        results["steps"].append({"name": "content_discovery", "status": "skipped", "reason": "quick profile"})
        return results

    wl = wordlist or "/usr/share/wordlists/dirb/common.txt"
    wl_exists = Path(wl).exists()

    # Detect SPA/soft-404 wildcard responses so gobuster doesn't fail noisily.
    wildcard = http_request(url.rstrip("/") + "/__vapt_auto_not_found_9f3c__", headers=auth.headers() if auth and auth.enabled else {}, timeout=min(timeout, 15))
    wildcard_length = len((wildcard.get("body") or ""))
    wildcard_status = wildcard.get("status")
    results["wildcard_probe"] = {"status": wildcard_status, "length": wildcard_length}

    if "gobuster" not in skip and tools.get("gobuster") and wl_exists:
        out = raw_dir / "web_gobuster.txt"
        cmd = [
            "gobuster", "dir",
            "-u", url,
            "-w", wl,
            "-q",
            "-t", str(threads),
            "--timeout", "10s",
            "-k",
        ]
        # If random path returns 200 with stable length, exclude that wildcard response.
        if wildcard_status == 200 and wildcard_length > 0:
            cmd += ["--exclude-length", str(wildcard_length)]
        for hs in auth_headers:
            cmd += ["-H", hs]
        results["steps"].append({"name": "gobuster", **run_command(cmd, out, timeout=timeout)})
        results["gobuster_preview"] = read_text_if_exists(out, max_chars=5000)
    elif "ffuf" not in skip and tools.get("ffuf") and wl_exists:
        out = raw_dir / "web_ffuf.json"
        cmd = [
            "ffuf",
            "-u", url.rstrip("/") + "/FUZZ",
            "-w", wl,
            "-t", str(threads),
            "-timeout", "10",
            "-k",
            "-of", "json",
            "-o", str(out),
        ]
        for hs in auth_headers:
            cmd += ["-H", hs]
        # ffuf writes its own output file; we still capture process output in a companion log
        log = raw_dir / "web_ffuf.log.txt"
        results["steps"].append({"name": "ffuf", **run_command(cmd, log, timeout=timeout)})
        results["ffuf_output_file"] = str(out) if out.exists() else None
    else:
        reason = "no gobuster/ffuf available/enabled"
        if not wl_exists:
            reason = f"wordlist not found ({wl}); pass --wordlist"
        results["steps"].append({"name": "content_discovery", "status": "skipped", "reason": reason})

    return results
