from __future__ import annotations

from pathlib import Path

from .utils import run_command, read_text_if_exists, summarize_nmap_grepable


def run_network_scan(
    target: dict,
    raw_dir: Path,
    tools: dict,
    skip: set[str],
    timeout: int,
    profile: str,
    only_target_port: bool = False,
    auth=None,
) -> dict:
    results: dict = {"steps": []}
    host = target["host"]

    if "nmap" in skip or not tools.get("nmap"):
        results["steps"].append({"name": "nmap", "status": "skipped", "reason": "nmap missing or skipped"})
        return results

    # Profile-based nmap args (safe-ish defaults; no exploit scripts).
    # --only-target-port keeps the scan scoped to the app port in staging/single-service runs.
    if only_target_port:
        args = ["-T4", "-p", str(target["port"]), "-sV", "-sC"]
    elif profile == "quick":
        args = ["-T4", "--top-ports", "200", "-sV"]
    elif profile == "full":
        args = ["-T4", "-p-", "-sV", "-sC"]
    else:  # standard
        args = ["-T4", "--top-ports", "1000", "-sV", "-sC"]

    out = raw_dir / "network_nmap.txt"
    cmd = ["nmap", *args, "-oN", str(out.with_suffix('.nmap.txt')), host]
    # We still capture stdout/stderr into our main file for consistency
    meta = run_command(cmd, out, timeout=timeout)
    results["steps"].append({"name": "nmap", **meta})

    # Prefer nmap's own normal output if present
    nmap_normal = out.with_suffix(".nmap.txt")
    text = read_text_if_exists(nmap_normal, max_chars=30000) or read_text_if_exists(out, max_chars=30000)
    results["open_ports_preview"] = summarize_nmap_grepable(text)
    results["nmap_preview"] = text[:6000]
    return results
