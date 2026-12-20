from __future__ import annotations

from pathlib import Path

from .utils import run_command, read_text_if_exists, extract_nuclei_hits


def run_vuln_scan(target: dict, raw_dir: Path, tools: dict, skip: set[str], timeout: int, profile: str, auth=None) -> dict:
    results: dict = {"steps": []}
    url = target["url"]

    if "nuclei" in skip or not tools.get("nuclei"):
        results["steps"].append({"name": "nuclei", "status": "skipped", "reason": "nuclei missing or skipped"})
        return results

    out = raw_dir / "vuln_nuclei.txt"
    cmd = ["nuclei", "-u", url, "-no-color", "-stats", "false"]
    if auth and auth.enabled:
        for hs in auth.header_strings():
            cmd += ["-H", hs]

    # profile tuning: keep quick light; full includes more templates by default behavior
    if profile == "quick":
        cmd += ["-severity", "critical,high,medium", "-rl", "50"]
    elif profile == "standard":
        cmd += ["-severity", "critical,high,medium,low", "-rl", "75"]
    else:
        cmd += ["-severity", "critical,high,medium,low,info", "-rl", "100"]

    meta = run_command(cmd, out, timeout=timeout)
    results["steps"].append({"name": "nuclei", **meta})

    text = read_text_if_exists(out, max_chars=40000)
    results["nuclei_hits"] = extract_nuclei_hits(text)
    results["nuclei_preview"] = text[:6000]
    return results
