from __future__ import annotations

import json
from pathlib import Path

from .utils import run_command, make_finding, read_text_if_exists


def _parse_trivy_json(path: Path) -> list[dict]:
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return []

    findings: list[dict] = []
    for result in data.get("Results", []) or []:
        target = result.get("Target", "unknown target")
        for v in result.get("Vulnerabilities", []) or []:
            sev = str(v.get("Severity", "UNKNOWN")).capitalize()
            if sev not in ("Critical", "High", "Medium", "Low"):
                sev = "Medium"
            cvss_data = v.get("CVSS") or {}
            # Prefer NVD score if available
            cvss_score = "N/A"
            vector = "N/A"
            for source, payload in cvss_data.items():
                if isinstance(payload, dict):
                    if payload.get("V3Score") is not None:
                        cvss_score = str(payload["V3Score"])
                        vector = str(payload.get("V3Vector", "N/A"))
                        break
                    if payload.get("V2Score") is not None:
                        cvss_score = str(payload["V2Score"])
                        vector = str(payload.get("V2Vector", "N/A"))
                        break
            findings.append(
                make_finding(
                    fid=f"TRIVY-{v.get('VulnerabilityID', 'CVE').replace('-', '_')}-{len(findings)+1}",
                    title=f"{v.get('VulnerabilityID', 'Vulnerability')} in {target}",
                    severity=sev,
                    cvss=cvss_score,
                    cvss_vector=vector,
                    cwe=", ".join(v.get("CweIDs", []) or []) or "N/A",
                    owasp="A6:2021 Vulnerable and Outdated Components",
                    affected=target,
                    parameter=str(v.get("InstalledVersion", "N/A")),
                    description=(
                        f"{v.get('Title', 'Known vulnerability')} "
                        f"Package: {v.get('PkgName', 'N/A')} "
                        f"Installed: {v.get('InstalledVersion', 'N/A')} "
                        f"Fixed: {v.get('FixedVersion', 'N/A')}"
                    ).strip(),
                    evidence=json.dumps(v, indent=2)[:3000],
                    impact="Known vulnerability in a dependency/OS package; exploitability depends on exposure and context.",
                    remediation=f"Upgrade to version {v.get('FixedVersion', 'a patched version')} or apply the vendor workaround.",
                    reference=str(v.get("PrimaryURL", "") or ""),
                )
            )
    return findings


def run_trivy_scan(
    target: dict,
    raw_dir: Path,
    tools: dict,
    skip: set[str],
    timeout: int,
    mode: str,
    scan_target: str,
    auth=None,
) -> dict:
    results: dict = {"checks": [], "findings": [], "evidence": {}}

    if "trivy" in skip or not tools.get("trivy"):
        results["checks"].append({"name": "trivy", "status": "skipped", "reason": "trivy missing or skipped"})
        return results

    if not scan_target:
        results["checks"].append(
            {"name": "trivy", "status": "skipped", "reason": "no --trivy-target provided (image name, dir, or repo)"}
        )
        return results

    out_json = raw_dir / "trivy_results.json"
    out_txt = raw_dir / "trivy_results.txt"

    if mode == "image":
        cmd = ["trivy", "image", "--no-progress", "-f", "json", "-o", str(out_json), scan_target]
    elif mode == "fs":
        cmd = ["trivy", "fs", "--no-progress", "-f", "json", "-o", str(out_json), scan_target]
    elif mode == "repo":
        cmd = ["trivy", "repo", "--no-progress", "-f", "json", "-o", str(out_json), scan_target]
    else:
        results["checks"].append({"name": "trivy", "status": "skipped", "reason": f"unknown trivy mode: {mode}"})
        return results

    meta = run_command(cmd, out_txt, timeout=timeout)
    results["checks"].append({"name": f"trivy_{mode}", **meta})
    results["findings"] = _parse_trivy_json(out_json)
    results["evidence"]["json_output"] = str(out_json) if out_json.exists() else None
    results["evidence"]["preview"] = read_text_if_exists(out_txt, max_chars=4000)
    return results
