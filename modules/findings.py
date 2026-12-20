from __future__ import annotations

from pathlib import Path

from .utils import write_json, SEVERITY_ORDER, severity_counts


WEIGHTS = {"Critical": 10, "High": 7, "Medium": 4, "Low": 2, "Informational": 0}


def collect_findings(results: dict) -> list[dict]:
    findings = []
    for section, data in results.items():
        if section in ("errors", "auth"):
            continue
        if not isinstance(data, dict):
            continue
        findings.extend(data.get("findings", []) or [])
        # Plugin results are nested: {"plugins": {"plugin_x": {"findings": [...]}}}
        if "findings" not in data:
            for value in data.values():
                if isinstance(value, dict):
                    findings.extend(value.get("findings", []) or [])
    return findings


def dedupe_findings(findings: list[dict]) -> list[dict]:
    merged: dict[tuple, dict] = {}
    for f in findings:
        key = (
            str(f.get("title", "")).strip().lower(),
            str(f.get("affected_url", "")).strip().lower(),
            str(f.get("severity", "")).strip().lower(),
        )
        if key not in merged:
            merged[key] = dict(f)
            merged[key]["occurrences"] = 1
            continue
        existing = merged[key]
        existing["occurrences"] += 1
        if len(str(f.get("evidence", ""))) > len(str(existing.get("evidence", ""))):
            existing["evidence"] = f.get("evidence", "")
        for field in ("cvss", "cwe", "owasp", "remediation", "reference"):
            if not existing.get(field) and f.get(field):
                existing[field] = f[field]
    return list(merged.values())


def risk_score(findings: list[dict]) -> dict:
    total = sum(WEIGHTS.get(f.get("severity", "Informational"), 0) for f in findings)
    score = min(100, total)
    if score >= 70:
        level = "Critical"
    elif score >= 40:
        level = "High"
    elif score >= 20:
        level = "Medium"
    elif score > 0:
        level = "Low"
    else:
        level = "Informational"
    return {"score": score, "level": level, "weights": WEIGHTS}


def write_finding_files(scan_dir: Path, findings: list[dict], meta: dict) -> None:
    counts = severity_counts(findings)
    summary = {
        "generated_at": meta.get("finished_at") or meta.get("started_at"),
        "target": meta.get("target", {}).get("url"),
        "profile": meta.get("profile"),
        "scan_status": meta.get("status"),
        "total_findings": len(findings),
        "severity_counts": counts,
        "risk": risk_score(findings),
        "authenticated": bool((meta.get("auth") or {}).get("enabled")),
        "scope": meta.get("scope"),
    }
    write_json(scan_dir / "findings.json", findings)
    write_json(scan_dir / "summary.json", summary)
