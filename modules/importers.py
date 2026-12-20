from __future__ import annotations

import json
from pathlib import Path
from xml.etree import ElementTree as ET

from .utils import make_finding


SEV_MAP = {
    "critical": "Critical", "high": "High", "medium": "Medium",
    "low": "Low", "information": "Informational", "info": "Informational",
    "0": "Informational", "1": "Low", "2": "Medium", "3": "High",
}


def _sev(raw: str) -> str:
    return SEV_MAP.get(str(raw).strip().lower(), "Medium")


def _cvss(sev: str) -> tuple[str, str]:
    return {
        "Critical": ("9.8", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
        "High": ("8.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L"),
        "Medium": ("5.3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"),
        "Low": ("3.7", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"),
        "Informational": ("0.0", "N/A"),
    }.get(sev, ("0.0", "N/A"))


def _finding(fid, title, severity, affected, description, evidence, remediation, reference=""):
    cvss, vector = _cvss(severity)
    return make_finding(
        fid=fid, title=title, severity=severity, cvss=cvss, cvss_vector=vector,
        cwe="N/A", owasp="Imported finding", affected=affected, parameter="Imported",
        description=description, evidence=evidence[:3000],
        impact="Imported from an external scanner; verify impact manually.",
        remediation=remediation or "Follow the source scanner's remediation guidance.",
        reference=reference, status="Open (imported)",
    )


def import_burp_xml(path: Path) -> dict:
    result = {"checks": [], "findings": [], "evidence": {"source": str(path)}}
    try:
        root = ET.parse(path).getroot()
    except Exception as e:
        result["checks"].append({"name": "burp_import", "status": "error", "reason": str(e)})
        return result
    issues = root.findall(".//issue")
    for i, issue in enumerate(issues, 1):
        name = issue.findtext("name") or "Burp finding"
        sev = _sev(issue.findtext("severity") or "Medium")
        host = issue.findtext("host") or ""
        issue_path = issue.findtext("path") or ""
        affected = f"http://{host}{issue_path}" if host else (issue_path or "(unknown)")
        detail = issue.findtext("issueDetail") or issue.findtext("issueBackground") or ""
        remediation = issue.findtext("remediationDetail") or issue.findtext("remediationBackground") or ""
        result["findings"].append(_finding(
            f"BURP-{i}", name, sev, affected, detail, detail, remediation,
        ))
    result["checks"].append({"name": "burp_import", "status": "ok", "issues": len(issues)})
    return result


def import_zap_json(path: Path) -> dict:
    result = {"checks": [], "findings": [], "evidence": {"source": str(path)}}
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception as e:
        result["checks"].append({"name": "zap_import", "status": "error", "reason": str(e)})
        return result

    count = 0
    for site in data.get("site", []) or []:
        site_name = site.get("@name", "") if isinstance(site, dict) else ""
        for alert in site.get("alerts", []) or []:
            count += 1
            name = alert.get("alert") or alert.get("name") or "ZAP alert"
            sev = _sev(alert.get("riskdesc") or alert.get("riskcode") or "Medium")
            uri = alert.get("uri") or site_name or "(unknown)"
            desc = alert.get("desc") or alert.get("description") or ""
            solution = alert.get("solution") or ""
            param = alert.get("param") or ""
            finding = _finding(f"ZAP-{count}", name, sev, uri, desc,
                               f"{desc}\nParameter: {param}", solution)
            finding["cwe"] = str(alert.get("cweid") or "N/A")
            finding["parameter"] = param
            result["findings"].append(finding)
    result["checks"].append({"name": "zap_import", "status": "ok", "alerts": count})
    return result


def run_importers(burp_path: str = "", zap_path: str = "") -> dict:
    result = {"checks": [], "findings": [], "evidence": {}}
    if burp_path:
        p = Path(burp_path).expanduser()
        if not p.exists():
            result["checks"].append({"name": "burp_import", "status": "error", "reason": f"file not found: {burp_path}"})
        else:
            imported = import_burp_xml(p)
            result["findings"].extend(imported["findings"])
            result["checks"].extend(imported["checks"])
            result["evidence"]["burp"] = imported["evidence"]
    if zap_path:
        p = Path(zap_path).expanduser()
        if not p.exists():
            result["checks"].append({"name": "zap_import", "status": "error", "reason": f"file not found: {zap_path}"})
        else:
            imported = import_zap_json(p)
            result["findings"].extend(imported["findings"])
            result["checks"].extend(imported["checks"])
            result["evidence"]["zap"] = imported["evidence"]
    return result
