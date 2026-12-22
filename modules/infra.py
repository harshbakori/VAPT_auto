from __future__ import annotations

from pathlib import Path

from .utils import run_command, read_text_if_exists, make_finding


PORTS = "21,22,23,25,53,80,110,143,443,445,1433,1521,3306,3389,5432,5900,6379,27017"
SCRIPTS = "ftp-anon,ssh-auth-methods,ssh-hostkey,smb-security-mode,smb-os-discovery,mysql-info,redis-info,mongodb-info"


def _finding(fid, title, severity, affected, description, evidence, remediation, cwe="CWE-16"):
    cvss = {"High": "8.1", "Medium": "5.9", "Low": "3.7"}.get(severity, "0.0")
    vector = {
        "High": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L",
        "Medium": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "Low": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
    }.get(severity, "N/A")
    return make_finding(
        fid=fid, title=title, severity=severity, cvss=cvss, cvss_vector=vector,
        cwe=cwe, owasp="A5:2021 Security Misconfiguration", affected=affected,
        parameter="Network service configuration", description=description,
        evidence=evidence[:2500],
        impact="Exposed or weakly configured services increase attack surface and may allow unauthorized access.",
        remediation=remediation,
        reference="https://cwe.mitre.org/data/definitions/16.html",
    )


def run_infra_checks(target, raw_dir, tools, skip, timeout, only_target_port=False, auth=None) -> dict:
    results = {"checks": [], "findings": [], "evidence": {}}
    if "infra" in skip or not tools.get("nmap"):
        results["checks"].append({"name": "infra", "status": "skipped", "reason": "infra skipped or nmap unavailable"})
        return results

    host = target["host"]
    out = raw_dir / "infra_nse.txt"
    nmap_out = raw_dir / "infra_nse.nmap"
    if only_target_port:
        # In port-scoped/staging mode, avoid scanning unrelated host services.
        cmd = ["nmap", "-Pn", "-sT", "-p", str(target["port"]), "-sV", "-sC", "-oN", str(nmap_out), host]
    else:
        cmd = ["nmap", "-Pn", "-sT", "--top-ports", "1000", "-p", PORTS,
               "--script", SCRIPTS, "-oN", str(nmap_out), host]
    meta = run_command(cmd, out, timeout=min(timeout, 300))
    results["checks"].append({"name": "nmap_nse", **meta})
    text = read_text_if_exists(nmap_out, max_chars=30000) or read_text_if_exists(out, max_chars=30000)
    results["evidence"]["nse_preview"] = text[:6000]
    # Ignore Nmap's header line (it repeats the script names and causes false positives).
    script_text = "\n".join(l for l in text.splitlines() if not l.startswith("#"))
    low = script_text.lower()

    if "anonymous ftp login allowed" in low:
        results["findings"].append(_finding(
            "INFRA-FTP-ANON", "Anonymous FTP Login Allowed", "High", host,
            "Nmap ftp-anon script reports that anonymous FTP login is permitted.",
            "\n".join(l for l in text.splitlines() if "anonymous" in l.lower())[:2000],
            "Disable anonymous FTP or restrict it to an isolated, non-sensitive directory.",
            "CWE-306",
        ))

    if "message signing: disabled" in low or "smb signing: disabled" in low:
        results["findings"].append(_finding(
            "INFRA-SMB-SIGNING", "SMB Message Signing Disabled", "Medium", host,
            "SMB service does not require message signing, enabling relay attacks.",
            "\n".join(l for l in text.splitlines() if "signing" in l.lower())[:2000],
            "Enable SMB signing (required) on all domain machines and servers.",
            "CWE-300",
        ))

    if "redis-info" in low and ("redis_version" in low):
        results["findings"].append(_finding(
            "INFRA-REDIS", "Redis Service Exposed", "Medium", host,
            "A Redis service is reachable and responded to version fingerprinting.",
            "\n".join(l for l in text.splitlines() if "redis" in l.lower())[:2000],
            "Bind Redis to localhost/private interface, enable AUTH, and firewall public access.",
            "CWE-306",
        ))

    if "mongodb-info" in low and ("mongodb" in low):
        results["findings"].append(_finding(
            "INFRA-MONGO", "MongoDB Service Exposed", "Medium", host,
            "A MongoDB service is reachable and responded to fingerprinting.",
            "\n".join(l for l in text.splitlines() if "mongodb" in l.lower())[:2000],
            "Enable authentication, bind to private interfaces, and restrict network access.",
            "CWE-306",
        ))

    if "23/tcp open" in low and "telnet" in low:
        results["findings"].append(_finding(
            "INFRA-TELNET", "Telnet Service Exposed", "High", host,
            "Telnet is listening; credentials and sessions are transmitted in cleartext.",
            "\n".join(l for l in text.splitlines() if "telnet" in l.lower())[:2000],
            "Disable Telnet and use SSH with key-based authentication.",
            "CWE-319",
        ))

    return results
