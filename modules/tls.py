from __future__ import annotations

import json
import re
from pathlib import Path
from datetime import datetime, timezone

from .utils import run_command, read_text_if_exists, make_finding


def _sev(sev: str) -> tuple[str, str]:
    return {
        "Critical": ("9.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
        "High": ("7.4", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
        "Medium": ("5.9", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"),
        "Low": ("3.7", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    }.get(sev, ("0.0", "N/A"))


def _finding(fid, title, severity, cwe, affected, description, evidence, impact, remediation, reference=""):
    cvss, vector = _sev(severity)
    return make_finding(
        fid=fid,
        title=title,
        severity=severity,
        cvss=cvss,
        cvss_vector=vector,
        cwe=cwe,
        owasp="A2:2021 Cryptographic Failures",
        affected=affected,
        parameter="TLS/SSL configuration",
        description=description,
        evidence=evidence,
        impact=impact,
        remediation=remediation,
        reference=reference,
    )


def _parse_testssl_json(path: Path, target_str: str) -> list[dict]:
    findings = []
    if not path.exists():
        return findings
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return findings
    items = data if isinstance(data, list) else [data]
    mapping = {
        "HIGH": "High", "CRITICAL": "Critical", "MEDIUM": "Medium",
        "LOW": "Low", "WARN": "Low", "INFO": "Informational",
    }
    for i, item in enumerate(items):
        if not isinstance(item, dict):
            continue
        sev_raw = str(item.get("severity", "")).upper()
        sev = mapping.get(sev_raw)
        if not sev or sev == "Informational":
            continue
        finding_text = str(item.get("finding", ""))[:1500]
        title = str(item.get("id") or item.get("name") or "TLS configuration issue")
        findings.append(
            _finding(
                fid=f"TLS-TESTSSL-{i+1}",
                title=f"testssl.sh: {title}",
                severity=sev,
                cwe="CWE-327",
                affected=target_str,
                description=finding_text or "testssl.sh reported a TLS configuration weakness.",
                evidence=json.dumps(item, indent=2)[:2500],
                impact="Weakened transport security; possible interception or downgrade.",
                remediation="Follow testssl.sh recommendations and harden TLS configuration.",
                reference="https://testssl.sh/",
            )
        )
    return findings


def _parse_nmap_ciphers(text: str, target_str: str) -> list[dict]:
    findings = []
    low_lines = [l.strip() for l in text.splitlines() if re.search(r"\b(low|weak)\b", l, re.I)]
    if low_lines:
        findings.append(
            _finding(
                fid="TLS-WEAK-CIPHERS",
                title="Weak TLS Cipher Suites Offered",
                severity="Medium",
                cwe="CWE-327",
                affected=target_str,
                description="Nmap ssl-enum-ciphers reported weak/low-strength cipher suites as available.",
                evidence="\n".join(low_lines[:20])[:2500],
                impact="An attacker may force a downgrade to a breakable cipher.",
                remediation="Disable LOW/EXPORT/NULL/3DES/RC4 ciphers and prefer AEAD suites (AES-GCM, ChaCha20).",
                reference="https://cwe.mitre.org/data/definitions/327.html",
            )
        )
    old_versions = [v for v in ("TLSv1.0", "TLSv1.1", "SSLv3") if v in text]
    if old_versions:
        findings.append(
            _finding(
                fid="TLS-OLD-PROTOCOL",
                title=f"Outdated TLS Protocol Enabled: {', '.join(old_versions)}",
                severity="High",
                cwe="CWE-327",
                affected=target_str,
                description="The server accepts deprecated TLS/SSL protocol versions.",
                evidence="\n".join(l.strip() for l in text.splitlines() if any(v in l for v in old_versions))[:2500],
                impact="Susceptible to downgrade attacks and known protocol weaknesses (BEAST, POODLE).",
                remediation="Disable SSLv3, TLS 1.0, and TLS 1.1; allow TLS 1.2 and TLS 1.3 only.",
                reference="https://cwe.mitre.org/data/definitions/327.html",
            )
        )
    return findings


def _parse_certificate(text: str, target_str: str, host: str) -> list[dict]:
    findings = []
    subject = ""
    issuer = ""
    not_after = ""
    for line in text.splitlines():
        if line.startswith("subject="):
            subject = line.split("=", 1)[1].strip()
        elif line.startswith("issuer="):
            issuer = line.split("=", 1)[1].strip()
        elif line.startswith("notAfter="):
            not_after = line.split("=", 1)[1].strip()

    if subject and issuer and subject.replace("subject=", "") == issuer.replace("issuer=", ""):
        findings.append(
            _finding(
                fid="TLS-SELFSIGNED",
                title="Self-Signed TLS Certificate",
                severity="Medium",
                cwe="CWE-295",
                affected=target_str,
                description="The server certificate appears to be self-signed (subject equals issuer).",
                evidence=f"subject: {subject}\nissuer: {issuer}",
                impact="Clients cannot validate server identity; MITM risk if trust is bypassed.",
                remediation="Install a certificate issued by a trusted CA matching the hostname.",
                reference="https://cwe.mitre.org/data/definitions/295.html",
            )
        )

    if not_after:
        try:
            exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days = (exp - datetime.now(timezone.utc)).days
            if days < 0:
                findings.append(
                    _finding(
                        fid="TLS-CERT-EXPIRED",
                        title="Expired TLS Certificate",
                        severity="High",
                        cwe="CWE-295",
                        affected=target_str,
                        description=f"Server certificate expired on {not_after}.",
                        evidence=f"notAfter: {not_after}",
                        impact="Browsers will reject the certificate; users may be trained to ignore warnings.",
                        remediation="Renew the certificate immediately.",
                        reference="https://cwe.mitre.org/data/definitions/295.html",
                    )
                )
            elif days <= 30:
                findings.append(
                    _finding(
                        fid="TLS-CERT-EXPIRING",
                        title=f"TLS Certificate Expiring Soon ({days} days)",
                        severity="Low",
                        cwe="CWE-295",
                        affected=target_str,
                        description=f"Server certificate expires on {not_after}.",
                        evidence=f"notAfter: {not_after}",
                        impact="Imminent service disruption if not renewed.",
                        remediation="Renew the certificate before expiry.",
                        reference="https://cwe.mitre.org/data/definitions/295.html",
                    )
                )
        except Exception:
            pass
    return findings


def run_tls_scan(target, raw_dir, tools, skip, timeout, auth=None) -> dict:
    results = {"checks": [], "findings": [], "evidence": {}}
    if target.get("scheme") != "https":
        results["checks"].append({"name": "tls", "status": "skipped", "reason": "target is not HTTPS"})
        return results
    if "tls" in skip:
        results["checks"].append({"name": "tls", "status": "skipped", "reason": "skipped"})
        return results

    host = target["host"]
    port = target["port"]
    target_str = f"{host}:{port}"

    # Preferred: testssl.sh if available
    testssl = tools.get("testssl.sh") or tools.get("testssl")
    if testssl:
        json_out = raw_dir / "tls_testssl.json"
        txt_out = raw_dir / "tls_testssl.txt"
        cmd = [testssl, "--quiet", "--colors", "0", "--jsonfile-pretty", str(json_out), target_str]
        meta = run_command(cmd, txt_out, timeout=timeout)
        results["checks"].append({"name": "testssl.sh", **meta})
        results["findings"].extend(_parse_testssl_json(json_out, target_str))
        results["evidence"]["testssl_preview"] = read_text_if_exists(txt_out, max_chars=5000)
        return results

    # Fallback 1: nmap ssl-enum-ciphers
    if tools.get("nmap"):
        out = raw_dir / "tls_nmap_ciphers.txt"
        cmd = ["nmap", "-sT", "-Pn", "-p", str(port), "--script", "ssl-enum-ciphers", "-oN",
               str(raw_dir / "tls_nmap_ciphers.nmap"), host]
        meta = run_command(cmd, out, timeout=min(timeout, 300))
        results["checks"].append({"name": "nmap_ssl_enum_ciphers", **meta})
        text = read_text_if_exists(raw_dir / "tls_nmap_ciphers.nmap", max_chars=20000) or read_text_if_exists(out, max_chars=20000)
        results["findings"].extend(_parse_nmap_ciphers(text, target_str))
        results["evidence"]["nmap_ciphers_preview"] = text[:5000]

    # Fallback 2: openssl certificate details
    if tools.get("openssl"):
        out = raw_dir / "tls_openssl_cert.txt"
        cmd = ["bash", "-c", f"openssl s_client -connect {host}:{port} -servername {host} </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -dates"]
        meta = run_command(cmd, out, timeout=min(timeout, 60))
        results["checks"].append({"name": "openssl_cert", **meta})
        text = read_text_if_exists(out, max_chars=5000)
        results["findings"].extend(_parse_certificate(text, target_str, host))
        results["evidence"]["openssl_cert_preview"] = text

        # Protocol probes with openssl
        proto_out = raw_dir / "tls_openssl_protocols.txt"
        proto_lines = []
        for proto in ("tls1", "tls1_1", "tls1_2", "tls1_3"):
            check = ["bash", "-c",
                     f"openssl s_client -connect {host}:{port} -servername {host} -{proto} </dev/null 2>&1 | grep -E 'Protocol version|handshake failure|alert' | head -3"]
            pm = run_command(check, raw_dir / f"tls_proto_{proto}.txt", timeout=min(timeout, 30))
            snippet = read_text_if_exists(raw_dir / f"tls_proto_{proto}.txt", max_chars=500)
            proto_lines.append(f"[{proto}] {snippet.strip()[:300]}")
            results["checks"].append({"name": f"openssl_proto_{proto}", "status": pm.get("status")})
        proto_out.write_text("\n".join(proto_lines) + "\n", encoding="utf-8")
        results["evidence"]["protocol_preview"] = "\n".join(proto_lines)

    return results
