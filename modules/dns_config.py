from __future__ import annotations

import re
import ipaddress
from pathlib import Path

from .utils import run_command, read_text_if_exists, http_request, make_finding


DKIM_SELECTORS = ["google", "default", "k1", "s1", "dkim", "selector1"]


def _sev(sev: str) -> tuple[str, str]:
    return {
        "High": ("7.5", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
        "Medium": ("5.3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"),
        "Low": ("3.1", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"),
        "Informational": ("0.0", "N/A"),
    }.get(sev, ("0.0", "N/A"))


def _finding(fid, title, severity, cwe, affected, description, evidence, impact, remediation, reference=""):
    cvss, vector = _sev(severity)
    return make_finding(
        fid=fid, title=title, severity=severity, cvss=cvss, cvss_vector=vector,
        cwe=cwe, owasp="A5:2021 Security Misconfiguration", affected=affected,
        parameter="DNS / security.txt", description=description, evidence=evidence,
        impact=impact, remediation=remediation, reference=reference,
    )


def _dig(args: list[str], output_file: Path, timeout: int) -> tuple[str, dict]:
    cmd = ["dig", "+time=2", "+tries=1", *args]
    meta = run_command(cmd, output_file, timeout=min(timeout, 30))
    text = read_text_if_exists(output_file, max_chars=10000)
    # Extract ANSWER SECTION records only, stripping comments
    answer = []
    in_answer = False
    for line in text.splitlines():
        if line.strip().startswith(";; ANSWER SECTION:"):
            in_answer = True
            continue
        if line.startswith(";;") and in_answer:
            break
        if in_answer and line.strip() and not line.startswith(";"):
            answer.append(line.strip())
    return "\n".join(answer)[:4000], meta


def run_dns_config(target, raw_dir, tools, skip, timeout, auth=None) -> dict:
    results = {"checks": [], "findings": [], "evidence": {}}
    if "dns" in skip:
        results["checks"].append({"name": "dns", "status": "skipped", "reason": "skipped"})
        return results

    host = target["host"]
    base = target["url"].rstrip("/")
    findings = results["findings"]
    has_dig = bool(tools.get("dig"))
    try:
        is_ip = bool(ipaddress.ip_address(host))
    except ValueError:
        is_ip = False

    # ---------- Zone transfer (AXFR) ----------
    if is_ip:
        results["checks"].append(
            {"name": "dns_records", "status": "skipped", "reason": "target is an IP address; domain DNS checks not applicable"}
        )
    elif has_dig:
        ns_answer, ns_meta = _dig(["+short", "NS", host], raw_dir / "dns_ns.txt", timeout)
        results["evidence"]["nameservers"] = ns_answer
        results["checks"].append({"name": "dns_ns_lookup", "status": ns_meta.get("status")})
        axfr_results = []
        for ns in ns_answer.splitlines()[:5]:
            ns = ns.strip().rstrip(".")
            if not ns:
                continue
            transfer, meta = _dig(["axfr", host, "@" + ns], raw_dir / f"dns_axfr_{ns}.txt", timeout)
            success = "XFR size" in transfer or (meta.get("returncode") == 0 and "\tIN\tA\t" in transfer)
            axfr_results.append({"ns": ns, "success": bool(success), "preview": transfer[:500]})
            if success:
                findings.append(_finding(
                    "DNS-AXFR", "DNS Zone Transfer Allowed", "High", "CWE-200", host,
                    f"Nameserver {ns} permitted a full AXFR zone transfer for {host}.",
                    transfer[:2500],
                    "Full internal host/IP inventory disclosure aids targeted attacks.",
                    "Restrict AXFR to authorized secondary nameservers (ACL/TSIG).",
                    "https://cwe.mitre.org/data/definitions/200.html",
                ))
                break
        results["evidence"]["axfr"] = axfr_results
        results["checks"].append({"name": "dns_axfr", "attempts": len(axfr_results), "success": any(a["success"] for a in axfr_results)})

        # ---------- SPF ----------
        spf, _ = _dig(["+short", "TXT", host], raw_dir / "dns_txt.txt", timeout)
        spf_records = [l for l in spf.splitlines() if "v=spf1" in l.lower()]
        results["evidence"]["spf"] = spf_records
        if not spf_records:
            findings.append(_finding(
                "DNS-SPF-MISSING", "Missing SPF Record", "Low", "CWE-720", host,
                f"No SPF TXT record found for {host}.",
                spf[:1000] or "(empty answer)",
                "Increased risk of email spoofing/phishing using the domain.",
                "Publish an SPF TXT record listing authorized mail senders (end with ~all or -all).",
                "https://cwe.mitre.org/data/definitions/720.html",
            ))
        results["checks"].append({"name": "dns_spf", "present": bool(spf_records)})

        # ---------- DMARC ----------
        dmarc, _ = _dig(["+short", "TXT", f"_dmarc.{host}"], raw_dir / "dns_dmarc.txt", timeout)
        dmarc_records = [l for l in dmarc.splitlines() if "v=dmarc1" in l.lower()]
        results["evidence"]["dmarc"] = dmarc_records
        if not dmarc_records:
            findings.append(_finding(
                "DNS-DMARC-MISSING", "Missing DMARC Record", "Low", "CWE-720", host,
                f"No DMARC record found at _dmarc.{host}.",
                dmarc[:1000] or "(empty answer)",
                "No domain-based email authentication policy or reporting.",
                "Publish a DMARC TXT record (start with p=none, then move to quarantine/reject).",
                "https://cwe.mitre.org/data/definitions/720.html",
            ))
        results["checks"].append({"name": "dns_dmarc", "present": bool(dmarc_records)})

        # ---------- DKIM ----------
        dkim_found = []
        for selector in DKIM_SELECTORS[:4]:
            txt, _ = _dig(["+short", "TXT", f"{selector}._domainkey.{host}"], raw_dir / f"dns_dkim_{selector}.txt", timeout)
            if "v=dkim1" in txt.lower() or "k=rsa" in txt.lower():
                dkim_found.append(selector)
        results["evidence"]["dkim_selectors_found"] = dkim_found
        results["checks"].append({"name": "dns_dkim", "selectors_found": dkim_found})

        # ---------- CAA ----------
        caa, _ = _dig(["+short", "CAA", host], raw_dir / "dns_caa.txt", timeout)
        caa_records = [l for l in caa.splitlines() if re.search(r"\bCAA\b|\bissue\b", l, re.I)]
        results["evidence"]["caa"] = caa_records
        if not caa_records:
            findings.append(_finding(
                "DNS-CAA-MISSING", "No CAA Record Restricting Certificate Issuance", "Low", "CWE-16", host,
                f"No CAA record found for {host}.",
                caa[:1000] or "(empty answer)",
                "Any CA may issue certificates for the domain, increasing mis-issuance risk.",
                "Publish a CAA record allowing only your approved certificate authorities.",
                "https://cwe.mitre.org/data/definitions/16.html",
            ))
        results["checks"].append({"name": "dns_caa", "present": bool(caa_records)})
    else:
        results["checks"].append({"name": "dns_records", "status": "skipped", "reason": "dig not available"})

    # ---------- security.txt ----------
    sec_paths = ["/.well-known/security.txt", "/security.txt"]
    sec_found = False
    sec_evidence = []
    for p in sec_paths:
        r = http_request(base + p, timeout=min(timeout, 20))
        has_contact = "contact:" in r.get("body", "").lower()
        sec_evidence.append({"path": p, "status": r.get("status"), "contact": has_contact,
                             "preview": r.get("body", "")[:800]})
        if r.get("status") == 200 and has_contact:
            sec_found = True
    results["evidence"]["security_txt"] = sec_evidence
    results["checks"].append({"name": "security_txt", "present": sec_found})
    if not sec_found:
        findings.append(_finding(
            "DNS-SECURITY-TXT", "Missing security.txt Contact File", "Low", "CWE-1059", base,
            "No valid security.txt with a Contact directive was found at standard locations.",
            "\n".join(f"{e['path']}: status={e['status']}, contact={e['contact']}" for e in sec_evidence),
            "Security researchers have no defined disclosure channel.",
            "Publish /.well-known/security.txt with Contact, Expires, and Preferred-Languages directives.",
            "https://securitytxt.org/",
        ))

    return results
