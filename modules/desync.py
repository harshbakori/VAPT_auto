from __future__ import annotations

import socket
import ssl
from pathlib import Path

from .utils import make_finding


ERROR_MARKERS = [
    "unrecognized transfer encoding", "content-length", "transfer-encoding",
    "bad request", "request smuggling", "cl.te", "te.cl", "conflicting",
    "invalid chunk", "chunked", "header value", "protocol error",
    "connection reset", "connection timed out",
]


def _raw_request(host: str, port: int, use_tls: bool, payload: str, timeout: int = 6) -> str:
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=host)
        sock.settimeout(timeout)
        sock.sendall(payload.encode(errors="replace"))
        data = b""
        while len(data) < 20000:
            try:
                chunk = sock.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            data += chunk
        sock.close()
        return data.decode(errors="replace")
    except Exception as e:
        return f"ERROR: {e}"


def _status_line(text: str) -> str:
    for line in text.splitlines():
        if line.lower().startswith("http/"):
            return line.strip()
    return "(none)"


def _body_length(text: str) -> int:
    parts = text.split("\r\n\r\n", 1)
    return len(parts[1]) if len(parts) > 1 else 0


def _finding(fid, title, severity, affected, description, evidence, remediation):
    return make_finding(
        fid=fid, title=title, severity=severity,
        cvss="6.5" if severity == "Medium" else "3.7",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N" if severity == "Medium" else "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        cwe="CWE-444", owasp="A5:2021 Security Misconfiguration",
        affected=affected, parameter="HTTP request headers",
        description=description, evidence=evidence[:3000],
        impact="Request smuggling/desync can enable cache poisoning, credential theft, or bypass of front-end controls.",
        remediation="Ensure front-end and back-end agree on framing; reject requests carrying both Content-Length and Transfer-Encoding; normalize hop-by-hop headers.",
        reference="https://cwe.mitre.org/data/definitions/444.html",
    )


def run_desync_checks(target, raw_dir, tools, skip, timeout, auth=None) -> dict:
    results = {"checks": [], "findings": [], "evidence": {}}
    if "desync" in skip:
        results["checks"].append({"name": "desync", "status": "skipped", "reason": "skipped"})
        return results

    host = target["host"]
    port = target["port"]
    use_tls = target.get("scheme") == "https"
    host_header = host if port in (80, 443) else f"{host}:{port}"
    base = target["url"]
    to = min(timeout, 8)

    baseline = _raw_request(host, port, use_tls,
        f"GET / HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n\r\n", to)
    baseline_status = _status_line(baseline)
    baseline_len = _body_length(baseline)

    variants = {
        "CL_TE": (
            f"POST / HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n"
            f"Content-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nX"
        ),
        "TE_CL": (
            f"POST / HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n"
            f"Content-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n5e\r\nX=1\r\n\r\n0\r\n\r\n"
        ),
        "TE_OBFUSCATED": (
            f"POST / HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n"
            f"Content-Length: 5\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\nZ"
        ),
    }

    evidence = {"baseline_status": baseline_status, "baseline_body_length": baseline_len, "variants": {}}
    suspicious = []
    for name, payload in variants.items():
        (raw_dir / f"desync_{name}.txt").write_text(payload + "\n\n--- RESPONSE ---\n" + baseline, encoding="utf-8", errors="replace")
        response = _raw_request(host, port, use_tls, payload, to)
        (raw_dir / f"desync_{name}.txt").write_text(payload + "\n\n--- RESPONSE ---\n" + response, encoding="utf-8", errors="replace")
        status = _status_line(response)
        length = _body_length(response)
        low = response.lower()
        markers = [m for m in ERROR_MARKERS if m in low]
        transport_error = response.startswith("ERROR:") or status == "(none)"
        evidence["variants"][name] = {
            "status": status, "body_length": length,
            "differs_from_baseline": (not transport_error) and (status != baseline_status or abs(length - baseline_len) > 200),
            "error_markers": markers,
            "transport_error": transport_error,
            "preview": response[:1200],
        }
        results["checks"].append({
            "name": f"desync_{name}", "status": status.split()[1] if len(status.split()) > 1 else status,
            "markers": markers,
        })
        # Differential without a clear rejection error is the strongest signal
        if (not transport_error) and status != "(none)" and status != baseline_status and "400" not in status and "403" not in status and markers == []:
            suspicious.append(name)
        if any(m in low for m in ("unrecognized transfer encoding", "request smuggling", "cl.te", "te.cl")):
            suspicious.append(name)

    results["evidence"] = evidence
    if suspicious:
        results["findings"].append(_finding(
            "DESYNC-001", "Potential HTTP Request Smuggling / Desync",
            "Medium", base,
            f"Differential responses were observed for conflicting Content-Length/Transfer-Encoding variants: {', '.join(sorted(set(suspicious)))}. Manual confirmation with a proxy is required.",
            "\n\n".join(f"[{n}] {json_snippet(evidence['variants'][n])}" for n in sorted(set(suspicious))),
            "Deploy consistent framing handling and reject ambiguous requests at the edge.",
        ))
    else:
        results["checks"].append({"name": "desync_summary", "status": "no differential detected", "note": "heuristic only"})
    return results


def json_snippet(data: dict) -> str:
    import json
    return json.dumps(data, indent=2)[:1200]
