from __future__ import annotations

from pathlib import Path

from .utils import read_text_if_exists


def _status_icon(status: str | None) -> str:
    return {
        "ok": "✅",
        "error": "⚠️",
        "timeout": "⏱️",
        "missing": "❌",
        "skipped": "⏭️",
        "exception": "❌",
    }.get(status or "", "•")


def _render_steps(steps: list[dict]) -> str:
    if not steps:
        return "_No steps recorded._"
    lines = []
    for s in steps:
        name = s.get("name", "step")
        status = s.get("status", "unknown")
        icon = _status_icon(status)
        detail = s.get("cmd_str") or s.get("reason") or s.get("error") or ""
        rc = s.get("returncode")
        rc_txt = f", rc={rc}" if rc is not None else ""
        lines.append(f"- {icon} **{name}** — `{status}`{rc_txt}")
        if detail:
            lines.append(f"  - {detail}")
        out = s.get("output_file")
        if out:
            lines.append(f"  - output: `{out}`")
    return "\n".join(lines)


def _render_list(items: list[str], empty: str = "_None detected by automated parser._") -> str:
    if not items:
        return empty
    return "\n".join(f"- `{i}`" for i in items)


def generate_report(report_path: Path, meta: dict, results: dict, template_path: Path) -> None:
    target = meta.get("target", {})
    recon = results.get("recon", {})
    network = results.get("network", {})
    web = results.get("web", {})
    vuln = results.get("vuln", {})
    errors = results.get("errors", [])

    template = template_path.read_text(encoding="utf-8") if template_path.exists() else DEFAULT_TEMPLATE

    # Collect key previews
    nuclei_hits = vuln.get("nuclei_hits", []) or []
    open_ports = network.get("open_ports_preview", []) or []

    replacements = {
        "{{generated_at}}": meta.get("finished_at") or meta.get("started_at", ""),
        "{{target_url}}": target.get("url", ""),
        "{{target_host}}": target.get("host", ""),
        "{{profile}}": meta.get("profile", ""),
        "{{status}}": meta.get("status", ""),
        "{{output_dir}}": meta.get("output_dir", ""),
        "{{tool_inventory}}": "\n".join(
            f"- {'✅' if ok else '❌'} `{name}`" for name, ok in (meta.get("tool_inventory") or {}).items()
        ) or "_No inventory_",
        "{{recon_steps}}": _render_steps(recon.get("steps", [])),
        "{{network_steps}}": _render_steps(network.get("steps", [])),
        "{{web_steps}}": _render_steps(web.get("steps", [])),
        "{{vuln_steps}}": _render_steps(vuln.get("steps", [])),
        "{{open_ports}}": _render_list(open_ports, "_No open-port lines parsed (see raw nmap output)._"),
        "{{nuclei_hits}}": _render_list(nuclei_hits, "_No nuclei findings parsed (or nuclei not run)._"),
        "{{errors}}": _render_list(errors, "_No execution errors recorded._"),
        "{{whatweb_preview}}": (recon.get("whatweb_preview") or "_No WhatWeb output._").strip(),
        "{{nmap_preview}}": (network.get("nmap_preview") or "_No Nmap output._").strip(),
        "{{nikto_preview}}": (web.get("nikto_preview") or "_No Nikto output._").strip(),
        "{{nuclei_preview}}": (vuln.get("nuclei_preview") or "_No Nuclei output._").strip(),
        "{{notes}}": "\n".join(f"- {n}" for n in meta.get("notes", [])) or "- None",
    }

    out = template
    for k, v in replacements.items():
        out = out.replace(k, v)

    report_path.write_text(out, encoding="utf-8")


DEFAULT_TEMPLATE = """# VAPT Auto Report

- Generated: {{generated_at}}
- Target: {{target_url}}
- Host: {{target_host}}
- Profile: {{profile}}
- Status: {{status}}

## Tool Inventory
{{tool_inventory}}

## Findings (Automated Parse)
### Open Ports (Nmap)
{{open_ports}}

### Nuclei Hits
{{nuclei_hits}}

## Execution
### Recon
{{recon_steps}}

### Network
{{network_steps}}

### Web
{{web_steps}}

### Vulnerability
{{vuln_steps}}

## Errors
{{errors}}

## Notes
{{notes}}
"""
