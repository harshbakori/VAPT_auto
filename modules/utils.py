from __future__ import annotations

import json
import re
import shlex
import subprocess
import datetime as dt
from pathlib import Path
from typing import Any


def now_utc_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def ensure_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)


def safe_slug(value: str) -> str:
    value = value.strip().lower()
    value = re.sub(r"[^a-z0-9._-]+", "-", value)
    value = re.sub(r"-+", "-", value).strip("-")
    return value or "target"


def write_json(path: Path, data: Any) -> None:
    ensure_dir(path.parent)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def read_text_if_exists(path: Path, max_chars: int = 20000) -> str:
    if not path.exists():
        return ""
    text = path.read_text(encoding="utf-8", errors="replace")
    if len(text) > max_chars:
        return text[:max_chars] + "\n\n[...truncated...]\n"
    return text


def which_or_none(name: str) -> str | None:
    from shutil import which

    return which(name)


def run_command(
    cmd: list[str],
    output_file: Path,
    timeout: int = 600,
    cwd: Path | None = None,
) -> dict:
    """
    Run a command and capture stdout/stderr to a file. Returns execution metadata.
    Never raises for non-zero exit; caller decides how to handle.
    """
    ensure_dir(output_file.parent)
    started = now_utc_iso()
    meta: dict[str, Any] = {
        "cmd": cmd,
        "cmd_str": " ".join(shlex.quote(c) for c in cmd),
        "started_at": started,
        "timeout": timeout,
        "output_file": str(output_file),
        "status": "unknown",
        "returncode": None,
    }

    header = [
        f"# Command: {meta['cmd_str']}",
        f"# Started: {started}",
        f"# Timeout: {timeout}s",
        "",
    ]
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        body = []
        if proc.stdout:
            body.append("## STDOUT\n")
            body.append(proc.stdout)
            if not proc.stdout.endswith("\n"):
                body.append("\n")
        if proc.stderr:
            body.append("\n## STDERR\n")
            body.append(proc.stderr)
            if not proc.stderr.endswith("\n"):
                body.append("\n")
        output_file.write_text("\n".join(header) + "\n".join(body), encoding="utf-8", errors="replace")
        meta["returncode"] = proc.returncode
        meta["status"] = "ok" if proc.returncode == 0 else "error"
    except FileNotFoundError as e:
        output_file.write_text("\n".join(header) + f"\nERROR: command not found: {e}\n", encoding="utf-8")
        meta["status"] = "missing"
        meta["error"] = str(e)
    except subprocess.TimeoutExpired as e:
        partial = ""
        if e.stdout:
            partial += "## STDOUT (partial)\n" + (e.stdout if isinstance(e.stdout, str) else e.stdout.decode(errors='replace')) + "\n"
        if e.stderr:
            partial += "\n## STDERR (partial)\n" + (e.stderr if isinstance(e.stderr, str) else e.stderr.decode(errors='replace')) + "\n"
        output_file.write_text(
            "\n".join(header) + f"\nERROR: timeout after {timeout}s\n\n{partial}",
            encoding="utf-8",
            errors="replace",
        )
        meta["status"] = "timeout"
        meta["error"] = f"timeout after {timeout}s"
    except Exception as e:
        output_file.write_text("\n".join(header) + f"\nERROR: {e}\n", encoding="utf-8")
        meta["status"] = "exception"
        meta["error"] = str(e)

    meta["finished_at"] = now_utc_iso()
    return meta


def summarize_nmap_grepable(text: str) -> list[str]:
    findings = []
    for line in text.splitlines():
        if "/open/" in line:
            # keep concise
            findings.append(line.strip()[:500])
    return findings[:50]


def extract_nuclei_hits(text: str, max_hits: int = 100) -> list[str]:
    hits = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        # nuclei findings usually contain [severity] and template id
        if line.startswith("[") and "]" in line and ("http" in line.lower() or "tcp" in line.lower()):
            hits.append(line[:1000])
    # fallback: keep non-empty lines that look like findings
    if not hits:
        for line in text.splitlines():
            if line.strip().startswith("[") and "info]" not in line.lower():
                hits.append(line.strip()[:1000])
    return hits[:max_hits]
