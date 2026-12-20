from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any


def load_plugins(plugins_dir: Path) -> list[tuple[str, Any]]:
    """Load `run(ctx)` callables from plugins/*.py. Files starting with '_' are ignored."""
    loaded = []
    if not plugins_dir.exists():
        return loaded
    for path in sorted(plugins_dir.glob("*.py")):
        if path.name.startswith("_"):
            continue
        try:
            spec = importlib.util.spec_from_file_location(f"vapt_plugin_{path.stem}", path)
            if spec is None or spec.loader is None:
                continue
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            fn = getattr(module, "run", None)
            if callable(fn):
                loaded.append((path.stem, fn))
        except Exception:
            # Plugin load errors are surfaced by run_plugins via ctx if desired; skip broken plugins silently here.
            continue
    return loaded


def run_plugins(plugins: list[tuple[str, Any]], ctx: dict) -> dict:
    results: dict = {}
    for name, fn in plugins:
        key = f"plugin_{name}"
        try:
            out = fn(ctx) or {}
            if not isinstance(out, dict):
                out = {"checks": [{"name": name, "status": "invalid output", "reason": "plugin must return a dict"}]}
            out.setdefault("checks", [])
            out.setdefault("findings", [])
            out.setdefault("evidence", {})
            results[key] = out
        except Exception as e:
            results[key] = {"checks": [{"name": name, "status": "error", "reason": str(e)}], "findings": [], "evidence": {}}
    return results
