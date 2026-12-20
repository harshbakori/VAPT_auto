from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import Any

from .utils import now_utc_iso


def _mask(value: str, keep: int = 4) -> str:
    if not value:
        return ""
    if len(value) <= keep * 2:
        return "***"
    return f"{value[:keep]}***{value[-keep:]}"


def _parse_netscape_cookie_file(path: Path) -> str:
    """Parse a Netscape/Mozilla cookie jar into a `name=value; ...` string."""
    cookies = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") and not line.startswith("#HttpOnly_"):
            continue
        parts = line.split("\t")
        if len(parts) < 7:
            continue
        name, value = parts[5], parts[6]
        if name and value:
            cookies.append(f"{name}={value}")
    return "; ".join(cookies)


def _parse_auth_file(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    if not isinstance(data, dict):
        raise ValueError("auth file must be a JSON object")
    return data


def _cookie_pairs(cookie_string: str) -> dict[str, str]:
    pairs = {}
    for part in cookie_string.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            pairs[k.strip()] = v.strip()
    return pairs


def _perform_login(url: str, data: str, timeout: int) -> dict:
    """Perform a basic form login and harvest Set-Cookie values."""
    cmd = [
        "curl", "-sS", "-k", "-i", "--max-time", str(timeout),
        "-X", "POST", "--data", data, url,
    ]
    out: dict[str, Any] = {
        "login_url": url,
        "login_data_masked": _mask(data, 2),
        "status": None,
        "cookies": [],
        "cookie_string": "",
        "error": None,
        "performed_at": now_utc_iso(),
    }
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 5)
        raw = proc.stdout or ""
        if proc.stderr:
            out["error"] = proc.stderr.strip()[:1000]
        header_block = raw.split("\r\n\r\n", 1)[0]
        if "\n\n" in header_block or header_block == raw:
            header_block = raw.split("\n\n", 1)[0]
        for line in header_block.splitlines():
            if line.lower().startswith("http/"):
                bits = line.split()
                if len(bits) >= 2 and bits[1].isdigit():
                    out["status"] = int(bits[1])
            elif line.lower().startswith("set-cookie:"):
                pair = line.split(":", 1)[1].strip().split(";", 1)[0].strip()
                if "=" in pair:
                    name, value = pair.split("=", 1)
                    out["cookies"].append(f"{name.strip()}={_mask(value.strip(), 2)}")
                    out.setdefault("_raw_pairs", {})[name.strip()] = value.strip()
        out["cookie_string"] = "; ".join(
            f"{k}={v}" for k, v in out.pop("_raw_pairs", {}).items()
        )
    except subprocess.TimeoutExpired:
        out["error"] = f"login timeout after {timeout}s"
    except Exception as e:
        out["error"] = str(e)
    return out


class AuthContext:
    """
    Holds authenticated scan context (cookies + custom headers) and exposes
    helper methods to inject it into curl/nmap-family tools and HTTP probes.
    """

    def __init__(
        self,
        cookie: str = "",
        headers: list[str] | None = None,
        token: str = "",
        cookie_file: str = "",
        auth_file: str = "",
        login_url: str = "",
        login_data: str = "",
        timeout: int = 30,
    ) -> None:
        self.custom_headers: dict[str, str] = {}
        self.login_info: dict | None = None
        self.sources: list[str] = []

        cookie_from_file = ""
        if cookie_file:
            p = Path(cookie_file).expanduser()
            if not p.exists():
                raise ValueError(f"cookie file not found: {cookie_file}")
            cookie_from_file = _parse_netscape_cookie_file(p)
            if cookie_from_file:
                self.sources.append(f"cookie_file:{cookie_file}")

        if auth_file:
            p = Path(auth_file).expanduser()
            if not p.exists():
                raise ValueError(f"auth file not found: {auth_file}")
            cfg = _parse_auth_file(p)
            if cfg.get("cookie"):
                cookie_from_file = str(cfg["cookie"])
                self.sources.append(f"auth_file:{auth_file}:cookie")
            for k, v in (cfg.get("headers") or {}).items():
                self.custom_headers[str(k)] = str(v)
                self.sources.append(f"auth_file:{auth_file}:header:{k}")
            if cfg.get("token"):
                self.custom_headers["Authorization"] = f"Bearer {cfg['token']}"
                self.sources.append(f"auth_file:{auth_file}:token")

        if login_url:
            if not login_data:
                raise ValueError("--login-data is required when --login-url is used")
            self.login_info = _perform_login(login_url, login_data, timeout)
            if self.login_info.get("cookie_string"):
                cookie_from_file = self.login_info["cookie_string"]
                self.sources.append("form_login")
            else:
                self.sources.append("form_login_no_cookies")

        # Precedence: explicit --cookie overrides file/login cookies
        self.cookie_string = cookie.strip() or cookie_from_file
        if cookie.strip():
            self.sources.append("cli_cookie")
        if self.cookie_string:
            self.custom_headers["Cookie"] = self.cookie_string

        for raw in headers or []:
            if ":" not in raw:
                raise ValueError(f"Invalid --header value (expected 'Name: value'): {raw}")
            k, v = raw.split(":", 1)
            self.custom_headers[k.strip()] = v.strip()
            self.sources.append(f"cli_header:{k.strip()}")

        if token:
            self.custom_headers["Authorization"] = f"Bearer {token}"
            self.sources.append("cli_token")

    @property
    def enabled(self) -> bool:
        return bool(self.cookie_string or self.custom_headers)

    def headers(self) -> dict[str, str]:
        return dict(self.custom_headers)

    def header_strings(self) -> list[str]:
        return [f"{k}: {v}" for k, v in self.custom_headers.items()]

    def curl_args(self) -> list[str]:
        args: list[str] = []
        if self.cookie_string:
            args += ["-b", self.cookie_string]
        for k, v in self.custom_headers.items():
            if k.lower() != "cookie":
                args += ["-H", f"{k}: {v}"]
        return args

    def masked(self) -> dict:
        masked_headers = {}
        for k, v in self.custom_headers.items():
            if k.lower() in ("cookie", "authorization", "x-csrf-token", "x-api-key"):
                masked_headers[k] = _mask(v)
            else:
                masked_headers[k] = v
        return {
            "enabled": self.enabled,
            "sources": self.sources,
            "cookie_string": _mask(self.cookie_string),
            "headers": masked_headers,
            "login": self.login_info,
        }

    def preflight(self, url: str, timeout: int = 30) -> dict:
        """Quick authenticated request to confirm the session looks usable."""
        from .utils import http_request

        resp = http_request(url, headers=self.headers(), timeout=min(timeout, 30))
        body = resp.get("body", "").lower()
        indicators = ["login", "sign in", "signin", "log in", "session expired", "unauthorized", "403 forbidden"]
        login_page = any(ind in body[:3000] for ind in indicators)
        return {
            "checked_at": now_utc_iso(),
            "status": resp.get("status"),
            "error": resp.get("error"),
            "looks_like_login_page": login_page,
            "body_length": len(resp.get("body", "")),
            "assessment": (
                "auth likely invalid or redirected to login" if login_page
                else ("no HTTP response" if resp.get("status") is None else "authenticated context accepted (manual confirmation required)")
            ),
        }


def auth_from_args(args: Any) -> AuthContext:
    return AuthContext(
        cookie=getattr(args, "cookie", "") or "",
        headers=getattr(args, "header", None),
        token=getattr(args, "token", "") or "",
        cookie_file=getattr(args, "cookie_file", "") or "",
        auth_file=getattr(args, "auth_file", "") or "",
        login_url=getattr(args, "login_url", "") or "",
        login_data=getattr(args, "login_data", "") or "",
        timeout=getattr(args, "timeout", 30),
    )
