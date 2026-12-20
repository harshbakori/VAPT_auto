from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse


class Scope:
    """Fail-closed target authorization: domain/CIDR allowlists and path exclusions."""

    def __init__(
        self,
        allow_domains: list[str] | None = None,
        allow_cidrs: list[str] | None = None,
        exclude_paths: list[str] | None = None,
    ) -> None:
        self.allow_domains = [d.strip().lower().lstrip(".") for d in (allow_domains or []) if d.strip()]
        self.exclude_paths = [p.strip() for p in (exclude_paths or []) if p.strip()]
        self.networks = []
        for cidr in allow_cidrs or []:
            cidr = cidr.strip()
            if not cidr:
                continue
            self.networks.append(ipaddress.ip_network(cidr, strict=False))

    @property
    def enabled(self) -> bool:
        return bool(self.allow_domains or self.networks or self.exclude_paths)

    def _domain_allowed(self, host: str) -> bool | None:
        if not self.allow_domains:
            return None
        h = host.lower().rstrip(".")
        for d in self.allow_domains:
            if h == d or h.endswith("." + d):
                return True
        return False

    def _ip_allowed(self, host: str) -> bool | None:
        if not self.networks:
            return None
        try:
            ip = ipaddress.ip_address(host)
            if any(ip in net for net in self.networks):
                return True
        except ValueError:
            try:
                infos = socket.getaddrinfo(host, None)
            except Exception:
                return False
            for info in infos:
                ip = ipaddress.ip_address(info[4][0])
                if any(ip in net for net in self.networks):
                    return True
        return False

    def check_target(self, target: dict) -> tuple[bool, str]:
        host = target.get("host", "")
        domain_ok = self._domain_allowed(host)
        ip_ok = self._ip_allowed(host)

        if self.allow_domains and self.networks:
            allowed = bool(domain_ok or ip_ok)
        elif self.allow_domains:
            allowed = bool(domain_ok)
        elif self.networks:
            allowed = bool(ip_ok)
        else:
            allowed = True

        if not allowed:
            return False, f"target host '{host}' is not in the configured allowlist"
        for prefix in self.exclude_paths:
            path = target.get("path", "/") or "/"
            if path.startswith(prefix) or prefix in path:
                return False, f"target path is excluded by scope rule '{prefix}'"
        return True, "target is within configured scope"

    def finding_allowed(self, finding: dict) -> bool:
        """Filter generated findings whose affected URL/asset is out of scope."""
        if not self.enabled:
            return True
        affected = str(finding.get("affected_url", ""))
        if not affected:
            return True
        parsed = urlparse(affected if "://" in affected else "//" + affected)
        host = parsed.hostname or affected.split(":")[0]
        domain_ok = self._domain_allowed(host)
        ip_ok = self._ip_allowed(host)
        if self.allow_domains and self.networks:
            if not (domain_ok or ip_ok):
                return False
        elif self.allow_domains and domain_ok is False:
            return False
        elif self.networks and ip_ok is False:
            return False
        for prefix in self.exclude_paths:
            if parsed.path and (parsed.path.startswith(prefix) or prefix in parsed.path):
                return False
        return True

    def describe(self) -> str:
        parts = []
        if self.allow_domains:
            parts.append("domains: " + ", ".join(self.allow_domains))
        if self.networks:
            parts.append("CIDRs: " + ", ".join(str(n) for n in self.networks))
        if self.exclude_paths:
            parts.append("excluded paths: " + ", ".join(self.exclude_paths))
        return "; ".join(parts) or "none (all authorized targets allowed)"
