"""Clients and paths that automatic actions must never touch (FR-7)."""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


class Allowlist:
    """IP and CIDR entries plus path prefixes.

    Path entries are a bypass risk if matched carelessly (`/health/../admin`), so a path
    only matches when it is plain: no `..`, no `//`, no backslash, no percent-escapes.
    Allowlisted traffic is still inspected and recorded; it is just never blocked.
    """

    def __init__(self, networks: Iterable[Network] = (), path_prefixes: Iterable[str] = ()):
        self._networks = list(networks)
        self._prefixes = tuple(p.rstrip("/") for p in path_prefixes if p.strip("/"))

    def ip_allowed(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in net for net in self._networks)

    def path_allowed(self, raw_path: str) -> bool:
        if not self._prefixes:
            return False
        if "%" in raw_path or ".." in raw_path or "//" in raw_path or "\\" in raw_path:
            return False
        return any(raw_path == p or raw_path.startswith(p + "/") for p in self._prefixes)

    def allows(self, ip: str, raw_path: str) -> bool:
        return self.ip_allowed(ip) or self.path_allowed(raw_path)
