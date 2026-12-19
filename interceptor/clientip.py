"""Client IP resolution that only trusts X-Forwarded-For from configured proxies."""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def parse_trusted(values: Iterable[str]) -> list[Network]:
    """Parse IPs or CIDR ranges. Raises ValueError on an invalid entry."""
    return [ipaddress.ip_network(v.strip(), strict=False) for v in values if v.strip()]


def _parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(value.strip())
    except ValueError:
        return None


def _is_trusted(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, trusted: list[Network]) -> bool:
    return any(ip in net for net in trusted)


def is_trusted_peer(peer: str, trusted: list[Network]) -> bool:
    ip = _parse_ip(peer)
    return ip is not None and _is_trusted(ip, trusted)


def resolve_client_ip(peer: str, xff: str | None, trusted: list[Network]) -> str:
    """Return the real client address.

    - If the socket peer is not a trusted proxy, X-Forwarded-For is ignored
      (a client could have set it to anything).
    - Otherwise walk the chain from the right and return the first address that
      is not itself a trusted proxy. If every hop is trusted, return the leftmost.
    - Any malformed hop makes the header untrustworthy, so the peer is returned.
    """
    if not xff or not is_trusted_peer(peer, trusted):
        return peer
    hops = [h.strip() for h in xff.split(",") if h.strip()]
    parsed = [_parse_ip(h) for h in hops]
    if not parsed or any(p is None for p in parsed):
        return peer
    for ip in reversed(parsed):
        assert ip is not None
        if not _is_trusted(ip, trusted):
            return str(ip)
    return str(parsed[0])
