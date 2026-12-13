"""Canonicalize IOCs without DNS lookups or target connections."""

import re
from ipaddress import IPv4Address, IPv6Address, ip_address
from urllib.parse import urlsplit, urlunsplit

from app.tools.log_parser.iocs import refang

_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_NUMERIC = re.compile(r"(?:[0-9]+|0x[0-9a-f]+)")
_LOCAL_SUFFIXES = {"localhost", "local", "internal", "lan", "localdomain", "home.arpa"}


def _native(ip: IPv4Address | IPv6Address) -> IPv4Address | IPv6Address:
    if isinstance(ip, IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def is_public(ip: str) -> bool:
    """Return whether a canonical IP is eligible for passive public lookups."""
    address = _native(ip_address(ip))
    return address.is_global and not (address.is_multicast or address.is_reserved)


def normalize_ip(value: str) -> str:
    """Refang and validate an IPv4 or IPv6 literal."""
    value = refang(value.strip())
    if "%" in value:
        raise ValueError("Scoped IPv6 addresses are unsupported")
    return str(_native(ip_address(value)))


def _domain(host: str) -> str:
    host = host.encode("idna").decode("ascii").lower().rstrip(".")
    labels = host.split(".")
    if len(host) > 253 or len(labels) < 2 or not all(_LABEL.fullmatch(label) for label in labels):
        raise ValueError("Invalid domain")
    if any(host == suffix or host.endswith(f".{suffix}") for suffix in _LOCAL_SUFFIXES):
        raise ValueError("Internal domain")
    if _NUMERIC.fullmatch(labels[-1]):
        raise ValueError("Ambiguous numeric host")
    return host


def normalize_url(value: str) -> str:
    """Refang a public HTTP(S) URL or domain while rejecting ambiguous authorities."""
    target = refang(value.strip())
    if (
        not target
        or "\\" in target
        or any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in target)
    ):
        raise ValueError("Invalid URL")
    is_domain = "://" not in target
    parts = urlsplit(f"https://{target}" if is_domain else target)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ValueError("Expected an HTTP(S) URL or domain")
    if "@" in parts.netloc or "%" in parts.netloc or parts.netloc.endswith(":"):
        raise ValueError("Invalid URL authority")

    port = parts.port
    if is_domain and (parts.path or "?" in target or "#" in target or port is not None):
        raise ValueError("Expected a domain or an absolute HTTP(S) URL")

    host = parts.hostname.rstrip(".")
    try:
        ip = ip_address(host)
    except ValueError:
        host = _domain(host)
    else:
        if is_domain or not is_public(str(ip)):
            raise ValueError("Internal IP or missing URL scheme")
        host = f"[{ip}]" if isinstance(ip, IPv6Address) else str(ip)

    if is_domain:
        return host
    authority = f"{host}:{port}" if port is not None else host
    return urlunsplit((parts.scheme, authority, parts.path or "/", parts.query, ""))
