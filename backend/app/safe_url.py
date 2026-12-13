from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse

# Hosts we will fetch skill content from (exact host or suffix match).
ALLOWED_HOSTS = frozenset(
    {
        "github.com",
        "www.github.com",
        "raw.githubusercontent.com",
        "gist.githubusercontent.com",
        "objects.githubusercontent.com",
    }
)

BLOCKED_HOSTS = frozenset(
    {
        "metadata.google.internal",
        "metadata.google.com",
        "kubernetes.default",
        "kubernetes.default.svc",
    }
)

MAX_RESPONSE_BYTES = 5 * 1024 * 1024
MAX_REDIRECTS = 3


class UnsafeUrlError(ValueError):
    pass


def _host_allowed(host: str) -> bool:
    host = (host or "").strip(".").lower()
    if not host or host in BLOCKED_HOSTS:
        return False
    if host in ALLOWED_HOSTS:
        return True
    # Allow githubusercontent CDN subdomains
    if host.endswith(".githubusercontent.com"):
        return True
    return False


def _ip_is_blocked(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
        or (ip.version == 4 and ip in ipaddress.ip_network("169.254.0.0/16"))
        or (ip.version == 6 and ip in ipaddress.ip_network("fc00::/7"))
    )


def assert_public_host(host: str) -> None:
    host = (host or "").strip(".").lower()
    if not host:
        raise UnsafeUrlError("missing host")
    if host in BLOCKED_HOSTS:
        raise UnsafeUrlError("blocked host")
    # Literal IP in host
    try:
        ip = ipaddress.ip_address(host)
        if _ip_is_blocked(ip):
            raise UnsafeUrlError("blocked address")
        return
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise UnsafeUrlError(f"DNS failed: {exc}") from exc
    if not infos:
        raise UnsafeUrlError("DNS returned no addresses")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if _ip_is_blocked(ip):
            raise UnsafeUrlError("host resolves to a private or reserved address")


def validate_fetch_url(url: str) -> str:
    """Return a normalized https URL safe to fetch, or raise UnsafeUrlError."""
    url = (url or "").strip()
    if not url or len(url) > 2000:
        raise UnsafeUrlError("invalid url")
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise UnsafeUrlError("only https URLs are allowed")
    if parsed.username or parsed.password:
        raise UnsafeUrlError("URLs with credentials are not allowed")
    host = parsed.hostname
    if not host:
        raise UnsafeUrlError("missing host")
    if not _host_allowed(host):
        raise UnsafeUrlError(
            "URL host not allowed — use a GitHub skill URL "
            "(github.com / raw.githubusercontent.com)"
        )
    assert_public_host(host)
    # Rebuild without fragment
    path = parsed.path or "/"
    query = f"?{parsed.query}" if parsed.query else ""
    return f"https://{host}{path}{query}"
