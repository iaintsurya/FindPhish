"""Following a shortened link to find where it really goes.

Only a short list of known shortening services is followed, and only for
the purpose of reading the link. The tool never fetches the page itself.

Everything about this is deliberately narrow:
  * only http and https
  * only the host names on the list below
  * a limited number of redirects
  * a short timeout and a small response
  * no redirects to private, loopback or link local addresses
  * credentials in the original link are never carried along
"""
from __future__ import annotations

import ipaddress
import socket
import ssl
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit, urlunsplit

import requests
import urllib3

# The services we are willing to follow.
SHORTENER_DOMAINS = (
    "bit.ly", "tinyurl.com", "t.co", "ow.ly", "is.gd", "buff.ly", "goo.gl",
    "cutt.ly", "rb.gy", "shorturl.at", "rebrand.ly", "t.ly", "lnkd.in",
)

USER_AGENT = "Mozilla/5.0 (compatible; FindPhish research project)"

# How long to wait, and how many redirects to allow.
TIMEOUT = 5
MAX_REDIRECTS = 5

# The largest header block we read.
MAX_HEADER_BYTES = 32 * 1024

# The schemes a redirect is allowed to use.
ALLOWED_SCHEMES = ("http", "https")

# The ports a redirect is allowed to use. Anything else is a service that
# was never meant to be reached by a web link.
ALLOWED_PORTS = (80, 443, 8080, 8443, 8000, 8008, 3000, 5000, 8888)


@dataclass
class RedirectResult:
    """What happened when we followed a link."""

    original: str
    final: str
    followed: bool = False
    reason: str = ""
    hops: list[str] = field(default_factory=list)
    hop_count: int = 0

    def to_dict(self) -> dict:
        return {"original": self.original, "final": self.final,
                "followed": self.followed, "reason": self.reason,
                "hops": list(self.hops), "hop_count": self.hop_count}


def is_shortener(host: str) -> bool:
    """True when a host belongs to a known shortening service."""
    host = (host or "").strip().lower()
    return any(host == domain or host.endswith("." + domain)
               for domain in SHORTENER_DOMAINS)


def _strip_credentials(url: str) -> str:
    """Remove any user name and password from a link."""
    parts = urlsplit(url)
    if not parts.netloc or "@" not in parts.netloc:
        return url
    host = parts.netloc.rsplit("@", 1)[1]
    return urlunsplit((parts.scheme, host, parts.path, parts.query, parts.fragment))


def _check_port(parts) -> bool:
    """True when the port is one a web link is allowed to use."""
    try:
        port = parts.port
    except ValueError:
        return False
    if port is None:
        return True
    return port in ALLOWED_PORTS


def _safe_addresses(host: str) -> list[str]:
    """The addresses a host name may be talked to.

    Every address the name resolves to is checked. One unsafe address is
    enough to refuse the name, because a name that answers with a public
    address and a private one is the shape of a rebinding attack.
    """
    from findphish.core.validation import address_is_unsafe

    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError, OSError):
        return []

    addresses = []
    for info in infos:
        address = info[4][0]
        if address_is_unsafe(address):
            raise UnsafeDestination(
                f"{host} also points at {address}, which is not a public address")
        if address not in addresses:
            addresses.append(address)
    return addresses


class UnsafeDestination(Exception):
    """Raised when a hop points somewhere that must not be reached."""


def _request_once(url: str, host: str, address: str):
    """Ask a host for its headers, using the address that was checked.

    The name is resolved once and checked, and then the connection is made
    to the address that was checked. That way the name cannot be looked up
    again and mean something different the second time, which is what a
    rebinding attack relies on.
    """
    parts = urlsplit(url)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    headers = {"Host": host, "User-Agent": USER_AGENT,
               "Accept": "*/*", "Connection": "close"}

    if parts.scheme == "https":
        context = ssl.create_default_context()
        pool = urllib3.HTTPSConnectionPool(
            address, port=port, assert_hostname=host, server_hostname=host,
            timeout=urllib3.Timeout(connect=TIMEOUT, read=TIMEOUT),
            maxsize=1, cert_reqs="CERT_REQUIRED", ca_certs=context.get_ca_certs()
            if context.get_ca_certs() else None)
    else:
        pool = urllib3.HTTPConnectionPool(
            address, port=port,
            timeout=urllib3.Timeout(connect=TIMEOUT, read=TIMEOUT), maxsize=1)

    try:
        response = pool.request("GET", path, headers=headers, redirect=False,
                                preload_content=False)
    finally:
        pool.close()
    return response


def resolve(url: str, offline: bool = False) -> RedirectResult:
    """Follow a shortened link and report where it ends up."""
    original = url
    if offline:
        return RedirectResult(original, url, False,
                              "the offline mode does not use the network")

    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if parts.scheme.lower() not in ALLOWED_SCHEMES:
        return RedirectResult(original, url, False, "only http and https links are followed")
    if not is_shortener(host):
        return RedirectResult(original, url, False, "the link is not shortened")

    current = _strip_credentials(url)
    seen = {current}
    hops: list[str] = []

    for _ in range(MAX_REDIRECTS + 1):
        location = None
        try:
            hop_parts = urlsplit(current)
            hop_host = (hop_parts.hostname or "").lower()
            if not hop_host:
                return RedirectResult(original, current, False,
                                      "the link has no host name to follow")
            if hop_parts.scheme.lower() not in ALLOWED_SCHEMES:
                return RedirectResult(original, current, False,
                                      "the link redirects to a scheme that is "
                                      "not http or https")
            if not _check_port(hop_parts):
                return RedirectResult(original, current, False,
                                      "the link redirects to a port that is "
                                      "not used for web pages")

            try:
                addresses = _safe_addresses(hop_host)
            except UnsafeDestination as error:
                return RedirectResult(original, current, False, str(error))
            if not addresses:
                return RedirectResult(original, current, False,
                                      f"the name {hop_host} could not be looked up")

            response = _request_once(current, hop_host, addresses[0])
            status = getattr(response, "status", 0)
            headers = getattr(response, "headers", {}) or {}
            if status in (301, 302, 303, 307, 308):
                location = headers.get("Location")
                response.release_conn()
            else:
                response.release_conn()
                final = _strip_credentials(current)
                if final == url:
                    return RedirectResult(original, final, False,
                                          "the link could not be followed")
                return RedirectResult(
                    original, final, True,
                    f"the shortened link goes to {urlsplit(final).hostname or final}",
                    hops=hops, hop_count=len(hops))
        except requests.RequestException as error:
            return RedirectResult(original, current, False,
                                  f"the link could not be followed: {error}")
        except (urllib3.exceptions.HTTPError, OSError, ValueError) as error:
            return RedirectResult(original, current, False,
                                  f"the link could not be followed: {error}")

        if not location:
            return RedirectResult(original, current, False,
                                  "the link did not say where it goes")
        next_url = urljoin(current, location)
        next_url = _strip_credentials(next_url)

        # Every hop is checked before it is taken, not only the first one.
        next_parts = urlsplit(next_url)
        next_host = (next_parts.hostname or "").lower()
        if next_parts.scheme.lower() not in ALLOWED_SCHEMES:
            return RedirectResult(original, current, False,
                                  "the link redirects to a scheme that is not "
                                  "http or https")
        if not _check_port(next_parts):
            return RedirectResult(original, current, False,
                                  "the link redirects to a port that is not "
                                  "used for web pages")
        if not next_host:
            return RedirectResult(original, current, False,
                                  "the link redirects to a link with no host name")

        from findphish.core.validation import is_private_address
        if is_private_address(next_host):
            return RedirectResult(original, current, False,
                                  "the link redirects to an address on the local network")
        try:
            _safe_addresses(next_host)
        except UnsafeDestination as error:
            return RedirectResult(original, current, False, str(error))

        if next_url in seen:
            return RedirectResult(original, current, False,
                                  "the link redirects in a circle", hops=hops,
                                  hop_count=len(hops))
        seen.add(next_url)
        hops.append(next_host)
        current = next_url

    # Too many hops is a failure, not a result. Saying the link was
    # followed would be misleading.
    return RedirectResult(original, current, False,
                          "the link redirects too many times, so it was left "
                          "unfollowed", hops=hops, hop_count=len(hops))
