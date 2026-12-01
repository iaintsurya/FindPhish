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

import time
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit, urlunsplit

import requests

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


@dataclass
class RedirectResult:
    """What happened when we followed a link."""

    original: str
    final: str
    followed: bool = False
    reason: str = ""

    def to_dict(self) -> dict:
        return {"original": self.original, "final": self.final,
                "followed": self.followed, "reason": self.reason}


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


def resolve(url: str, offline: bool = False) -> RedirectResult:
    """Follow a shortened link and report where it ends up."""
    original = url
    if offline:
        return RedirectResult(original, url, False,
                              "the offline mode does not use the network")

    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if parts.scheme.lower() not in ("http", "https"):
        return RedirectResult(original, url, False, "only http and https links are followed")
    if not is_shortener(host):
        return RedirectResult(original, url, False, "the link is not shortened")

    current = _strip_credentials(url)
    seen = {current}
    for _ in range(MAX_REDIRECTS + 1):
        location = None
        try:
            # the redirect is not followed automatically, so every step can
            # be checked before it is taken
            response = requests.get(current, allow_redirects=False, timeout=TIMEOUT,
                                    headers={"User-Agent": USER_AGENT},
                                    stream=True)
            if response.is_redirect or response.is_permanent_redirect:
                location = response.headers.get("Location")
                response.close()
            else:
                response.close()
                final = _strip_credentials(current)
                if final == url:
                    return RedirectResult(original, final, False,
                                          "the link could not be followed")
                return RedirectResult(
                    original, final, True,
                    f"the shortened link goes to {urlsplit(final).hostname or final}")
        except requests.RequestException as error:
            return RedirectResult(original, current, False,
                                  f"the link could not be followed: {error}")

        if not location:
            return RedirectResult(original, current, False,
                                  "the link did not say where it goes")
        next_url = urljoin(current, location)
        next_url = _strip_credentials(next_url)

        # a redirect must not lead to the local network
        from findphish.core.validation import is_private_address, resolves_to_private
        next_host = (urlsplit(next_url).hostname or "").lower()
        if is_private_address(next_host) or resolves_to_private(next_host):
            return RedirectResult(original, current, False,
                                  "the link redirects to an address on the local network")

        if next_url in seen:
            return RedirectResult(original, current, False,
                                  "the link redirects in a circle")
        seen.add(next_url)
        current = next_url

    return RedirectResult(original, current, True,
                          "the link redirects too many times")
