"""Checking that a link is something we can and should look at.

This module decides what FindPhish is willing to do with a link before
anything else happens. It keeps the tool from being used as a general
purpose website fetcher: only the schemes we understand are accepted, and
only the hosts that are safe to talk to.
"""
from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

ALLOWED_SCHEMES = ("http", "https")

# Longest link we are willing to look at.
MAX_URL_LENGTH = 2048

# Longest host name we accept.
MAX_HOST_LENGTH = 253


@dataclass(frozen=True)
class ValidationResult:
    """What we thought of a link."""

    valid: bool
    reason: str = ""
    normalised: str = ""
    host: str = ""


SCHEME_PATTERN = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.\-]*):")


def scheme_of(raw: str) -> str:
    """The scheme a link names, or an empty string when it names none."""
    match = SCHEME_PATTERN.match((raw or "").strip())
    return match.group(1).lower() if match else ""


def normalise_url(raw: str) -> str:
    """Give a link a scheme so that the rest of the code can rely on one.

    A link that already names a scheme is left as it is, so that links
    like javascript:alert(1) are rejected for the right reason instead of
    being quietly turned into an https link.
    """
    text = (raw or "").strip()
    if not text:
        return text
    if "://" in text:
        return text
    if text.lower().startswith("//"):
        return "https:" + text
    if scheme_of(text):
        return text
    return "https://" + text


def address_is_unsafe(address) -> bool:
    """True when an address must never be talked to.

    This covers the private networks, the loopback address, the link local
    ranges that hold the cloud metadata service, the reserved ranges and
    the addresses that mean nothing at all.
    """
    try:
        parsed = ipaddress.ip_address(str(address).strip("[]"))
    except ValueError:
        return False
    if (parsed.is_private or parsed.is_loopback or parsed.is_link_local
            or parsed.is_reserved or parsed.is_multicast
            or parsed.is_unspecified):
        return True
    # 169.254.169.254 is the cloud metadata address. It is inside the
    # link local range, but it is worth naming because reaching it can
    # hand over the keys of the machine FindPhish is running on.
    if str(parsed) in ("169.254.169.254", "fd00:ec2::254"):
        return True
    return False


def is_private_address(host: str) -> bool:
    """True when a host points somewhere on the local network.

    This is what stops a link from making FindPhish talk to a router, a
    printer or a service that only exists inside the network.
    """
    if not host:
        return False
    candidate = host.strip("[]")
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        return False
    return address_is_unsafe(address)


def resolves_to_private(host: str) -> bool:
    """True when a host name resolves to a local address.

    A name that looks harmless can still point at 192.168.0.1, so the
    answer is checked as well as the text.
    """
    if not host:
        return False
    if is_private_address(host):
        return True
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError, OSError):
        return False
    for info in infos:
        address = info[4][0]
        if address_is_unsafe(address):
            return True
    return False


def validate_url(raw: str, resolve: bool = False) -> ValidationResult:
    """Decide whether a link is worth looking at, and say why not."""
    text = (raw or "").strip()
    if not text:
        return ValidationResult(False, "the link is empty")
    if len(text) > MAX_URL_LENGTH:
        return ValidationResult(False, f"the link is longer than {MAX_URL_LENGTH} characters")
    if any(character in text for character in ("\n", "\r", "\t", " ")):
        return ValidationResult(False, "the link contains whitespace")

    scheme = scheme_of(text)
    if scheme and scheme not in ALLOWED_SCHEMES:
        return ValidationResult(False,
                                f"only http and https links are supported, not {scheme}")

    candidate = normalise_url(text)
    try:
        parts = urlsplit(candidate)
    except ValueError as error:
        return ValidationResult(False, f"the link could not be parsed: {error}")

    scheme = (parts.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        return ValidationResult(False,
                                f"only http and https links are supported, not {scheme or 'no scheme'}")

    host = (parts.hostname or "").lower()
    if not host:
        return ValidationResult(False, "the link has no host name")
    if len(host) > MAX_HOST_LENGTH:
        return ValidationResult(False, "the host name is too long")
    if is_private_address(host):
        # this comes first, because an address like 127.0.0.1 has no dot in it
        return ValidationResult(False, "the link points at a local address")
    if "." not in host and host != "localhost":
        # a public host name always has a dot in it, so "not-a-url" is not
        # a link that could be checked
        return ValidationResult(False, f"'{host}' is not a host name on the internet")

    if resolve and resolves_to_private(host):
        return ValidationResult(False, "the host name resolves to a local address")

    return ValidationResult(True, "", candidate, host)
