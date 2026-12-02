"""Taking a link apart so a person can see what is inside it.

A link is usually read as one thing, but it is really several things
stuck together, and an attack hides in the gaps between them:

    https://login.secure.paypaI.com.account-verify.tk/reset?token=abc#step

    scheme        how it will be reached
    user          who it pretends to be
    subdomains    which part is bait
    domain        who actually owns it
    path          what it is asking for
    query         what it wants you to hand over
    fragment      what it shows once you are there

This module works all of that out and says which parts deserve attention.
It never opens anything.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlsplit

from findphish.core.domains import public_suffix, registrable_domain as owned_domain

# Characters that people read as one another. A link that uses a capital
# I where a lower case l belongs is meant to look like a familiar name
# without actually being it.
CONFUSABLES = {
    "l": "i",
    "i": "l",
    "1": "l",
    "0": "o",
    "o": "0",
    "rn": "m",
    "vv": "w",
    "cl": "d",
    "vv": "w",
}

# The schemes that can be shown to a person safely.
KNOWN_SCHEMES = ("http", "https")


@dataclass
class Anatomy:
    """What a link is made of."""

    original: str
    scheme: str = ""
    host_as_written: str = ""
    host: str = ""
    unicode_host: str = ""
    punycode_host: str = ""
    registrable_domain: str = ""
    public_suffix: str = ""
    subdomains: list[str] = field(default_factory=list)
    port: int | None = None
    path: str = ""
    query_parameters: list[tuple[str, str]] = field(default_factory=list)
    fragment: str = ""
    user_info: str | None = None
    is_ip_address: bool = False
    uses_punycode: bool = False
    has_upper_case: bool = False
    confusable_characters: list[str] = field(default_factory=list)
    is_valid: bool = True
    problem: str = ""

    def to_dict(self) -> dict:
        return {
            "original": self.original,
            "scheme": self.scheme,
            "host_as_written": self.host_as_written,
            "host": self.host,
            "unicode_host": self.unicode_host,
            "punycode_host": self.punycode_host,
            "registrable_domain": self.registrable_domain,
            "public_suffix": self.public_suffix,
            "subdomains": list(self.subdomains),
            "port": self.port,
            "path": self.path,
            "query_parameters": [list(item) for item in self.query_parameters],
            "fragment": self.fragment,
            "user_info": self.user_info,
            "is_ip_address": self.is_ip_address,
            "uses_punycode": self.uses_punycode,
            "has_upper_case": self.has_upper_case,
            "confusable_characters": list(self.confusable_characters),
            "is_valid": self.is_valid,
            "problem": self.problem,
        }


def _unicode_and_punycode(host: str) -> tuple[str, str]:
    """The host in both its unicode form and its punycode form."""
    if not host:
        return "", ""
    try:
        unicode_host = host.encode("ascii").decode("idna")
    except (UnicodeError, UnicodeDecodeError):
        # it already holds non ascii characters
        unicode_host = host
    try:
        punycode_host = unicode_host.encode("idna").decode("ascii")
    except (UnicodeError, UnicodeDecodeError):
        punycode_host = host
    return unicode_host, punycode_host


def _confusables(host: str) -> list[str]:
    """The characters in a host that people read as a different letter.

    A capital letter is the interesting case, because a capital I and a
    lower case l look the same on screen while being different letters to
    a computer. A plain lower case l in an ordinary word is not worth
    pointing out, so it is left alone.
    """
    found = []
    for character in host:
        if character in ("I", "O", "S", "B", "Z", "G", "J", "q", "l"):
            # only worth saying when the rest of the name is lower case,
            # because that is what makes the two look the same
            if character.isupper() or character.isdigit():
                found.append(character)
    for pair, letter in (("rn", "m"), ("vv", "w"), ("cl", "d")):
        if pair in host:
            found.append(f"{pair} looks like {letter}")
    return found


def analyse(raw_url: str) -> Anatomy:
    """Take a link apart and say what is inside it."""
    url = (raw_url or "").strip()
    anatomy = Anatomy(original=url)

    if not url:
        anatomy.is_valid = False
        anatomy.problem = "there is no link here"
        return anatomy

    try:
        parts = urlsplit(url)
    except ValueError as error:
        anatomy.is_valid = False
        anatomy.problem = f"the link cannot be read: {error}"
        return anatomy

    anatomy.scheme = (parts.scheme or "").lower()

    # the host as it was written, before it was made lower case
    netloc = parts.netloc or ""
    user_info = None
    if "@" in netloc:
        user_info, netloc = netloc.rsplit("@", 1)
        anatomy.user_info = user_info
    if netloc.startswith("["):
        closing = netloc.find("]")
        host_part = netloc[:closing + 1] if closing != -1 else netloc
        port_part = netloc[closing + 1:] if closing != -1 else ""
    else:
        host_part, _, port_part = netloc.partition(":")
    anatomy.host_as_written = host_part

    try:
        anatomy.port = parts.port
    except ValueError:
        anatomy.port = None
        anatomy.is_valid = False
        anatomy.problem = "the port number is not a number"

    # The host the computer sees is the ascii form, and the host a person
    # reads is the unicode form. They are not always the same, and the
    # difference is worth showing.
    anatomy.unicode_host, anatomy.punycode_host = _unicode_and_punycode(
        host_part.lower())
    anatomy.host = anatomy.punycode_host or host_part.lower()
    anatomy.uses_punycode = "xn--" in anatomy.host

    try:
        anatomy.is_ip_address = ipaddress.ip_address(
            anatomy.host.strip("[]")) is not None
    except ValueError:
        anatomy.is_ip_address = False

    anatomy.registrable_domain = owned_domain(anatomy.host)
    anatomy.public_suffix = public_suffix(anatomy.host)

    if anatomy.registrable_domain and anatomy.host != anatomy.registrable_domain:
        anatomy.subdomains = anatomy.host.split(
            "." + anatomy.registrable_domain)[0].split(".")

    anatomy.path = parts.path
    anatomy.query_parameters = parse_qsl(parts.query, keep_blank_values=True)
    anatomy.fragment = parts.fragment

    anatomy.has_upper_case = any(character.isupper()
                                 for character in anatomy.host_as_written)
    anatomy.confusable_characters = _confusables(anatomy.host_as_written)

    return anatomy


# ------------------------------------------------------- what stands out
@dataclass
class Finding:
    """One thing about the link that is worth knowing."""

    title: str
    detail: str
    severity: str = "info"

    def to_dict(self) -> dict:
        return {"title": self.title, "detail": self.detail,
                "severity": self.severity}


def suspicious_characteristics(anatomy: Anatomy) -> list[Finding]:
    """The things about a link that make people suspicious.

    These are observations about the shape of the link. They are not a
    verdict, and they are not proof of anything on their own.
    """
    findings: list[Finding] = []

    if anatomy.user_info:
        findings.append(Finding(
            "The link has a name before the domain",
            f"The part before the @ is {anatomy.user_info}. A link that says "
            "who it is before saying where it is is trying to make you read "
            "the wrong part.",
            "warning"))

    if anatomy.is_ip_address:
        findings.append(Finding(
            "The link points at a bare address",
            "A real site has a name. A bare address is used when the person "
            "behind it does not want to be found.",
            "warning"))

    if anatomy.uses_punycode:
        findings.append(Finding(
            "The name is written in punycode",
            f"{anatomy.host} is the encoded form of {anatomy.unicode_host}. "
            "This is sometimes used to copy a familiar name.",
            "warning"))

    if anatomy.has_upper_case:
        findings.append(Finding(
            "The name has capital letters in it",
            "Names are not case sensitive, so this makes no difference to "
            "the computer, but it can change what the name looks like on "
            "the screen.",
            "info"))

    if anatomy.confusable_characters:
        findings.append(Finding(
            "The name uses letters that look like other letters",
            "The name contains " + ", ".join(anatomy.confusable_characters)
            + ". A capital I and a lower case l look the same in most fonts, "
              "which is how a familiar name can be copied.",
            "warning"))

    if anatomy.subdomains:
        findings.append(Finding(
            "The real domain is further to the right",
            f"The part that owns this site is {anatomy.registrable_domain}. "
            f"The part before it, {anatomy.subdomains[0]}, is only a label "
            "and can be anything.",
            "info"))

    if anatomy.port and anatomy.port not in (80, 443):
        findings.append(Finding(
            "The link uses an unusual port",
            f"Port {anatomy.port} is not a normal web port.",
            "warning"))

    if anatomy.query_parameters:
        names = ", ".join(name for name, _ in anatomy.query_parameters)
        findings.append(Finding(
            "The link asks for some details",
            f"The link carries {len(anatomy.query_parameters)} parameters: "
            f"{names}.",
            "info"))

    return findings
