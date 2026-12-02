"""Working out which part of a host name is the domain.

A host name has three parts that matter:

    login.secure.example.co.uk
    |    |    |        |
    |    |    |        the public suffix, which everybody shares
    |    |    the registered domain, which one person owns
    |    the subdomain, which the owner can make up
    the left most label, which is often the bait

The registered domain is the part that can be put on a block list. It has
to be worked out with the real public suffix list, because guessing with
the last two labels is wrong in ways that matter:

    badexample.com   is not example.com
    example.com      is
    sub.example.com  belongs to example.com

A block list that mixes those up either misses real attacks or condemns
every site on a shared platform.

The public suffix list comes from the tldextract package, which ships a
copy of the list inside it. That means this works with no network at all,
which matters because it is used while answering a question about a link.
"""
from __future__ import annotations

import functools

try:
    import tldextract
except ImportError:  # pragma: no cover - only when the extra is missing
    tldextract = None


# The two level suffixes that are used when the package is not installed.
# It is not a full list, but it is better than taking the last two labels.
TWO_LEVEL_SUFFIXES = (
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "sch.uk",
    "gov.in", "co.in", "net.in", "org.in", "ac.in",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.nz", "net.nz", "org.nz", "govt.nz",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "com.br", "net.br", "org.br", "gov.br",
    "co.za", "org.za", "net.za",
    "com.sg", "net.sg", "org.sg", "edu.sg", "gov.sg",
    "com.mx", "com.ar", "com.co", "com.tr", "com.cn", "com.hk", "com.tw",
    "co.in", "co.il", "co.kr", "co.id", "co.th", "com.my", "com.ph",
    "com.vn", "com.pk", "com.sa", "com.eg", "com.ng", "com.pl",
)


@functools.lru_cache(maxsize=1)
def _extractor():
    """The public suffix extractor, with the list that ships in the package."""
    if tldextract is None:
        return None
    # suffix_list_urls=() means the list inside the package is used and
    # nothing is downloaded, so this works with no network.
    return tldextract.TLDExtract(suffix_list_urls=())


def public_suffix(host: str) -> str:
    """The part of a host name that everybody shares, such as co.uk."""
    host = (host or "").strip().lower().rstrip(".")
    if not host:
        return ""
    extractor = _extractor()
    if extractor is not None:
        try:
            return extractor(host).suffix or ""
        except Exception:
            pass
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in TWO_LEVEL_SUFFIXES:
        return ".".join(parts[-2:])
    return parts[-1] if len(parts) > 1 else ""


def registrable_domain(host: str) -> str:
    """The domain that one person owns, such as example.co.uk.

    An empty string comes back when the host name is not a real domain,
    for example when it is an address like 192.168.0.1.
    """
    host = (host or "").strip().lower().rstrip(".")
    if not host or "." not in host:
        return ""

    # An address is not a domain
    import ipaddress
    try:
        ipaddress.ip_address(host.strip("[]"))
        return ""
    except ValueError:
        pass

    extractor = _extractor()
    if extractor is not None:
        try:
            parts = extractor(host)
            # The newer name for this is top_domain_under_public_suffix.
            name = getattr(parts, "top_domain_under_public_suffix", None)
            if name is None:
                name = parts.registered_domain
            if name:
                return name
        except Exception:
            pass

    suffix = public_suffix(host)
    if not suffix:
        # A name under a suffix that the list does not know, such as one
        # of the reserved names. The last two labels are the best guess
        # that can be made.
        labels = host.split(".")
        if len(labels) < 2:
            return ""
        return ".".join(labels[-2:])
    labels = host.split(".")
    if labels[-1] != suffix:
        return ""
    if len(labels) < 2:
        return ""
    if "." in suffix:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def host_matches_listed(host: str, listed: set[str]) -> str | None:
    """The entry in a block list that covers this host, if there is one.

    A host is covered when the host itself is on the list, or when the
    domain that owns it is on the list. A host that merely ends with the
    same letters is not covered.

        badexample.com  is not covered by example.com
        sub.example.com is covered by example.com
    """
    host = (host or "").strip().lower().rstrip(".")
    if not host or not listed:
        return None
    if host in listed:
        return host
    domain = registrable_domain(host)
    if domain and domain != host and domain in listed:
        return domain
    return None
