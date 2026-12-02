"""The live phishing lists that FindPhish checks a domain against.

Two feeds are used:

    CERT.PL    domains that are serving phishing at this moment
    OpenPhish  the exact addresses that are live right now

They come from different people and barely share a domain, which is why
both are worth having.

The important part is that a feed has four clear states, and they are
never mixed up:

    listed        the domain is on the list
    not_listed    the list was checked and the domain was not on it
    unavailable   the list could not be reached, so nothing was learned
    not_checked   the list was not consulted at all

A feed that could not be reached must never be shown as a clean result.
"""
from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass, field
from typing import Any

import requests

USER_AGENT = "Mozilla/5.0 (compatible; FindPhish research project)"

# How long a downloaded list stays fresh.
MAX_AGE_SECONDS = 6 * 60 * 60

# The largest feed we are willing to download.
MAX_FEED_BYTES = 64 * 1024 * 1024

# How long to wait for a feed.
TIMEOUT = 60


@dataclass(frozen=True)
class Feed:
    """One threat feed."""

    name: str
    url: str
    filename: str
    description: str


FEEDS = (
    Feed("certpl", "https://hole.cert.pl/domains/domains.txt", "certpl.txt",
         "domains serving phishing right now"),
    Feed("openphish", "https://openphish.com/feed.txt", "openphish.txt",
         "the exact addresses that are live"),
)

_cache_lock = threading.Lock()
# the in-memory copy is kept per cache folder and per feed, so that two
# folders used in the same process never see each other's answers
_memory_cache: dict[tuple[str, str], set[str]] = {}


@dataclass
class FeedStatus:
    """What we know about one feed."""

    name: str
    description: str
    state: str = "not_checked"
    reason: str = ""
    entries: int = 0
    age_seconds: float | None = None
    path: str = ""
    last_success: str | None = None

    @property
    def fresh(self) -> bool:
        if self.age_seconds is None:
            return False
        return self.age_seconds < MAX_AGE_SECONDS

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "state": self.state,
            "reason": self.reason,
            "entries": self.entries,
            "age_seconds": self.age_seconds,
            "fresh": self.fresh,
            "path": self.path,
            "last_success": self.last_success,
        }


def feed_path(cache_dir: str, feed: Feed) -> str:
    return os.path.join(cache_dir, feed.filename)


def _read_feed_file(path: str) -> set[str]:
    """Read a downloaded feed into a set of host names."""
    hosts: set[str] = set()
    if not os.path.exists(path):
        return hosts
    with open(path, encoding="utf-8", errors="ignore") as handle:
        for line in handle:
            line = line.strip().lower()
            if not line or line.startswith("#"):
                continue
            if line.startswith("http://") or line.startswith("https://"):
                line = line.split("/")[2].split("?")[0].split("#")[0]
            if line:
                hosts.add(line)
    return hosts


def load_feed(cache_dir: str, feed: Feed, refresh: bool = False) -> tuple[set[str], str]:
    """Load a feed, downloading it when needed.

    The second value says what happened:
        loaded        the list was read
        refreshed     the list was downloaded and read
        unavailable   the list could not be downloaded and there is no copy
        stale         there is a copy but it could not be refreshed
    """
    path = feed_path(cache_dir, feed)
    age = None
    if os.path.exists(path):
        age = time.time() - os.path.getmtime(path)

    if refresh or age is None or age > MAX_AGE_SECONDS:
        outcome = refresh_feed(cache_dir, feed)
        if outcome == "refreshed":
            return load_feed(cache_dir, feed, refresh=False)
        if not os.path.exists(path):
            return set(), "unavailable"
        return load_feed(cache_dir, feed, refresh=False)

    return _read_feed_file(path), "loaded"


def refresh_feed(cache_dir: str, feed: Feed) -> str:
    """Download a feed, keeping the old copy if the download fails.

    With FINDPHISH_FEED_OVERRIDE_DIR set, the feed is read from a local
    file instead of the network. This keeps the command deterministic and
    offline in tests and during development.
    """
    override_dir = os.environ.get("FINDPHISH_FEED_OVERRIDE_DIR")
    os.makedirs(cache_dir, exist_ok=True)
    path = feed_path(cache_dir, feed)
    temporary = path + ".tmp"

    def _load_from_override() -> str:
        """Copy a local fixture into place instead of downloading."""
        if not override_dir:
            return "failed"
        source = os.path.join(override_dir, feed.filename)
        if not os.path.exists(source):
            return "failed"
        with open(source, "rb") as source_handle:
            with open(temporary, "wb") as handle:
                handle.write(source_handle.read())
        os.replace(temporary, path)
        with _cache_lock:
            _memory_cache.pop((os.path.abspath(cache_dir), feed.name), None)
        return "refreshed"

    try:
        if override_dir:
            return _load_from_override()
        response = requests.get(feed.url, timeout=TIMEOUT,
                                headers={"User-Agent": USER_AGENT}, stream=True)
        response.raise_for_status()
        total = 0
        with open(temporary, "wb") as handle:
            for chunk in response.iter_content(chunk_size=65536):
                if not chunk:
                    continue
                total += len(chunk)
                if total > MAX_FEED_BYTES:
                    raise ValueError("the feed is larger than expected")
                handle.write(chunk)
        if total == 0:
            raise ValueError("the feed came back empty")
    except (requests.RequestException, ValueError, OSError):
        # the old copy stays where it is, it is better than nothing
        if os.path.exists(temporary):
            try:
                os.remove(temporary)
            except OSError:
                pass
        return "failed"

    # the file is only moved into place once it is complete
    os.replace(temporary, path)
    with _cache_lock:
        _memory_cache.pop((os.path.abspath(cache_dir), feed.name), None)
    return "refreshed"


def known_domains(cache_dir: str, feed: Feed) -> set[str]:
    """The host names on a feed, kept in memory once it has been read."""
    key = (os.path.abspath(cache_dir), feed.name)
    with _cache_lock:
        cached = _memory_cache.get(key)
    if cached is not None:
        return cached
    hosts, _ = load_feed(cache_dir, feed)
    with _cache_lock:
        _memory_cache[key] = hosts
    return hosts


def feed_status(cache_dir: str, feed: Feed) -> FeedStatus:
    """Describe a feed without downloading anything."""
    status = FeedStatus(name=feed.name, description=feed.description,
                        path=feed_path(cache_dir, feed))
    path = status.path
    if not os.path.exists(path):
        status.state = "unavailable"
        status.reason = "the feed has never been downloaded"
        return status

    status.age_seconds = time.time() - os.path.getmtime(path)
    status.entries = len(_read_feed_file(path))
    status.state = "ready" if status.fresh else "stale"
    status.reason = ("the feed is up to date" if status.fresh
                     else "the feed is older than six hours")
    status.last_success = time.strftime("%Y-%m-%d %H:%M:%S",
                                         time.localtime(os.path.getmtime(path)))
    return status


@dataclass
class LookupResult:
    """The answer from the live lists."""

    state: str = "not_checked"
    reason: str = ""
    feeds: dict[str, str] = field(default_factory=dict)

    @property
    def listed(self) -> bool:
        return self.state == "listed"

    def to_dict(self) -> dict[str, Any]:
        return {"state": self.state, "reason": self.reason,
                "feeds": dict(self.feeds)}


def check_domain(domain: str, cache_dir: str, refresh: bool = False,
                 offline: bool = False) -> LookupResult:
    """Check a domain against the live lists."""
    result = LookupResult()
    if offline:
        result.state = "not_checked"
        result.reason = "the offline mode does not use the network"
        return result

    domain = (domain or "").strip().lower()
    if not domain:
        result.state = "not_checked"
        result.reason = "no domain to check"
        return result

    usable = 0
    for feed in FEEDS:
        try:
            hosts = known_domains(cache_dir, feed)
        except Exception:
            result.feeds[feed.name] = "unavailable"
            continue
        if not hosts:
            result.feeds[feed.name] = "unavailable"
            continue
        usable += 1
        # The host is covered when the host itself is on the list, or when
        # the domain that owns it is on the list. A host that only ends
        # with the same letters is not covered, so badexample.com is not
        # caught by example.com and sub.example.com is.
        from findphish.core.domains import host_matches_listed

        hit = host_matches_listed(domain, hosts)
        result.feeds[feed.name] = "listed" if hit else "not_listed"
        if hit:
            result.state = "listed"
            result.reason = f"{hit} is on the {feed.name} list"
            return result

    if usable == 0:
        result.state = "unavailable"
        result.reason = "the live lists could not be read"
    else:
        result.state = "not_listed"
        result.reason = "not on any live phishing list"
    return result


def cache_summary(cache_dir: str) -> dict[str, Any]:
    """A short description of every feed, for the doctor command."""
    return {feed.name: feed_status(cache_dir, feed).to_dict() for feed in FEEDS}
