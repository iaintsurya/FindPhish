"""Passive DNS: when was this host name first seen on the internet?

A link to a brand new host name is a strong hint. Registration dates only
work for domains that own their address, but campaigns also hide on shared
platforms such as pages.dev and vercel.app, where nobody owns the name and
there is no registration date to find.

Passive DNS fills that gap. It reports the addresses a host name has been
seen at, and when they were first and last observed. An honest site has
been resolving for years. A campaign host name that appeared three days
ago has not.

The data comes from the free Robtex passive DNS service, which needs no
account. Every answer is saved locally, because the service asks callers
to keep their request rate down.

Nothing here ever opens the address that is looked up. It asks about the
name only.
"""
from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import dataclass, field
from typing import Any

import requests

# The free Robtex passive DNS endpoint.
ROBTEX_ENDPOINT = "https://freeapi.robtex.com/pdns/forward/"

USER_AGENT = "Mozilla/5.0 (compatible; FindPhish research project)"

# How long to wait for the service.
TIMEOUT = 8

# How long a saved answer stays useful.
MAX_AGE_SECONDS = 7 * 24 * 60 * 60

# A host name seen for the first time this recently is worth a look.
RECENT_DAYS = 30

# The largest response we are willing to read.
MAX_RESPONSE_BYTES = 2 * 1024 * 1024


@dataclass
class PassiveDnsResult:
    """What passive DNS knows about a host name."""

    host: str
    state: str = "not_checked"
    reason: str = ""
    first_seen: str | None = None
    last_seen: str | None = None
    addresses: list[str] = field(default_factory=list)
    observation_count: int = 0
    age_days: int | None = None
    recently_seen: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "state": self.state,
            "reason": self.reason,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "addresses": self.addresses,
            "observation_count": self.observation_count,
            "age_days": self.age_days,
            "recently_seen": self.recently_seen,
        }


def _cache_path(cache_dir: str) -> str:
    return os.path.join(cache_dir, "passive_dns.json")


_cache_lock = threading.Lock()
# the in-memory copy is kept per cache folder, so that two folders
# used in the same process never see each other's answers
_memory_caches: dict[str, dict[str, dict[str, Any]]] = {}


def load_cache(cache_dir: str) -> dict[str, dict[str, Any]]:
    """Read the saved passive DNS answers."""
    with _cache_lock:
        if cache_dir in _memory_caches:
            return _memory_caches[cache_dir]
    path = _cache_path(cache_dir)
    data: dict[str, dict[str, Any]] = {}
    if os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, json.JSONDecodeError):
            data = {}
    if not isinstance(data, dict):
        data = {}
    with _cache_lock:
        _memory_caches[cache_dir] = data
    return data


def save_cache(cache_dir: str, cache: dict[str, dict[str, Any]]) -> None:
    """Write the answers, so that the file is never left half written."""
    os.makedirs(cache_dir, exist_ok=True)
    path = _cache_path(cache_dir)
    temporary = path + ".tmp"
    with _cache_lock:
        with open(temporary, "w", encoding="utf-8") as handle:
            json.dump(cache, handle)
        os.replace(temporary, path)
        _memory_caches[cache_dir] = cache


def _parse_records(body: str) -> tuple[list[str], int | None, int | None, int]:
    """Pull the addresses and the times out of a passive DNS answer."""
    addresses: list[str] = []
    firsts: list[int] = []
    lasts: list[int] = []
    observations = 0
    for line in body.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, list):
            row = row[0] if row and isinstance(row[0], dict) else {}
        if not isinstance(row, dict):
            continue
        if row.get("rrtype") not in ("A", "AAAA"):
            continue
        address = row.get("rrdata")
        if address and address not in addresses:
            addresses.append(str(address))
        first = row.get("time_first")
        last = row.get("time_last")
        if isinstance(first, (int, float)):
            firsts.append(int(first))
        if isinstance(last, (int, float)):
            lasts.append(int(last))
        count = row.get("count")
        if isinstance(count, (int, float)):
            observations += int(count)
    return (addresses,
            min(firsts) if firsts else None,
            max(lasts) if lasts else None,
            observations)


def fetch(host: str) -> PassiveDnsResult:
    """Ask the passive DNS service about a host name."""
    result = PassiveDnsResult(host=host)
    if not host:
        result.state = "unavailable"
        result.reason = "no host name to look up"
        return result

    try:
        response = requests.get(ROBTEX_ENDPOINT + host, timeout=TIMEOUT,
                                headers={"User-Agent": USER_AGENT},
                                stream=True)
        if response.status_code == 404:
            result.state = "not_found"
            result.reason = "no passive DNS records for this host name"
            return result
        if response.status_code != 200:
            result.state = "unavailable"
            result.reason = f"the passive DNS service answered with {response.status_code}"
            return result
        body = response.raw.read(MAX_RESPONSE_BYTES + 1, decode_content=True)
        if len(body) > MAX_RESPONSE_BYTES:
            result.state = "unavailable"
            result.reason = "the passive DNS answer was too large"
            return result
    except requests.RequestException as error:
        result.state = "unavailable"
        result.reason = f"the passive DNS service could not be reached: {error}"
        return result

    addresses, first, last, observations = _parse_records(body.decode("utf-8", "ignore"))
    if not addresses:
        result.state = "not_found"
        result.reason = "no passive DNS records for this host name"
        return result

    result.state = "found"
    result.addresses = addresses
    result.observation_count = observations
    if first:
        result.first_seen = time.strftime("%Y-%m-%d", time.gmtime(first))
        result.age_days = int((time.time() - first) / 86400)
        result.recently_seen = result.age_days < RECENT_DAYS
    if last:
        result.last_seen = time.strftime("%Y-%m-%d", time.gmtime(last))
    result.reason = (f"first seen {result.age_days} days ago"
                     if result.age_days is not None else "records found")
    return result


def lookup(host: str, cache_dir: str, refresh: bool = False,
           offline: bool = False, cached_only: bool = False) -> PassiveDnsResult:
    """Look a host name up, using the saved answer when there is one.

    The states are deliberately clear:
        found        records exist and the host name may be recent
        not_found    the service answered and knows nothing about the name
        unavailable  the service could not be reached or answered badly
        not_checked  the lookup was not run at all

    With cached_only the saved answer is used and the network is never
    touched, which is what the evaluation needs so that the numbers can be
    repeated exactly.
    """
    if offline:
        return PassiveDnsResult(host=host, state="not_checked",
                                 reason="the offline mode does not use the network")

    cache = load_cache(cache_dir)

    if cached_only:
        entry = cache.get(host)
        if entry is None:
            return PassiveDnsResult(host=host, state="not_checked",
                                     reason="there is no saved answer for this host name")
        return _result_from_entry(host, entry)
    entry = cache.get(host)
    if entry and not refresh:
        stored_at = entry.get("stored_at", 0)
        if (time.time() - stored_at) < MAX_AGE_SECONDS:
            return _result_from_entry(host, entry)

    result = fetch(host)
    if result.state in ("found", "not_found"):
        cache[host] = {"stored_at": time.time(),
                        "state": result.state,
                        "reason": result.reason,
                        "first_seen": result.first_seen,
                        "last_seen": result.last_seen,
                        "addresses": result.addresses,
                        "observation_count": result.observation_count,
                        "age_days": result.age_days,
                        "recently_seen": result.recently_seen}
        save_cache(cache_dir, cache)
    return result


def _result_from_entry(host: str, entry: dict[str, Any]) -> PassiveDnsResult:
    return PassiveDnsResult(
        host=host,
        state=entry.get("state", "unavailable"),
        reason=entry.get("reason", ""),
        first_seen=entry.get("first_seen"),
        last_seen=entry.get("last_seen"),
        addresses=list(entry.get("addresses", [])),
        observation_count=int(entry.get("observation_count", 0) or 0),
        age_days=entry.get("age_days"),
        recently_seen=bool(entry.get("recently_seen", False)),
    )
