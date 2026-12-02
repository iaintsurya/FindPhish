"""Tests for the live phishing lists.

These tests never use the network and never depend on a domain still
being on a public list. They write their own small lists into a cache
folder, so they give the same answer every time.
"""
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from findphish.core.domains import host_matches_listed, public_suffix, registrable_domain  # noqa: E402
from findphish.services import live_intelligence  # noqa: E402
from findphish.services.live_intelligence import FEEDS, check_domain, feed_status  # noqa: E402

CERTPL = FEEDS[0]
OPENPHISH = FEEDS[1]


@pytest.fixture
def cache_dir(tmp_path):
    """A cache folder with a small list of our own in it."""
    folder = str(tmp_path / "cache")
    os.makedirs(folder, exist_ok=True)
    with open(os.path.join(folder, CERTPL.filename), "w", encoding="utf-8") as handle:
        handle.write("# our own little list\n")
        handle.write("0-ilxrc-w285.p9bckp.sbs\n")
        handle.write("example.com\n")
        handle.write("badexample.com\n")
        handle.write("https://yutiyaut.blogspot.com/\n")
    with open(os.path.join(folder, OPENPHISH.filename), "w", encoding="utf-8") as handle:
        handle.write("http://phish.example/\n")
    live_intelligence._memory_cache.clear()
    yield folder
    live_intelligence._memory_cache.clear()


@pytest.fixture
def no_downloads(monkeypatch):
    """Stop the lists from being downloaded.

    A test must never depend on the internet, or on a domain still being
    on a public list.
    """
    monkeypatch.setattr(live_intelligence, "refresh_feed",
                        lambda cache_dir, feed: "unavailable")
    live_intelligence._memory_cache.clear()


# ------------------------------------------------------------ the domain rules
def test_a_host_that_only_looks_like_a_listed_one_is_not_covered():
    listed = {"example.com"}
    assert host_matches_listed("badexample.com", listed) is None
    assert host_matches_listed("notexample.com", listed) is None
    assert host_matches_listed("example.com.evil.net", listed) is None


def test_the_domain_that_owns_a_host_does_cover_it():
    listed = {"example.com"}
    assert host_matches_listed("example.com", listed) == "example.com"
    assert host_matches_listed("sub.example.com", listed) == "example.com"
    assert host_matches_listed("deep.sub.example.com", listed) == "example.com"


def test_the_public_suffix_is_worked_out_correctly():
    assert public_suffix("www.example.co.uk") == "co.uk"
    assert public_suffix("example.com") == "com"
    # pages.dev is a private suffix: every subdomain belongs to a
    # different person, so the suffix is pages.dev itself.
    assert public_suffix("example.pages.dev") == "pages.dev"
    assert public_suffix("foo.pages.dev") == "pages.dev"


def test_the_domain_that_is_owned_is_worked_out_correctly():
    assert registrable_domain("badexample.com") == "badexample.com"
    assert registrable_domain("sub.example.com") == "example.com"
    assert registrable_domain("www.example.co.uk") == "example.co.uk"
    assert registrable_domain("192.168.0.1") == ""
    # shared hosting platforms: every subdomain is its own domain
    assert registrable_domain("example.pages.dev") == "example.pages.dev"
    assert registrable_domain("foo.pages.dev") == "foo.pages.dev"


# --------------------------------------------------------------- the checking
def test_a_domain_on_the_list_is_found(cache_dir):
    result = check_domain("0-ilxrc-w285.p9bckp.sbs", cache_dir)
    assert result.listed is True
    assert result.state == "listed"


def test_a_subdomain_of_a_listed_domain_is_found(cache_dir):
    result = check_domain("login.example.com", cache_dir)
    assert result.listed is True
    assert "example.com" in result.reason


def test_a_deep_subdomain_of_a_listed_domain_is_found(cache_dir):
    result = check_domain("a.b.c.example.com", cache_dir)
    assert result.listed is True


def test_an_ordinary_site_is_not_flagged(cache_dir):
    result = check_domain("github.com", cache_dir)
    assert result.listed is False
    assert result.state == "not_listed"


def test_a_site_that_only_looks_like_a_listed_one_is_not_flagged(cache_dir):
    """example.com is on the list, but notexample.com is a different site."""
    result = check_domain("notexample.com", cache_dir)
    assert result.listed is False


def test_the_offline_mode_says_the_lists_were_not_used(cache_dir):
    result = check_domain("github.com", cache_dir, offline=True)
    assert result.state == "not_checked"
    assert result.listed is False


def test_a_list_that_cannot_be_reached_is_not_a_clean_result(tmp_path,
                                                              no_downloads):
    """An empty cache folder means the lists could not be read."""
    empty = str(tmp_path / "empty")
    os.makedirs(empty, exist_ok=True)
    live_intelligence._memory_cache.clear()
    result = check_domain("github.com", empty)
    assert result.listed is False
    assert result.state == "unavailable"
    live_intelligence._memory_cache.clear()


def test_each_list_is_reported_separately(cache_dir):
    result = check_domain("github.com", cache_dir)
    assert set(result.feeds) == {"certpl", "openphish"}
    for state in result.feeds.values():
        assert state in ("listed", "not_listed", "unavailable")


# -------------------------------------------------------------- the feed files
def test_the_status_says_when_a_list_is_missing(tmp_path):
    empty = str(tmp_path / "empty")
    os.makedirs(empty, exist_ok=True)
    status = feed_status(empty, CERTPL)
    assert status.state == "unavailable"
    assert "never been downloaded" in status.reason


def test_the_status_of_a_list_that_is_there(cache_dir):
    status = feed_status(cache_dir, CERTPL)
    assert status.state == "ready"
    assert status.fresh is True
    assert status.entries > 0
    assert status.last_success is not None


def test_a_list_that_has_never_been_downloaded_is_not_called_ready(tmp_path):
    empty = str(tmp_path / "empty")
    os.makedirs(empty, exist_ok=True)
    status = feed_status(empty, OPENPHISH)
    assert status.state == "unavailable"


def test_a_damaged_list_file_does_not_crash_the_check(cache_dir):
    with open(os.path.join(cache_dir, CERTPL.filename), "w", encoding="utf-8") as handle:
        handle.write("\x00\x01not really a list\n")
    live_intelligence._memory_cache.clear()
    result = check_domain("github.com", cache_dir)
    assert result.listed is False


def test_two_cache_folders_do_not_see_each_other(cache_dir, tmp_path,
                                                  no_downloads):
    other = str(tmp_path / "other")
    os.makedirs(other, exist_ok=True)
    live_intelligence._memory_cache.clear()
    check_domain("0-ilxrc-w285.p9bckp.sbs", cache_dir)
    result = check_domain("0-ilxrc-w285.p9bckp.sbs", other)
    assert result.listed is False
    live_intelligence._memory_cache.clear()
