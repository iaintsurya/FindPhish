"""Tests for the safety of following a shortened link.

None of these tests use the network. The name lookup and the request are
replaced, so the tests check the rules rather than the internet.
"""
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from findphish.core.validation import (address_is_unsafe,  # noqa: E402
                                       is_private_address, resolves_to_private)
from findphish.services import redirect  # noqa: E402
from findphish.services.redirect import resolve  # noqa: E402


class FakeResponse:
    """The little bit of a response that the code looks at."""

    def __init__(self, status=200, location=None):
        self.status = status
        self.headers = {"Location": location} if location else {}

    def release_conn(self):
        pass


@pytest.fixture
def hops(monkeypatch):
    """Take the network out of the redirect following.

    The list is a list of (host, address, status, location) answers, one
    for each hop that is asked for.
    """
    answers = []
    asked = []

    def fake_addresses(host):
        asked.append(("resolve", host))
        return ["203.0.113.10"]

    def fake_request(url, host, address):
        asked.append(("connect", host, address))
        if not answers:
            return FakeResponse(200)
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        status, location = answer
        return FakeResponse(status, location)

    monkeypatch.setattr(redirect, "_safe_addresses", fake_addresses)
    monkeypatch.setattr(redirect, "_request_once", fake_request)
    return answers, asked


# ------------------------------------------------------------- the addresses
@pytest.mark.parametrize("address", [
    "127.0.0.1", "10.0.0.5", "192.168.1.1", "172.16.0.1", "169.254.169.254",
    "0.0.0.0", "224.0.0.1", "::1", "fe80::1", "fc00::1", "::",
])
def test_an_address_that_is_not_public_is_refused(address):
    assert address_is_unsafe(address) is True


@pytest.mark.parametrize("address", ["8.8.8.8", "1.1.1.1", "9.9.9.9",
                                     "2606:4700:4700::1111"])
def test_a_public_address_is_allowed(address):
    assert address_is_unsafe(address) is False


@pytest.mark.parametrize("address", ["203.0.113.10", "198.51.100.5",
                                     "192.0.2.7"])
def test_an_address_that_is_only_for_documentation_is_refused(address):
    """The documentation ranges are not public, so they are not used."""
    assert address_is_unsafe(address) is True


def test_a_local_address_in_a_link_is_refused():
    assert is_private_address('127.0.0.1') is True
    assert is_private_address('[::1]') is True


def test_a_name_that_points_at_a_local_address_is_found(monkeypatch):
    import socket

    class FakeInfo(tuple):
        pass

    monkeypatch.setattr(socket, "getaddrinfo",
                        lambda *a, **k: [(2, 1, 6, '', ('192.168.0.1', 0))])
    assert resolves_to_private('sneaky.example') is True


# ------------------------------------------------------------- the following
def test_a_link_that_is_not_shortened_is_left_alone(hops):
    answers, asked = hops
    result = resolve("https://example.com/login")
    assert result.followed is False
    assert "not shortened" in result.reason
    assert asked == []


def test_a_shortened_link_is_followed(hops):
    answers, asked = hops
    answers.append((301, "https://example.com/landing"))
    result = resolve("https://bit.ly/abc")
    assert result.followed is True
    assert result.final == "https://example.com/landing"
    assert result.hop_count == 1
    assert result.hops == ["example.com"]


def test_a_hop_to_a_local_address_is_refused(hops):
    answers, asked = hops
    answers.append((302, "http://192.168.0.1/admin"))
    result = resolve("https://bit.ly/abc")
    assert result.followed is False
    assert "local network" in result.reason


def test_a_hop_to_a_cloud_metadata_address_is_refused(hops, monkeypatch):
    answers, asked = hops
    answers.append((302, "http://169.254.169.254/latest/meta-data/"))
    result = resolve("https://bit.ly/abc")
    assert result.followed is False
    assert "local network" in result.reason


def test_a_hop_that_is_not_http_is_refused(hops):
    answers, asked = hops
    answers.append((302, "file:///etc/passwd"))
    result = resolve("https://bit.ly/abc")
    assert result.followed is False
    assert "scheme" in result.reason


def test_a_hop_to_a_port_that_is_not_a_web_port_is_refused(hops):
    answers, asked = hops
    answers.append((302, "http://example.com:22/"))
    result = resolve("https://bit.ly/abc")
    assert result.followed is False
    assert "port" in result.reason


def test_the_second_hop_is_checked_as_well(hops):
    answers, asked = hops
    answers.append((302, "https://middle.example/step"))
    answers.append((302, "http://10.0.0.9/secret"))
    result = resolve("https://bit.ly/abc")
    assert result.followed is False
    assert "local network" in result.reason


def test_a_name_that_rebinds_is_refused(monkeypatch):
    """A name that answers with a public and a private address is refused."""

    def fake_addresses(host):
        from findphish.services.redirect import UnsafeDestination
        raise UnsafeDestination("evil.example also points at 10.0.0.1")

    monkeypatch.setattr(redirect, "_safe_addresses", fake_addresses)
    result = resolve("https://bit.ly/abc")
    assert result.followed is False
    assert "10.0.0.1" in result.reason


def test_a_link_that_goes_in_a_circle_is_refused(hops):
    answers, asked = hops
    answers.append((302, "https://bit.ly/abc"))
    result = resolve("https://bit.ly/abc")
    assert result.followed is False
    assert "circle" in result.reason


def test_too_many_hops_is_not_reported_as_followed(hops):
    answers, asked = hops
    for index in range(redirect.MAX_REDIRECTS + 3):
        answers.append((302, f"https://hop{index}.example/step"))
    result = resolve("https://bit.ly/abc")
    assert result.followed is False
    assert "too many times" in result.reason


def test_the_connection_uses_the_address_that_was_checked(hops):
    answers, asked = hops
    answers.append((301, "https://example.com/landing"))
    resolve("https://bit.ly/abc")
    connects = [item for item in asked if item[0] == "connect"]
    assert connects
    for item in connects:
        assert item[2] == "203.0.113.10"


def test_a_password_in_the_link_is_not_carried_along(hops):
    answers, asked = hops
    answers.append((301, "https://example.com/landing"))
    result = resolve("https://user:secret@bit.ly/abc")
    assert "secret" not in result.final
    assert result.final.startswith("https://bit.ly/") or "example.com" in result.final


def test_the_offline_mode_does_not_follow_anything(hops):
    answers, asked = hops
    result = resolve("https://bit.ly/abc", offline=True)
    assert result.followed is False
    assert "offline" in result.reason
    assert asked == []


def test_a_link_that_cannot_be_looked_up_is_reported(monkeypatch):
    monkeypatch.setattr(redirect, "_safe_addresses", lambda host: [])
    result = resolve("https://bit.ly/abc")
    assert result.followed is False
    assert "could not be looked up" in result.reason


def test_the_result_can_be_written_as_json():
    result = redirect.RedirectResult("https://bit.ly/abc", "https://example.com",
                                     True, "went there", hops=["example.com"], hop_count=1)
    payload = result.to_dict()
    assert payload["hops"] == ["example.com"]
    assert payload["hop_count"] == 1
