"""Tests for taking a link apart and for looking at a message."""
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from findphish.core.anatomy import analyse, suspicious_characteristics  # noqa: E402
from findphish.core.config import build_settings  # noqa: E402
from findphish.core.inspection import inspect, verdict_note  # noqa: E402
from findphish.core.inference import Scanner  # noqa: E402
from findphish.core.message import analyse_message, find_links, language_signals  # noqa: E402


# ------------------------------------------------------------- the anatomy
def test_a_link_is_taken_apart():
    anatomy = analyse("https://user:pw@example.com:8443/a/b?x=1&y=2#top")
    assert anatomy.scheme == "https"
    assert anatomy.host == "example.com"
    assert anatomy.port == 8443
    assert anatomy.path == "/a/b"
    assert anatomy.query_parameters == [("x", "1"), ("y", "2")]
    assert anatomy.fragment == "top"
    assert anatomy.user_info == "user:pw"


def test_the_domain_that_owns_the_site_is_found():
    anatomy = analyse("https://login.secure.example.com/x")
    assert anatomy.registrable_domain == "example.com"
    assert anatomy.subdomains == ["login", "secure"]


def test_a_capital_i_is_not_mistaken_for_a_lower_case_l():
    """The two look the same on screen, so the tool has to notice."""
    anatomy = analyse("https://paypaI.com/login")
    # what was written, what the computer sees, and the fact that they
    # are not the same name as paypal.com
    assert anatomy.host_as_written == "paypaI.com"
    assert anatomy.host == "paypai.com"
    assert anatomy.host != "paypal.com"
    assert anatomy.has_upper_case is True
    assert anatomy.confusable_characters


def test_a_lookalike_in_a_subdomain_is_not_the_brand():
    """paypal.com.attacker.example is not paypal.com."""
    anatomy = analyse("https://paypal.com.attacker.example/login")
    assert anatomy.registrable_domain == "attacker.example"
    # the brand is only a label in front of somebody else's domain
    assert anatomy.subdomains == ["paypal", "com"]


def test_a_two_level_suffix_is_handled():
    anatomy = analyse("https://shop.example.co.uk/x")
    assert anatomy.registrable_domain == "example.co.uk"


def test_an_address_is_recognised():
    anatomy = analyse("http://192.168.0.1/x")
    assert anatomy.is_ip_address is True


def test_an_international_name_is_shown_in_both_forms():
    anatomy = analyse("https://exämple.de/x")
    assert anatomy.host == "xn--exmple-cua.de"
    assert anatomy.uses_punycode is True
    assert "exämple" in anatomy.unicode_host


def test_a_link_with_nothing_in_it_is_reported():
    anatomy = analyse("")
    assert anatomy.is_valid is False


# ------------------------------------------------------ what stands out
def test_a_name_before_the_at_sign_is_pointed_out():
    anatomy = analyse("https://paypal.com@evil.example/x")
    findings = suspicious_characteristics(anatomy)
    assert any("before the domain" in finding.title for finding in findings)


def test_a_bare_address_is_pointed_out():
    findings = suspicious_characteristics(analyse("http://203.0.113.9/x"))
    assert any("bare address" in finding.title for finding in findings)


def test_a_normal_link_has_nothing_to_say():
    findings = suspicious_characteristics(analyse("https://github.com/torvalds/linux"))
    titles = [finding.title for finding in findings]
    assert "The link has a name before the domain" not in titles
    assert "The link points at a bare address" not in titles


# ----------------------------------------------------------- the inspection
def test_the_inspection_has_every_part():
    scanner = Scanner(build_settings(offline=True))
    result = scanner.scan("http://paypal-security.com/verify/login")
    inspection = inspect(result, model=scanner.model)

    assert inspection.anatomy.host == "paypal-security.com"
    assert inspection.evidence, "there should be some evidence"
    assert inspection.verdict in ("safe", "suspicious", "phishing")
    assert isinstance(inspection.to_dict(), dict)


def test_the_inspection_says_when_a_check_could_not_be_made():
    settings = build_settings(offline=True, use_live_feeds=False,
                              use_domain_age=False, use_passive_dns=False)
    scanner = Scanner(settings)
    result = scanner.scan("https://github.com")
    inspection = inspect(result, model=scanner.model)
    assert "live lists" in inspection.unavailable_checks
    assert "not a promise" in verdict_note(inspection)


def test_the_inspection_never_opens_the_link(monkeypatch):
    """Nothing in the inspection may make a request."""
    import socket

    def blocked(*args, **kwargs):
        raise AssertionError('the network was used')

    monkeypatch.setattr(socket.socket, "connect", blocked)
    monkeypatch.setattr(socket, "getaddrinfo", blocked)

    scanner = Scanner(build_settings(offline=True))
    result = scanner.scan("http://paypal-security.com/verify/login")
    inspection = inspect(result, model=scanner.model)
    assert inspection.verdict


# ------------------------------------------------------------- the message
def test_links_are_found_in_a_message():
    text = ("Visit https://example.com/login now. "
            "Or www.example.org/signup. "
            "Do not use http://evil.test/path.")
    links = find_links(text)
    assert "https://example.com/login" in links
    assert "www.example.org/signup" in links
    assert "http://evil.test/path" in links


def test_the_same_link_twice_is_only_reported_once():
    text = "Go to https://example.com/a and https://example.com/a again"
    assert len(find_links(text)) == 1


def test_a_link_is_not_swallowed_by_the_punctuation_around_it():
    links = find_links("Click https://example.com/login, then wait.")
    assert links == ["https://example.com/login"]


def test_a_message_with_no_links_has_none():
    assert find_links("There is nothing here at all") == []


def test_urgent_wording_is_spotted():
    signals = language_signals("Your account will be suspended within 24 hours")
    categories = {signal.category for signal in signals}
    assert "urgency" in categories
    assert "saying there is a problem" in categories


def test_asking_for_a_password_is_spotted():
    signals = language_signals("Enter your password and one-time code")
    categories = {signal.category for signal in signals}
    assert "asking for credentials" in categories


def test_an_ordinary_message_has_no_signals():
    signals = language_signals("The meeting is on Tuesday at three.")
    assert signals == []


def test_the_message_analysis_says_it_is_not_a_trained_model():
    analysis = analyse_message("Your account will be suspended. Enter your password.")
    assert "not a trained model" in analysis.note
    assert analysis.links == []
