"""Tests that the offline mode never touches the network.

The offline mode has to be safe to trust. A user who passes --offline is
telling the tool to work without a connection, so any attempt to open a
socket must fail loudly rather than quietly going out.
"""
import os
import socket
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from findphish.core.config import build_settings  # noqa: E402
from findphish.core.inference import Scanner  # noqa: E402

SAMPLE_LINKS = [
    'https://github.com/torvalds/linux',
    'http://paypal-security.com/verify/login',
    'https://bit.ly/3abc',
    'http://192.168.0.1/router',
]


@pytest.fixture
def no_network(monkeypatch):
    """Make every attempt to reach the network fail."""
    attempts = []

    def blocked_connect(self, address):
        attempts.append(('connect', address))
        raise AssertionError(f'the network was used: {address}')

    def blocked_getaddrinfo(*args, **kwargs):
        attempts.append(('resolve', args[:2]))
        raise AssertionError(f'the network was used: {args[:2]}')

    monkeypatch.setattr(socket.socket, 'connect', blocked_connect)
    monkeypatch.setattr(socket, 'getaddrinfo', blocked_getaddrinfo)
    return attempts


def test_the_offline_mode_makes_no_network_calls(no_network):
    settings = build_settings(offline=True)
    scanner = Scanner(settings)
    for url in SAMPLE_LINKS:
        scanner.scan(url)
    assert no_network == []


def test_the_offline_mode_still_gives_a_verdict(no_network):
    settings = build_settings(offline=True)
    result = Scanner(settings).scan('http://paypal-security.com/verify/login')
    assert result.verdict.value == 'phishing'
    assert result.model_score is not None


def test_the_offline_mode_says_the_live_lists_were_not_used(no_network):
    settings = build_settings(offline=True)
    result = Scanner(settings).scan('https://github.com')
    assert result.feed_state.value == 'not_checked'
    assert result.pdns_state == 'not_checked'


def test_the_offline_mode_does_not_resolve_a_shortened_link(no_network):
    settings = build_settings(offline=True)
    result = Scanner(settings).scan('https://bit.ly/3abc')
    assert result.redirected_to is None


def test_the_offline_mode_does_not_ask_any_registry(no_network):
    """The offline mode may use saved answers, but it never asks again."""
    settings = build_settings(offline=True)
    result = Scanner(settings).scan('https://github.com')
    stage = [item for item in result.stages if item.name == 'domain age']
    if stage:
        # an age may come from the saved answers, but it must say so
        assert stage[0].data.get('source') == 'cache'
    assert no_network == []


def test_the_offline_mode_still_rejects_a_bad_link(no_network):
    settings = build_settings(offline=True)
    result = Scanner(settings).scan('javascript:alert(1)')
    assert result.verdict.value == 'invalid'
