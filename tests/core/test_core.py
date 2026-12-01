"""Tests for the pieces the command line is built on.

These do not touch the network. Anything that would is either pointed at a
temporary folder or stopped before it starts.
"""
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from findphish.core.config import Settings, build_settings  # noqa: E402
from findphish.core.privacy import redact_url  # noqa: E402
from findphish.core.results import FeedState, ScanResult, Verdict  # noqa: E402
from findphish.core.validation import (is_private_address,  # noqa: E402
                                       normalise_url, validate_url)


# ---------------------------------------------------------------- links
def test_a_normal_link_is_accepted():
    result = validate_url('https://example.com/login')
    assert result.valid
    assert result.host == 'example.com'
    assert result.normalised == 'https://example.com/login'


def test_a_link_without_a_scheme_gets_one():
    assert normalise_url('example.com') == 'https://example.com'
    assert validate_url('example.com').valid


def test_an_empty_link_is_rejected():
    assert not validate_url('').valid
    assert not validate_url('   ').valid


def test_other_schemes_are_rejected():
    for url in ['ftp://example.com', 'file:///etc/passwd', 'javascript:alert(1)',
                'data:text/html,hello']:
        result = validate_url(url)
        assert not result.valid, url
        assert 'http and https' in result.reason


def test_local_addresses_are_rejected():
    for url in ['http://127.0.0.1/x', 'http://192.168.0.1/x',
                'http://[::1]/x', 'http://169.254.169.254/latest/meta-data']:
        result = validate_url(url)
        assert not result.valid, url
        assert 'local address' in result.reason.lower()


def test_a_name_that_is_not_a_host_name_is_rejected():
    result = validate_url('not-a-url')
    assert not result.valid
    assert 'host name' in result.reason


def test_a_link_that_is_too_long_is_rejected():
    result = validate_url('https://example.com/' + 'a' * 3000)
    assert not result.valid
    assert 'longer' in result.reason


def test_whitespace_in_a_link_is_rejected():
    result = validate_url('https://example.com/a b')
    assert not result.valid
    assert 'whitespace' in result.reason


def test_private_address_helper():
    assert is_private_address('10.0.0.1')
    assert is_private_address('127.0.0.1')
    assert not is_private_address('8.8.8.8')
    assert not is_private_address('example.com')


def test_an_unicode_host_is_handled():
    result = validate_url('https://exämple.com/login')
    assert result.valid


# ------------------------------------------------------------ privacy
def test_a_token_in_the_query_string_is_hidden():
    redacted = redact_url('https://example.com/callback?token=abc123&page=2')
    assert 'abc123' not in redacted
    assert 'token=redacted' in redacted
    assert 'page=2' in redacted


def test_a_password_in_the_path_is_hidden():
    redacted = redact_url('https://example.com/reset-password/hunter2')
    assert 'hunter2' not in redacted
    assert 'redacted' in redacted
    # the rest of the link is still readable
    assert redacted.startswith('https://example.com/')


def test_a_normal_link_is_left_alone():
    url = 'https://example.com/blog/post-1'
    assert redact_url(url) == url


def test_redacting_a_broken_link_does_not_raise():
    assert redact_url('not a url at all') is not None


# ------------------------------------------------------------ results
def test_a_result_can_be_turned_into_json():
    result = ScanResult(url='https://example.com', verdict=Verdict.SAFE)
    result.feed_state = FeedState.NOT_LISTED
    payload = result.to_dict()
    assert payload['schema_version'] == '1.0'
    assert payload['verdict'] == 'safe'
    assert payload['feed']['state'] == 'not_listed'
    json.dumps(payload)


def test_the_model_and_the_feed_states_are_kept_apart():
    result = ScanResult(url='https://example.com', verdict=Verdict.SAFE)
    result.feed_state = FeedState.UNAVAILABLE
    payload = result.to_dict()
    assert payload['feed']['state'] == 'unavailable'
    assert 'model' in payload


# ----------------------------------------------------------- settings
def test_the_command_line_wins_over_the_environment(monkeypatch):
    monkeypatch.setenv('FINDPHISH_CACHE_DIR', '/tmp/from_the_environment')
    settings = build_settings(cache_dir='/tmp/from_the_command_line')
    assert settings.cache_dir == '/tmp/from_the_command_line'


def test_the_environment_wins_over_the_default(monkeypatch):
    monkeypatch.setenv('FINDPHISH_CACHE_DIR', '/tmp/from_the_environment')
    assert build_settings().cache_dir == '/tmp/from_the_environment'


def test_the_environment_wins_over_the_config_file(monkeypatch, tmp_path):
    config_dir = tmp_path / 'config'
    config_dir.mkdir()
    (config_dir / 'config.json').write_text(json.dumps({'cache_dir': '/tmp/from_the_file'}))
    monkeypatch.setenv('FINDPHISH_CACHE_DIR', '/tmp/from_the_environment')
    settings = build_settings(config_dir=str(config_dir))
    assert settings.cache_dir == '/tmp/from_the_environment'


def test_the_config_file_wins_over_the_default(tmp_path):
    config_dir = tmp_path / 'config'
    config_dir.mkdir()
    (config_dir / 'config.json').write_text(json.dumps({'cache_dir': '/tmp/from_the_file'}))
    settings = build_settings(config_dir=str(config_dir))
    assert settings.cache_dir == '/tmp/from_the_file'


def test_a_broken_config_file_is_ignored(tmp_path):
    config_dir = tmp_path / 'config'
    config_dir.mkdir()
    (config_dir / 'config.json').write_text('{ this is not json')
    settings = build_settings(config_dir=str(config_dir))
    assert settings.cache_dir  # something sensible came back


def test_the_offline_setting_is_read_from_the_environment(monkeypatch):
    monkeypatch.setenv('FINDPHISH_OFFLINE', '1')
    assert build_settings().offline is True


# ------------------------------------------------------------- feeds
def test_a_feed_that_cannot_be_reached_is_not_a_clean_result(tmp_path):
    from findphish.services.live_intelligence import check_domain

    result = check_domain('example.com', str(tmp_path), offline=True)
    assert result.state == 'not_checked'
    assert not result.listed


def test_the_feed_status_does_not_download_anything(tmp_path):
    from findphish.services.live_intelligence import FEEDS, feed_status

    for feed in FEEDS:
        status = feed_status(str(tmp_path), feed)
        assert status.state == 'unavailable'
        assert status.entries == 0
        # nothing should have been written
        assert not os.path.exists(os.path.join(str(tmp_path), feed.filename))


def test_a_failed_refresh_keeps_the_old_copy(tmp_path, monkeypatch):
    from findphish.services import live_intelligence

    feed = live_intelligence.FEEDS[0]
    path = live_intelligence.feed_path(str(tmp_path), feed)
    with open(path, 'w', encoding='utf-8') as handle:
        handle.write('good.example.com\n')

    def broken_get(*args, **kwargs):
        raise live_intelligence.requests.RequestException('no network here')

    monkeypatch.setattr(live_intelligence.requests, 'get', broken_get)
    assert live_intelligence.refresh_feed(str(tmp_path), feed) == 'failed'
    # the old copy is still there
    with open(path, encoding='utf-8') as handle:
        assert 'good.example.com' in handle.read()


def test_a_cache_with_junk_in_it_is_still_readable(tmp_path):
    from findphish.services import live_intelligence

    cache_dir = str(tmp_path)
    path = live_intelligence.feed_path(cache_dir, live_intelligence.FEEDS[0])
    with open(path, 'w', encoding='utf-8') as handle:
        handle.write('# a comment\ngood.example.com\n\nhttp://other.example.com/x\n')
    hosts = live_intelligence._read_feed_file(path)
    assert 'good.example.com' in hosts
    assert 'other.example.com' in hosts


# ------------------------------------------------------ passive dns
def test_passive_dns_is_off_when_the_tool_is_offline(tmp_path):
    from findphish.services.passive_dns import lookup

    result = lookup('example.com', str(tmp_path), offline=True)
    assert result.state == 'not_checked'


def test_a_saved_passive_dns_answer_is_used(tmp_path):
    from findphish.services import passive_dns

    cache = passive_dns.load_cache(str(tmp_path))
    cache['example.com'] = {
        'stored_at': 9_999_999_999,
        'state': 'found',
        'reason': 'first seen 2 days ago',
        'first_seen': '2026-01-01',
        'last_seen': '2026-01-02',
        'addresses': ['1.2.3.4'],
        'observation_count': 3,
        'age_days': 2,
        'recently_seen': True,
    }
    passive_dns.save_cache(str(tmp_path), cache)

    result = passive_dns.lookup('example.com', str(tmp_path))
    assert result.state == 'found'
    assert result.age_days == 2
    assert result.recently_seen is True


def test_the_passive_dns_records_are_read_correctly():
    from findphish.services.passive_dns import _parse_records

    body = ('{"rrname":"a.com","rrdata":"1.2.3.4","rrtype":"A",'
            '"time_first":1000,"time_last":2000,"count":5}\n'
            '{"rrname":"a.com","rrdata":"ns1.a.com","rrtype":"NS",'
            '"time_first":1000,"time_last":2000,"count":5}\n')
    addresses, first, last, count = _parse_records(body)
    assert addresses == ['1.2.3.4']
    assert first == 1000
    assert last == 2000
    assert count == 5


# --------------------------------------------------------- redirects
def test_a_link_that_is_not_shortened_is_left_alone():
    from findphish.services.redirect import resolve

    result = resolve('https://github.com/some/path')
    assert not result.followed
    assert result.final == 'https://github.com/some/path'


def test_the_offline_mode_does_not_follow_links():
    from findphish.services.redirect import resolve

    result = resolve('https://bit.ly/3abc', offline=True)
    assert not result.followed
    assert 'offline' in result.reason


def test_only_known_shorteners_are_followed():
    from findphish.services.redirect import is_shortener

    assert is_shortener('bit.ly')
    assert is_shortener('www.bit.ly')
    assert not is_shortener('bitly.com')
    assert not is_shortener('example.com')


# -------------------------------------------------------------- qr
def test_a_qr_code_picture_is_read(fixtures):
    from findphish.services.qr import read_qr

    result = read_qr(os.path.join(fixtures, 'qr_sample.png'))
    assert result.ok
    assert result.content == 'http://paypal-security.com/verify/login'


def test_a_picture_without_a_qr_code_is_reported(fixtures):
    from findphish.services.qr import read_qr

    result = read_qr(os.path.join(fixtures, 'not_a_qr.png'))
    assert not result.ok
    assert 'QR code' in result.error


def test_a_missing_picture_is_reported():
    from findphish.services.qr import read_qr

    result = read_qr('/tmp/there-is-no-such-picture.png')
    assert not result.ok
    assert 'no file' in result.error


def test_a_picture_that_is_not_an_image_is_reported(tmp_path):
    from findphish.services.qr import read_qr

    path = tmp_path / 'not_a_picture.png'
    path.write_bytes(b'this is not a picture at all')
    result = read_qr(str(path))
    assert not result.ok


def test_an_oversized_picture_is_refused():
    from findphish.services.qr import MAX_IMAGE_BYTES, read_qr_from_bytes

    result = read_qr_from_bytes(b'x' * (MAX_IMAGE_BYTES + 1))
    assert not result.ok
    assert 'larger' in result.error


# -------------------------------------------------------- resources
def test_the_model_and_the_word_list_are_both_there():
    from findphish.core.resources import model_path, resource_path, wordlist_path

    assert os.path.exists(model_path())
    assert os.path.exists(wordlist_path())
    assert os.path.exists(resource_path('manifest.json'))


def test_the_model_matches_its_checksum():
    from findphish.core.resources import resource

    entry = resource('model.pkl')
    assert entry.matches_manifest is True


def test_the_model_and_the_code_agree_on_the_number_of_features():
    from findphish.core.features import FEATURE_NAMES
    from findphish.core.inference import model_info

    info = model_info()
    assert info.exists
    assert info.feature_count == len(FEATURE_NAMES)


# -------------------------------------------------------- inference
def test_the_offline_mode_makes_no_network_calls(tmp_path, monkeypatch):
    """Offline mode must not touch the network at all."""
    import socket

    from findphish.core.inference import Scanner

    calls = []

    def blocked(*args, **kwargs):
        calls.append(args)
        raise AssertionError('the network was used in offline mode')

    monkeypatch.setattr(socket.socket, 'connect', blocked)
    monkeypatch.setattr(socket, 'getaddrinfo', blocked)
    monkeypatch.setattr('requests.get', blocked)
    monkeypatch.setattr('requests.post', blocked)

    settings = Settings(cache_dir=str(tmp_path), offline=True,
                        use_live_feeds=False, use_passive_dns=False,
                        use_domain_age=False, follow_shorteners=False)
    scanner = Scanner(settings)
    result = scanner.scan('https://example.com/login')

    assert result.verdict is not Verdict.INVALID
    assert calls == []


def test_a_link_on_the_live_list_is_called_phishing(tmp_path, monkeypatch):
    from findphish.core import inference
    from findphish.core.inference import Scanner

    class FakeLookup:
        state = 'listed'
        reason = 'the domain is on a list'
        feeds = {'certpl': 'listed'}

    monkeypatch.setattr('findphish.services.live_intelligence.check_domain',
                        lambda *a, **k: FakeLookup())
    monkeypatch.setattr(inference.Scanner, '_check_domain_age', lambda self, h, r: None)
    monkeypatch.setattr(inference.Scanner, '_check_passive_dns', lambda self, h, r: None)

    settings = Settings(cache_dir=str(tmp_path), use_live_feeds=True)
    result = Scanner(settings).scan('https://example.com/login')
    assert result.verdict is Verdict.PHISHING
    assert result.feed_state is FeedState.LISTED


def test_a_link_that_cannot_be_checked_is_marked_invalid(tmp_path):
    from findphish.core.inference import Scanner

    settings = Settings(cache_dir=str(tmp_path))
    result = Scanner(settings).scan('not-a-url')
    assert result.verdict is Verdict.INVALID
    assert result.invalid_reason
