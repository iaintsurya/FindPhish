"""Tests for the passive DNS stage.

Passive DNS answers the question that neither the text of a link nor the
registration date can answer: when did this host name start resolving?

The tests never use the network. They write a saved answer into a cache
folder and check that the service uses it.
"""
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from findphish.services import passive_dns  # noqa: E402


@pytest.fixture
def cache_dir(tmp_path):
    """A fresh cache folder, with the in-memory copy cleared."""
    folder = str(tmp_path / 'cache')
    os.makedirs(folder, exist_ok=True)
    passive_dns._memory_caches.clear()
    yield folder
    passive_dns._memory_caches.clear()


def write_entry(cache_dir, host, **fields):
    """Put one saved answer into the cache, keeping the other answers."""
    entry = {'stored_at': 9_999_999_999.0, 'state': 'found', 'reason': '',
             'first_seen': None, 'last_seen': None, 'addresses': [],
             'observation_count': 0, 'age_days': None, 'recently_seen': False}
    entry.update(fields)
    cache = passive_dns.load_cache(cache_dir)
    cache[host] = entry
    passive_dns.save_cache(cache_dir, cache)


# ------------------------------------------------------------ the answers
def test_a_host_that_was_first_seen_recently_is_reported_as_recent(cache_dir):
    write_entry(cache_dir, 'new-campaign.example',
                age_days=3, recently_seen=True, first_seen='2026-11-28')
    result = passive_dns.lookup('new-campaign.example', cache_dir,
                                 cached_only=True)
    assert result.state == 'found'
    assert result.age_days == 3
    assert result.recently_seen is True


def test_a_host_that_has_been_around_for_years_is_not_reported_as_recent(cache_dir):
    write_entry(cache_dir, 'old-site.example', age_days=4000,
                recently_seen=False, first_seen='2015-01-01')
    result = passive_dns.lookup('old-site.example', cache_dir, cached_only=True)
    assert result.age_days == 4000
    assert result.recently_seen is False


def test_a_host_with_no_saved_answer_says_it_was_not_checked(cache_dir):
    result = passive_dns.lookup('never-seen.example', cache_dir, cached_only=True)
    assert result.state == 'not_checked'
    assert result.recently_seen is False


def test_the_offline_mode_never_looks_anything_up(cache_dir):
    write_entry(cache_dir, 'new-campaign.example', age_days=3,
                recently_seen=True)
    result = passive_dns.lookup('new-campaign.example', cache_dir, offline=True)
    assert result.state == 'not_checked'
    assert result.age_days is None


def test_the_saved_answers_are_used_without_the_network(cache_dir, monkeypatch):
    write_entry(cache_dir, 'new-campaign.example', age_days=3,
                recently_seen=True)

    def no_network(*args, **kwargs):
        raise AssertionError('the network must not be used')

    monkeypatch.setattr(passive_dns, 'fetch', no_network)
    result = passive_dns.lookup('new-campaign.example', cache_dir,
                                 cached_only=True)
    assert result.age_days == 3


def test_two_cache_folders_do_not_see_each_other(cache_dir, tmp_path):
    other = str(tmp_path / 'other')
    os.makedirs(other, exist_ok=True)
    write_entry(cache_dir, 'only-here.example', age_days=2,
                recently_seen=True)
    passive_dns.save_cache(other, {})
    result = passive_dns.lookup('only-here.example', other, cached_only=True)
    assert result.state == 'not_checked'


# -------------------------------------------------------- the saved file
def test_the_answers_survive_a_round_trip_through_the_file(cache_dir):
    write_entry(cache_dir, 'kept.example', age_days=10, recently_seen=True)
    passive_dns._memory_caches.clear()
    again = passive_dns.load_cache(cache_dir)
    assert 'kept.example' in again


def test_a_damaged_cache_file_is_ignored(cache_dir):
    path = os.path.join(cache_dir, 'passive_dns.json')
    with open(path, 'w', encoding='utf-8') as handle:
        handle.write('{this is not json')
    passive_dns._memory_caches.clear()
    cache = passive_dns.load_cache(cache_dir)
    assert cache == {}


def test_the_cache_file_is_never_left_half_written(cache_dir):
    write_entry(cache_dir, 'one.example', age_days=5)
    write_entry(cache_dir, 'two.example', age_days=6)
    path = os.path.join(cache_dir, 'passive_dns.json')
    with open(path, encoding='utf-8') as handle:
        saved = json.load(handle)
    assert set(saved) == {'one.example', 'two.example'}
    assert not os.path.exists(path + '.tmp')


# ------------------------------------------------------- reading the rows
def test_the_addresses_and_the_times_are_pulled_out_of_the_answer():
    rows = [
        '{"rrtype":"A","rrdata":"1.2.3.4","time_first":1000000,'
        '"time_last":2000000,"count":5}',
        '{"rrtype":"A","rrdata":"5.6.7.8","time_first":1500000,'
        '"time_last":3000000,"count":2}',
        '{"rrtype":"MX","rrdata":"mail.example","time_first":100,'
        '"time_last":100,"count":1}',
    ]
    addresses, first, last, count = passive_dns._parse_records('\n'.join(rows))
    assert addresses == ['1.2.3.4', '5.6.7.8']
    assert first == 1000000
    assert last == 3000000
    assert count == 7


def test_a_broken_answer_does_not_stop_the_rest_being_read():
    rows = [
        'not json at all',
        '{"rrtype":"A","rrdata":"9.9.9.9","time_first":10,'
        '"time_last":20,"count":1}',
    ]
    addresses, first, last, count = passive_dns._parse_records('\n'.join(rows))
    assert addresses == ['9.9.9.9']
    assert first == 10


def test_an_answer_with_no_address_rows_gives_nothing():
    addresses, first, last, count = passive_dns._parse_records('{"rrtype":"MX"}')
    assert addresses == []
    assert first is None
