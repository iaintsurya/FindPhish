"""Tests for the way the final answer is worked out.

The point of these tests is that weak evidence does not become a firm
answer. A new domain or a host name that was seen for the first time
recently is a hint, and on its own it must never be reported as phishing.
"""
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from findphish.core.config import build_settings  # noqa: E402
from findphish.core.inference import Scanner  # noqa: E402
from findphish.core.results import FeedState, ScanResult, StageResult, Verdict  # noqa: E402


@pytest.fixture
def scanner():
    return Scanner(build_settings(offline=True))


def make_result(score=0.0, feed_state=FeedState.NOT_CHECKED, stages=()):
    result = ScanResult(url="https://example.com/", host="example.com")
    result.model_score = score
    result.feed_state = feed_state
    for stage in stages:
        result.add_stage(stage)
    return result


NEW_DOMAIN = StageResult("domain age", "found", "registered 3 days ago",
                          {"age_days": 3, "too_new": True, "source": "rdap"})
RECENT_HOST = StageResult("passive dns", "found", "first seen 2 days ago",
                           {"age_days": 2, "recently_seen": True})


# --------------------------------------------------------------- the weak hints
def test_a_new_domain_on_its_own_is_only_suspicious(scanner):
    result = make_result(score=0.10, stages=[NEW_DOMAIN])
    assert scanner._overall(result) is Verdict.SUSPICIOUS


def test_a_recently_seen_host_on_its_own_is_only_suspicious(scanner):
    result = make_result(score=0.10, stages=[RECENT_HOST])
    assert scanner._overall(result) is Verdict.SUSPICIOUS


def test_both_weak_hints_together_are_still_only_suspicious(scanner):
    result = make_result(score=0.10, stages=[NEW_DOMAIN, RECENT_HOST])
    assert scanner._overall(result) is Verdict.SUSPICIOUS


def test_the_weak_hints_are_kept_so_the_reason_can_be_given(scanner):
    result = make_result(score=0.10, stages=[NEW_DOMAIN, RECENT_HOST])
    scanner._overall(result)
    assert len(result.supporting_evidence) == 2
    assert any("registered" in item for item in result.supporting_evidence)
    assert any("first seen" in item for item in result.supporting_evidence)


# ------------------------------------------------------------ the strong hints
def test_a_link_on_a_live_list_is_phishing(scanner):
    result = make_result(score=0.01, feed_state=FeedState.LISTED)
    assert scanner._overall(result) is Verdict.PHISHING


def test_a_very_high_model_score_is_phishing(scanner):
    result = make_result(score=0.99)
    assert scanner._overall(result) is Verdict.PHISHING


def test_a_new_domain_with_a_high_score_is_phishing(scanner):
    result = make_result(score=0.95, stages=[NEW_DOMAIN])
    assert scanner._overall(result) is Verdict.PHISHING


# ------------------------------------------------------------- the quiet cases
def test_a_plain_link_with_a_low_score_is_safe(scanner):
    result = make_result(score=0.02)
    assert scanner._overall(result) is Verdict.SAFE


def test_a_middle_score_is_suspicious(scanner):
    result = make_result(score=0.60)
    assert scanner._overall(result) is Verdict.SUSPICIOUS


def test_a_link_that_was_not_checked_is_not_called_safe(scanner):
    """A link that no list could check still says what was missing."""
    settings = build_settings(offline=True, use_live_feeds=False,
                              use_domain_age=False, use_passive_dns=False)
    result = Scanner(settings).scan("https://github.com/torvalds/linux")
    assert result.verdict is Verdict.SAFE
    assert "live lists" in result.unavailable_checks
    assert "domain age" in result.unavailable_checks
    assert "passive dns" in result.unavailable_checks


def test_the_advice_does_not_promise_that_a_link_is_safe(scanner):
    settings = build_settings(offline=True, use_live_feeds=False,
                              use_domain_age=False, use_passive_dns=False)
    result = Scanner(settings).scan("https://github.com/torvalds/linux")
    assert "likely safe" in result.advice
    assert "no signs of phishing" not in result.advice


def test_a_missing_check_is_reported_as_a_warning(scanner):
    settings = build_settings(offline=True, use_live_feeds=False,
                              use_domain_age=False, use_passive_dns=False)
    result = Scanner(settings).scan("https://github.com/torvalds/linux")
    assert any("not a promise" in warning for warning in result.warnings)


def test_the_result_says_which_checks_were_missing():
    result = make_result(score=0.01)
    result.add_stage(StageResult("live lists", "unavailable", "the list could not be reached"))
    result.add_stage(StageResult("model", "scored", "scored"))
    missing = Scanner(build_settings(offline=True))._unavailable(result)
    assert missing == ["live lists"]


# ------------------------------------------------------------- boundaries
def test_the_suspicious_threshold_is_a_firm_line(scanner):
    """A score exactly at 0.45 is suspicious, 0.44 is safe."""
    assert scanner._overall(make_result(score=0.45)) is Verdict.SUSPICIOUS
    assert scanner._overall(make_result(score=0.44)) is Verdict.SAFE


def test_supporting_evidence_turns_a_middle_score_into_phishing(scanner):
    """A new domain plus a score at the suspicious line is phishing."""
    result = make_result(score=0.45, stages=[NEW_DOMAIN])
    assert scanner._overall(result) is Verdict.PHISHING


def test_supporting_evidence_below_the_line_stays_suspicious(scanner):
    """A new domain plus a score below the suspicious line is not phishing."""
    result = make_result(score=0.44, stages=[NEW_DOMAIN])
    assert scanner._overall(result) is Verdict.SUSPICIOUS


def test_supporting_evidence_with_a_high_score_is_phishing(scanner):
    """A new domain plus a score at the phishing line is phishing."""
    result = make_result(score=0.75, stages=[NEW_DOMAIN])
    assert scanner._overall(result) is Verdict.PHISHING


def test_an_unavailable_feed_is_never_treated_as_clean(scanner):
    """A feed that could not be reached does not make a link safe."""
    result = make_result(score=0.01, feed_state=FeedState.UNAVAILABLE)
    result.add_stage(StageResult("live lists", "unavailable",
                                 "the list could not be reached"))
    assert scanner._overall(result) is Verdict.SAFE


def test_an_unavailable_feed_with_a_suspicious_score_is_suspicious(scanner):
    result = make_result(score=0.50, feed_state=FeedState.UNAVAILABLE)
    result.add_stage(StageResult("live lists", "unavailable",
                                 "the list could not be reached"))
    assert scanner._overall(result) is Verdict.SUSPICIOUS


def test_a_domain_that_is_not_too_new_is_not_supporting_evidence(scanner):
    not_new = StageResult("domain age", "found", "registered 4000 days ago",
                          {"age_days": 4000, "too_new": False, "source": "rdap"})
    result = make_result(score=0.10, stages=[not_new])
    assert scanner._overall(result) is Verdict.SAFE
    assert result.supporting_evidence == []


def test_passive_dns_that_is_not_recent_is_not_supporting_evidence(scanner):
    not_recent = StageResult("passive dns", "found", "seen years ago",
                             {"age_days": 2000, "recently_seen": False})
    result = make_result(score=0.10, stages=[not_recent])
    assert scanner._overall(result) is Verdict.SAFE
    assert result.supporting_evidence == []
