"""The shape of a result, so that every part of FindPhish agrees.

A verdict has three separate parts and they are never mixed up:

    model      what the classifier thought of the text of the link
    feeds      what the live lists knew about the domain
    assessment the overall answer, which takes all of it into account

The overall answer is a judgement about the link, not a probability that
the link is malicious. A link that is on a live list is called phishing
even when the model was unsure.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class Verdict(StrEnum):
    """The possible answers."""

    SAFE = "safe"
    SUSPICIOUS = "suspicious"
    PHISHING = "phishing"
    INVALID = "invalid"
    UNKNOWN = "unknown"


class FeedState(StrEnum):
    """What the live lists could tell us."""

    LISTED = "listed"
    NOT_LISTED = "not_listed"
    UNAVAILABLE = "unavailable"
    NOT_CHECKED = "not_checked"


@dataclass
class StageResult:
    """What one stage of the check found."""

    name: str
    state: str
    detail: str = ""
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "state": self.state,
                "detail": self.detail, "data": dict(self.data)}


@dataclass
class ScanResult:
    """Everything that is known about one link."""

    url: str
    display_url: str = ""
    host: str = ""
    verdict: Verdict = Verdict.UNKNOWN
    model_score: float | None = None
    model_state: str = "not_checked"
    feed_state: FeedState = FeedState.NOT_CHECKED
    domain_age_state: str = "not_checked"
    domain_age_days: int | None = None
    pdns_state: str = "not_checked"
    pdns_age_days: int | None = None
    redirected_to: str | None = None
    advice: str = ""
    supporting_evidence: list[str] = field(default_factory=list)
    unavailable_checks: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    stages: list[StageResult] = field(default_factory=list)
    invalid_reason: str = ""
    explanation: dict[str, Any] | None = None

    def add_stage(self, stage: StageResult) -> None:
        self.stages.append(stage)

    def to_dict(self) -> dict[str, Any]:
        """The machine readable form, used by the json output."""
        return {
            "schema_version": "1.0",
            "url": self.display_url or self.url,
            "host": self.host,
            "verdict": self.verdict.value,
            "model": {
                "score": None if self.model_score is None else round(self.model_score, 4),
                "state": self.model_state,
            },
            "feed": {
                "state": self.feed_state.value,
            },
            "domain_age": {
                "state": self.domain_age_state,
                "days": self.domain_age_days,
            },
            "passive_dns": {
                "state": self.pdns_state,
                "days": self.pdns_age_days,
            },
            "redirected_to": self.redirected_to,
            "advice": self.advice,
            "supporting_evidence": list(self.supporting_evidence),
            "unavailable_checks": list(self.unavailable_checks),
            "warnings": list(self.warnings),
            "explanation": self.explanation,
            "stages": [stage.to_dict() for stage in self.stages],
            "invalid_reason": self.invalid_reason,
        }
