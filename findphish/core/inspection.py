"""The safe link intelligence inspector.

This is the part of FindPhish that answers the question a person really
has, which is not "what is the score" but "what is going on in this
link".

It puts four things side by side:

  1. the anatomy of the link, so the parts can be seen
  2. what about the shape of it looks odd
  3. what every intelligence source said, with its freshness
  4. what the model actually weighed up, and which way

Nothing here opens the link. The whole point is that you can learn
everything FindPhish can learn without giving the page a chance to run.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from findphish.core.anatomy import Anatomy, Finding, analyse, suspicious_characteristics
from findphish.core.results import ScanResult, StageResult, Verdict


@dataclass
class Evidence:
    """What one check had to say."""

    check: str
    state: str
    detail: str
    source: str = ""
    freshness: str = ""

    def to_dict(self) -> dict:
        return {"check": self.check, "state": self.state, "detail": self.detail,
                "source": self.source, "freshness": self.freshness}


@dataclass
class Inspection:
    """Everything FindPhish can tell you about one link."""

    url: str
    anatomy: Anatomy
    verdict: str = "unknown"
    advice: str = ""
    model_score: float | None = None
    findings: list[Finding] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)
    contributions: list[dict] = field(default_factory=list)
    unavailable_checks: list[str] = field(default_factory=list)
    supporting_evidence: list[str] = field(default_factory=list)
    redirect_hops: list[str] = field(default_factory=list)
    redirected_to: str | None = None
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "schema_version": "1.0",
            "url": self.url,
            "verdict": self.verdict,
            "advice": self.advice,
            "model_score": self.model_score,
            "anatomy": self.anatomy.to_dict(),
            "findings": [item.to_dict() for item in self.findings],
            "evidence": [item.to_dict() for item in self.evidence],
            "contributions": list(self.contributions),
            "unavailable_checks": list(self.unavailable_checks),
            "supporting_evidence": list(self.supporting_evidence),
            "redirect_hops": list(self.redirect_hops),
            "redirected_to": self.redirected_to,
            "warnings": list(self.warnings),
        }


# the wording for each state of each check
STATE_WORDS = {
    "listed": "listed as phishing",
    "not_listed": "not on the list",
    "unavailable": "could not be checked",
    "not_checked": "not checked",
    "found": "found",
    "scored": "scored",
    "followed": "followed",
    "not_followed": "not followed",
}


def _freshness_for(stage: StageResult) -> str:
    """How fresh the answer behind a check is."""
    source = stage.data.get("source")
    if source == "cache":
        return "from the saved answers"
    if source == "rdap":
        return "asked just now"
    return ""


def evidence_from_result(result: ScanResult) -> list[Evidence]:
    """Turn the stages of a scan into a list of evidence."""
    evidence: list[Evidence] = []

    for stage in result.stages:
        source = ""
        if stage.name == "model":
            source = "the model that ships with FindPhish"
        elif stage.name == "live lists":
            source = "CERT.PL and OpenPhish"
        elif stage.name == "domain age":
            source = "the RDAP registry"
        elif stage.name == "passive dns":
            source = "the passive DNS provider"
        elif stage.name == "redirect":
            source = "the shortening service"

        evidence.append(Evidence(
            check=stage.name,
            state=stage.state,
            detail=stage.detail or STATE_WORDS.get(stage.state, stage.state),
            source=source,
            freshness=_freshness_for(stage),
        ))

    return evidence


def contributions_for(result: ScanResult, model, top=8) -> list[dict]:
    """What the model weighed up, and which way each thing pushed it.

    This is the SHAP explanation of the one link that was checked. It is
    never made up: if the explanation cannot be produced, the list is
    empty and the tool says so.
    """
    if model is None or result.model_score is None:
        return []

    try:
        from findphish.core.features import FEATURE_NAMES
        from findphish.core.inference import feature_frame
        from findphish.services.explanations import explain as make_explanation

        working = result.redirected_to or result.url
        frame = feature_frame([working])
        explanation = make_explanation(model, frame, FEATURE_NAMES)
    except Exception:
        return []

    if explanation.error:
        return []

    contributions = []
    for item in explanation.contributions[:top]:
        contributions.append({
            "feature": item.feature,
            "value": item.value,
            "contribution": round(float(item.contribution), 4),
            "direction": "raises the risk" if item.contribution > 0
                         else "lowers the risk",
        })
    return contributions


def inspect(result: ScanResult, model=None, top=8) -> Inspection:
    """Put together the full inspection of one link."""
    anatomy = analyse(result.display_url or result.url)
    inspection = Inspection(
        url=result.url,
        anatomy=anatomy,
        verdict=result.verdict.value,
        advice=result.advice,
        model_score=result.model_score,
        unavailable_checks=list(result.unavailable_checks),
        supporting_evidence=list(result.supporting_evidence),
        redirected_to=result.redirected_to,
        warnings=list(result.warnings),
    )
    inspection.findings = suspicious_characteristics(anatomy)
    inspection.evidence = evidence_from_result(result)
    inspection.contributions = contributions_for(result, model, top=top)

    for stage in result.stages:
        if stage.name == "redirect" and stage.data.get("hops"):
            inspection.redirect_hops = list(stage.data["hops"])

    return inspection


def verdict_note(inspection: Inspection) -> str:
    """A sentence that says how much the answer can be trusted."""
    if inspection.verdict == Verdict.PHISHING.value:
        if inspection.unavailable_checks:
            return ("The answer is phishing. Some checks could not be made, "
                    "so this is at least as strong as it looks.")
        return "The answer is phishing, and every check was made."
    if inspection.verdict == Verdict.SUSPICIOUS.value:
        return ("The answer is suspicious rather than certain. "
                + ("Some checks could not be made, so there may be more to "
                   "find." if inspection.unavailable_checks else
                   "Everything that could be checked was checked."))
    if inspection.verdict == Verdict.SAFE.value:
        if inspection.unavailable_checks:
            return ("No sign of phishing was found, but "
                    + ", ".join(inspection.unavailable_checks)
                    + " could not be checked, so this is not a promise.")
        return "No sign of phishing was found in any of the checks."
    return "This link could not be checked."
