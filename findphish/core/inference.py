"""The engine that decides what a link is.

This is the one place where a link is judged. The command line tool, the
web app and the training scripts all go through it, so they can never
give different answers for the same link.

The model is loaded once per process and kept, because loading it for
every link in a batch would waste most of the time.
"""
from __future__ import annotations

import os
import threading
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

import joblib
import pandas as pd

from findphish.core.config import Settings, build_settings
from findphish.core.features import FEATURE_NAMES, build_features
from findphish.core.privacy import redact_url
from findphish.core.results import FeedState, ScanResult, StageResult, Verdict
from findphish.core.validation import validate_url

_model_lock = threading.Lock()
_model = None
_model_path_used: str | None = None


ADVICE = {
    Verdict.PHISHING: "this link looks like a phishing page, do not open it",
    Verdict.SUSPICIOUS: "something about this link looks off, be careful with it",
    Verdict.SAFE: "likely safe based on the checks that were available",
    Verdict.INVALID: "this link could not be checked",
    Verdict.UNKNOWN: "this link could not be checked",
}


def advice_for(verdict: Verdict) -> str:
    """A sentence saying what to do about a verdict."""
    return ADVICE.get(verdict, "")


class ModelUnavailable(RuntimeError):
    """Raised when the model cannot be used."""


@dataclass
class ModelInfo:
    """What we know about the model on disk."""

    path: str
    exists: bool
    size: int = 0
    sha256: str = ""
    checksum_ok: bool | None = None
    feature_count: int = 0
    expected_features: int = 0
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "exists": self.exists,
            "size": self.size,
            "sha256": self.sha256,
            "checksum_ok": self.checksum_ok,
            "feature_count": self.feature_count,
            "expected_features": self.expected_features,
            "compatible": (self.feature_count == self.expected_features
                           if self.feature_count else None),
            "error": self.error,
        }


def model_info() -> ModelInfo:
    """Look at the model without loading it."""
    from findphish.core.resources import MODEL_NAME, resource, resource_path

    path = resource_path(MODEL_NAME)
    info = ModelInfo(path=path, exists=os.path.exists(path),
                     expected_features=len(FEATURE_NAMES))
    if not info.exists:
        info.error = "the model file is missing"
        return info
    try:
        entry = resource(MODEL_NAME)
        info.size = entry.size
        info.sha256 = entry.sha256
        info.checksum_ok = entry.matches_manifest
    except Exception as error:
        info.error = str(error)

    try:
        model = load_model()
        info.feature_count = int(getattr(model, "n_features_in_", 0) or 0)
    except Exception as error:
        info.error = str(error)
    return info


def model_feature_names(model) -> list[str] | None:
    """The feature names the model was trained on, in order.

    LightGBM keeps them on the model, so the real order can be checked
    rather than assumed.
    """
    names = getattr(model, "feature_name_", None)
    if names:
        return [str(name) for name in names]
    names = getattr(model, "feature_names_in_", None)
    if names is not None:
        return [str(name) for name in names]
    return None


def check_feature_schema(model) -> None:
    """Refuse a model whose features are not the ones the code produces.

    The count is checked, and so is the order. A model that was fitted on
    the same number of columns in a different order would give confident
    nonsense, and that must never happen quietly.
    """
    expected = list(FEATURE_NAMES)
    found = model_feature_names(model)
    count = int(getattr(model, "n_features_in_", 0) or 0)

    if count and count != len(expected):
        raise ModelUnavailable(
            f"the model was trained on {count} features but the code "
            f"produces {len(expected)}. The model and the feature code do "
            "not match, so no result would be trustworthy.")

    if found is not None and found != expected:
        missing = [name for name in expected if name not in found]
        extra = [name for name in found if name not in expected]
        if missing or extra:
            detail = (f"it is missing {missing} and has {extra} that the "
                      "code does not produce")
        else:
            detail = ("the features are the same but in a different order, "
                      f"the model expects {found[:5]} and so on")
        raise ModelUnavailable(
            "the model was trained on a different set of features, so no "
            f"result would be trustworthy: {detail}.")

    from findphish.core.resources import feature_fingerprint, manifest_schema

    schema = manifest_schema()
    recorded = schema.get("feature_names")
    if recorded:
        if list(recorded) != expected:
            raise ModelUnavailable(
                "the packaged manifest describes a different set of "
                "features than the code produces, so the model cannot be "
                "trusted.")
        recorded_fingerprint = schema.get("feature_fingerprint")
        if recorded_fingerprint and recorded_fingerprint != feature_fingerprint(expected):
            raise ModelUnavailable(
                "the feature fingerprint in the manifest does not match the "
                "features the code produces, so the model cannot be trusted.")


def verify_model_file(path: str) -> None:
    """Check the checksum of a model file against the manifest.

    This runs before the file is unpickled, because unpickling a file that
    is not the one we shipped is the dangerous part.
    """
    from findphish.core.resources import MODEL_NAME, manifest, sha256_of

    expected = manifest().get(MODEL_NAME, {}).get("sha256")
    if not expected:
        raise ModelUnavailable(
            "the package does not say what the model file should look "
            "like, so the model cannot be checked. Reinstall FindPhish.")
    actual = sha256_of(path)
    if actual != expected:
        raise ModelUnavailable(
            "the model file does not match the checksum in the package "
            "manifest, so it has been changed or damaged and will not be "
            "used.")


def load_model(path: str | None = None, *, trusted: bool = False):
    """Load the model once and keep it.

    The model that comes with the package is checked against the manifest
    before it is opened. A model from somewhere else is a trust decision,
    so the caller has to say that they trust it.
    """
    global _model, _model_path_used
    from findphish.core.resources import MODEL_NAME, resource_path

    with _model_lock:
        if _model is not None and path is None:
            return _model
        target = path or resource_path(MODEL_NAME)
        if not os.path.exists(target):
            raise ModelUnavailable(
                f"the model is missing at {target}. "
                "Train it with 'python src/build_dataset.py' and "
                "'python src/train_model.py', or reinstall FindPhish.")

        if path is None:
            verify_model_file(target)
        elif not trusted:
            raise ModelUnavailable(
                "loading a model from a file you chose is a trust decision, "
                "because a pickle file can run code when it is opened. "
                "Pass trusted=True to say that you trust this file.")

        try:
            model = joblib.load(target)
        except Exception as error:
            raise ModelUnavailable(
                f"the model at {target} could not be loaded: {error}") from error

        check_feature_schema(model)

        if path is None:
            _model = model
            _model_path_used = target
        return model


def feature_frame(urls: Iterable[str]) -> pd.DataFrame:
    """Build the feature frame for a list of links."""
    return pd.DataFrame([build_features(url) for url in urls])[FEATURE_NAMES]


def score_many(model, urls: list[str]) -> list[float]:
    """Score a list of links in one go."""
    if not urls:
        return []
    frame = feature_frame(urls)
    return [float(value) for value in model.predict_proba(frame)[:, 1]]


class Scanner:
    """Checks links. One of these is enough for a whole run."""

    def __init__(self, settings: Settings | None = None, model=None):
        self.settings = settings or build_settings()
        self._model = model
        self._model_loaded = model is not None

    @property
    def model(self):
        if not self._model_loaded:
            self._model = load_model()
            self._model_loaded = True
        return self._model

    # ---- the individual stages -------------------------------------
    def _follow_redirect(self, url: str, result: ScanResult) -> str:
        from findphish.services.redirect import resolve

        if not self.settings.follow_shorteners:
            return url
        if self.settings.offline:
            return url
        try:
            redirect = resolve(url)
        except Exception as error:
            result.warnings.append(f"the shortened link could not be followed: {error}")
            return url
        if redirect.followed and redirect.final:
            result.redirected_to = redirect.final
            result.add_stage(StageResult("redirect", "followed", redirect.reason,
                                         {"final": redirect.final}))
            return redirect.final
        if redirect.reason and "not shortened" not in redirect.reason:
            result.warnings.append(redirect.reason)
        return url

    def _check_feeds(self, host: str, result: ScanResult) -> FeedState:
        from findphish.services.live_intelligence import check_domain

        if not self.settings.use_live_feeds:
            result.feed_state = FeedState.NOT_CHECKED
            result.add_stage(StageResult("live lists", "not_checked",
                                         "the live lists were switched off"))
            return result.feed_state
        try:
            lookup = check_domain(host, self.settings.cache_dir,
                                   offline=self.settings.offline)
        except Exception as error:
            result.feed_state = FeedState.UNAVAILABLE
            result.add_stage(StageResult("live lists", "unavailable", str(error)))
            return result.feed_state

        result.feed_state = FeedState(lookup.state)
        result.add_stage(StageResult("live lists", lookup.state, lookup.reason,
                                     {"feeds": lookup.feeds}))
        return result.feed_state

    def _check_domain_age(self, host: str, result: ScanResult) -> None:
        from findphish.services.domain_age import age_rule

        if not self.settings.use_domain_age:
            result.domain_age_state = "not_checked"
            result.add_stage(StageResult("domain age", "not_checked",
                                         "the domain age was switched off"))
            return
        try:
            age = age_rule(host, days=self.settings.recent_domain_days,
                           cached_only=self.settings.offline,
                           cache_dir=self.settings.cache_dir)
        except Exception as error:
            result.domain_age_state = "unavailable"
            result.add_stage(StageResult("domain age", "unavailable", str(error)))
            return

        result.domain_age_state = "found" if age.get("looked_up") else "unavailable"
        result.domain_age_days = age.get("age")
        detail = age.get("reason", "")
        if age.get("too_new"):
            detail = f"{detail}, which is very recent for a real site"
        result.add_stage(StageResult("domain age", result.domain_age_state, detail,
                                     {"age_days": age.get("age"),
                                      "too_new": bool(age.get("too_new")),
                                      "source": age.get("source", "unknown")}))

    def _check_passive_dns(self, host: str, result: ScanResult) -> None:
        from findphish.services.passive_dns import lookup

        if not self.settings.use_passive_dns:
            result.pdns_state = "not_checked"
            result.add_stage(StageResult("passive dns", "not_checked",
                                         "passive DNS was switched off"))
            return
        try:
            found = lookup(host, self.settings.cache_dir,
                           offline=self.settings.offline)
        except Exception as error:
            result.pdns_state = "unavailable"
            result.add_stage(StageResult("passive dns", "unavailable", str(error)))
            return

        result.pdns_state = found.state
        result.pdns_age_days = found.age_days
        result.add_stage(StageResult("passive dns", found.state, found.reason,
                                     {"age_days": found.age_days,
                                      "addresses": found.addresses[:5],
                                      "recently_seen": found.recently_seen}))

    # ---- the whole check --------------------------------------------
    def scan(self, url: str, explain: bool = False) -> ScanResult:
        """Check one link."""
        settings = self.settings
        result = ScanResult(url=url)

        validation = validate_url(url)
        if not validation.valid:
            result.verdict = Verdict.INVALID
            result.invalid_reason = validation.reason
            result.display_url = url
            return result

        working = validation.normalised
        result.host = validation.host
        result.display_url = (redact_url(working) if settings.redact_urls
                              else working)

        working = self._follow_redirect(working, result)
        result.host = validate_url(working).host or result.host

        # the model
        try:
            score = float(self.model.predict_proba(
                feature_frame([working]))[0][1])
        except Exception as error:
            result.verdict = Verdict.UNKNOWN
            result.model_state = "unavailable"
            result.add_stage(StageResult("model", "unavailable", str(error)))
            result.warnings.append("the model could not be used")
            return result
        result.model_score = score
        result.model_state = "scored"
        result.add_stage(StageResult("model", "scored",
                                     f"the model gave the link a score of {score:.1%}",
                                     {"score": round(score, 4)}))

        self._check_feeds(result.host, result)
        self._check_domain_age(result.host, result)
        self._check_passive_dns(result.host, result)

        result.verdict = self._overall(result)
        result.advice = advice_for(result.verdict)
        result.unavailable_checks = self._unavailable(result)
        if result.verdict is Verdict.PHISHING:
            result.warnings.append("do not open this link")
        elif result.verdict is Verdict.SUSPICIOUS:
            result.warnings.append("check where this link came from before opening it")
        else:
            result.warnings.append(
                "a low score is not a promise that the link is safe")
        return result

    def _overall(self, result: ScanResult) -> Verdict:
        """Work out the final answer from every stage.

        The evidence is not all of the same strength. A domain on a live
        list of phishing hosts, or a link the model is very sure about, is
        enough to call a link phishing. A domain that is merely new, or a
        host name that was seen for the first time recently, is a hint and
        not proof, so on its own it only lifts the answer to suspicious.
        """
        # A live list of domains that are serving phishing right now is
        # the one source that can say a link is phishing by itself.
        if result.feed_state is FeedState.LISTED:
            return Verdict.PHISHING

        score = result.model_score or 0.0
        if score >= self.settings.phishing_threshold:
            return Verdict.PHISHING

        # Supporting evidence. Each of these is a reason to be careful,
        # not a reason to be certain.
        supporting = []
        if any(stage.name == "domain age"
               and stage.data.get("too_new") for stage in result.stages):
            supporting.append("the domain was registered very recently")
        if any(stage.name == "passive dns"
               and stage.data.get("recently_seen") for stage in result.stages):
            supporting.append("the host name was only first seen recently")

        if supporting:
            result.supporting_evidence = list(supporting)
            # The model already thought it was worth a look, so the weak
            # signal is what turns that into a firm answer. On its own it
            # only makes the link suspicious.
            if score >= self.settings.suspicious_threshold:
                return Verdict.PHISHING
            return Verdict.SUSPICIOUS

        if score >= self.settings.suspicious_threshold:
            return Verdict.SUSPICIOUS
        return Verdict.SAFE

    def _unavailable(self, result: ScanResult) -> list[str]:
        """Which checks could not be made, so the answer can say so.

        A link that was only judged by the model is not the same as a
        link that was also checked against every list, and the output has
        to make that difference visible.
        """
        missing = []
        for stage in result.stages:
            if stage.state in ("unavailable", "not_checked"):
                missing.append(stage.name)
        return missing

    def scan_many(self, urls: list[str]) -> list[ScanResult]:
        """Check a list of links, scoring them all in one go."""
        results = []
        for url in urls:
            results.append(self.scan(url))
        return results
