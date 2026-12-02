"""Evaluation helpers for probability quality and URL-shape slices.

These functions report how scores behave; they do not turn an uncalibrated
model score into a probability. Calibration must be fitted on a dedicated
calibration split and validated on independent data.
"""
from __future__ import annotations

from collections import defaultdict
from math import isfinite
from urllib.parse import urlsplit


def calibration_report(labels, scores, n_bins: int = 10) -> dict:
    """Return Brier score, expected calibration error and reliability bins."""
    if len(labels) != len(scores) or not labels:
        raise ValueError("labels and scores must have the same non-zero length")
    if n_bins < 1:
        raise ValueError("n_bins must be at least 1")
    pairs = []
    for label, score in zip(labels, scores, strict=True):
        if label not in (0, 1, False, True):
            raise ValueError("labels must contain only 0 and 1")
        value = float(score)
        if not isfinite(value) or not 0.0 <= value <= 1.0:
            raise ValueError("scores must be finite values between 0 and 1")
        pairs.append((int(label), value))
    brier = sum((score - label) ** 2 for label, score in pairs) / len(pairs)
    buckets = [[] for _ in range(n_bins)]
    for label, score in pairs:
        buckets[min(int(score * n_bins), n_bins - 1)].append((label, score))
    bins = []
    weighted_error = 0.0
    for index, bucket in enumerate(buckets):
        if not bucket:
            continue
        mean_score = sum(score for _, score in bucket) / len(bucket)
        observed_rate = sum(label for label, _ in bucket) / len(bucket)
        weighted_error += len(bucket) / len(pairs) * abs(mean_score - observed_rate)
        bins.append({
            "lower": round(index / n_bins, 4),
            "upper": round((index + 1) / n_bins, 4),
            "count": len(bucket),
            "mean_score": round(mean_score, 4),
            "observed_positive_rate": round(observed_rate, 4),
        })
    return {
        "method": "diagnostic_only_no_calibration_transform_applied",
        "n_samples": len(pairs),
        "brier_score": round(brier, 4),
        "expected_calibration_error": round(weighted_error, 4),
        "bins": bins,
    }


def url_shape_bucket(url: str) -> str:
    """Group a URL by whether it has a path and/or query string."""
    parts = urlsplit(str(url))
    has_path = parts.path not in ("", "/")
    has_query = bool(parts.query)
    if has_path and has_query:
        return "path_and_query"
    if has_path:
        return "path_only"
    if has_query:
        return "query_only"
    return "bare_domain"


def evaluate_url_shapes(urls, labels, scores, threshold: float = 0.45) -> dict:
    """Report false-positive and phishing detection rates by URL shape."""
    if not (len(urls) == len(labels) == len(scores)) or not urls:
        raise ValueError("urls, labels and scores must have the same non-zero length")
    if not 0.0 <= float(threshold) <= 1.0:
        raise ValueError("threshold must be between 0 and 1")
    groups = defaultdict(list)
    for url, label, score in zip(urls, labels, scores, strict=True):
        if label not in (0, 1, False, True):
            raise ValueError("labels must contain only 0 and 1")
        value = float(score)
        if not isfinite(value) or not 0.0 <= value <= 1.0:
            raise ValueError("scores must be finite values between 0 and 1")
        groups[url_shape_bucket(url)].append((int(label), value >= threshold))
    report = {}
    for shape, rows in sorted(groups.items()):
        positives = sum(label for label, _ in rows)
        negatives = len(rows) - positives
        tp = sum(label == 1 and predicted for label, predicted in rows)
        fp = sum(label == 0 and predicted for label, predicted in rows)
        fn = positives - tp
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / positives if positives else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        report[shape] = {
            "n_samples": len(rows), "safe_links": negatives, "phishing_links": positives,
            "false_positives": fp,
            "false_positive_rate": round(fp / negatives, 4) if negatives else None,
            "true_positives": tp, "false_negatives": fn,
            "recall": round(recall, 4) if positives else None,
            "precision": round(precision, 4), "f1": round(f1, 4),
            "threshold": float(threshold),
        }
    return report
