"""Tests for calibration diagnostics and URL-shape evaluation."""
import pytest

from findphish.core.evaluation import calibration_report, evaluate_url_shapes, url_shape_bucket


def test_calibration_report_computes_brier_and_ece():
    report = calibration_report([0, 1, 1, 0], [0.1, 0.9, 0.8, 0.2], n_bins=2)
    assert report["brier_score"] == 0.025
    assert report["expected_calibration_error"] == 0.15
    assert report["method"] == "diagnostic_only_no_calibration_transform_applied"


def test_calibration_report_includes_only_nonempty_bins():
    report = calibration_report([0, 1], [0.1, 0.9], n_bins=10)
    assert len(report["bins"]) == 2
    assert sum(item["count"] for item in report["bins"]) == 2


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://example.com", "bare_domain"),
        ("https://example.com/", "bare_domain"),
        ("https://example.com/login", "path_only"),
        ("https://example.com/?next=login", "query_only"),
        ("https://example.com/login?next=home", "path_and_query"),
    ],
)
def test_url_shape_bucket(url, expected):
    assert url_shape_bucket(url) == expected


def test_url_shape_evaluation_reports_false_positive_rate_and_recall():
    result = evaluate_url_shapes(
        ["https://safe.example/", "https://bad.example/login",
         "https://safe.example/?page=1", "https://bad.example/account?verify=1"],
        [0, 1, 0, 1], [0.8, 0.9, 0.1, 0.7], threshold=0.45)
    assert result["bare_domain"]["false_positive_rate"] == 1.0
    assert result["path_only"]["recall"] == 1.0
    assert result["query_only"]["false_positive_rate"] == 0.0
    assert result["path_and_query"]["recall"] == 1.0


@pytest.mark.parametrize(
    ("labels", "scores"),
    [([], []), ([0], [1.1]), ([2], [0.5]), ([0], [float("nan")])],
)
def test_calibration_report_rejects_invalid_inputs(labels, scores):
    with pytest.raises(ValueError):
        calibration_report(labels, scores)


def test_url_shape_evaluation_rejects_mismatched_lengths():
    with pytest.raises(ValueError):
        evaluate_url_shapes(["https://example.com"], [0], [])


def test_url_shape_evaluation_returns_null_recall_without_positive_examples():
    result = evaluate_url_shapes(["https://safe.example"], [0], [0.1])
    assert result["bare_domain"]["recall"] is None
    assert result["bare_domain"]["false_positive_rate"] == 0.0
