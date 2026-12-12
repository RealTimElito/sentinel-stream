"""Metric audits for validation-only detection. The samples are synthetic.

``eval/cicids2017_validation.json`` stays the historical measurement. These
tests do not score the Friday-morning holdout and do not recompute that file.
"""

import hashlib
import json
from pathlib import Path

import numpy as np
import pytest
from sklearn.metrics import average_precision_score, roc_auc_score

from src.ml.validation_measurement import (
    _validation_metrics,
    assert_same_evaluation_population,
    average_precision,
    bootstrap_interval,
    corrected_average_precision,
    corrected_roc_auc,
    ranking_claim,
    wilson_interval,
)

HISTORICAL_VALIDATION_SHA256 = "0d4ce12f8de1bfca4dd403c3b7c0f8386f5dd39ecd1121a546d3de6fba194a0d"
TIED_LABELS = np.asarray([1, 0, 1, 0, 1], dtype=int)
TIED_SCORES = np.asarray([0.5, 0.5, 0.5, 0.2, 0.2], dtype=float)
TIED_PERMUTATIONS = (
    [0, 1, 2, 3, 4],
    [1, 0, 2, 4, 3],
    [4, 3, 2, 1, 0],
    [2, 0, 4, 1, 3],
    [1, 3, 0, 4, 2],
)


def test_corrected_average_precision_matches_sklearn_on_ties_and_shuffled_rows():
    expected = float(average_precision_score(TIED_LABELS, TIED_SCORES))
    historical = set()
    for order in TIED_PERMUTATIONS:
        permutation = np.asarray(order)
        labels = TIED_LABELS[permutation]
        scores = TIED_SCORES[permutation]
        corrected = corrected_average_precision(labels, scores)
        assert corrected == pytest.approx(expected)
        assert corrected == pytest.approx(float(average_precision_score(labels, scores)))
        historical.add(round(float(average_precision(labels, scores)), 6))
    assert len(historical) > 1


def test_reported_average_precision_matches_sklearn_when_scores_tie():
    rows = _rows(TIED_LABELS, ["BENIGN" if label == 0 else "DoS Hulk" for label in TIED_LABELS])
    metrics = _validation_metrics(rows, TIED_LABELS, TIED_SCORES, 0.5)
    assert metrics["pr_auc_method"] == "corrected_average_precision"
    expected = float(average_precision_score(TIED_LABELS, TIED_SCORES))
    assert metrics["pr_auc"] == pytest.approx(expected)
    order = np.asarray(TIED_PERMUTATIONS[-1])
    shuffled_rows = [rows[int(index)] for index in order]
    shuffled = _validation_metrics(shuffled_rows, TIED_LABELS[order], TIED_SCORES[order], 0.5)
    assert shuffled["pr_auc"] == pytest.approx(metrics["pr_auc"])
    assert average_precision(TIED_LABELS, TIED_SCORES) != pytest.approx(metrics["pr_auc"])


def test_corrected_average_precision_is_undefined_without_a_positive():
    labels = np.asarray([0, 0], dtype=int)
    scores = np.asarray([0.2, 0.4], dtype=float)
    assert corrected_average_precision(labels, scores) is None
    assert average_precision(labels, scores) is None


def test_ranking_claim_is_roc_auc_not_the_mean_score_check():
    labels = np.asarray([1, 1, 1, 0, 0, 0], dtype=int)
    scores = np.asarray([0.1, 0.1, 0.9, 0.2, 0.2, 0.2], dtype=float)
    categories = ["DoS Hulk", "Bot", "Web Attack - XSS", "BENIGN", "BENIGN", "BENIGN"]
    metrics = _validation_metrics(_rows(labels, categories), labels, scores, 0.5)
    assert metrics["mean_score_labeled_positive"] > metrics["mean_score_labeled_negative"]
    claim = ranking_claim(metrics)
    assert claim == metrics["ranking"]
    assert claim["ranking_metric"] == "roc_auc"
    assert claim["roc_auc"] == pytest.approx(float(roc_auc_score(labels, scores)))
    assert claim["roc_auc"] == pytest.approx(corrected_roc_auc(labels, scores))
    assert claim["roc_auc"] < 0.5
    assert claim["positives_rank_above_negatives"] is False
    assert "attacks_rank_above_benign" not in claim
    assert "mean_score_labeled_positive" not in claim
    assert "mean_score_labeled_negative" not in claim
    assert sum(bucket["rows"] for bucket in metrics["per_category"].values()) == labels.size
    assert metrics["per_category"]["BENIGN"]["rows"] == 3
    assert metrics["per_category"]["DoS Hulk"]["labeled_positive"] == 1


def test_compared_models_use_the_same_evaluation_row_ids():
    labels = np.asarray([1, 0, 1], dtype=int)
    categories = ["DoS Hulk", "BENIGN", "Bot"]
    rows = _rows(labels, categories)
    first = _validation_metrics(rows, labels, np.asarray([0.2, 0.9, 0.4]), 0.5)
    second = _validation_metrics(rows, labels, np.asarray([0.8, 0.1, 0.7]), 0.3)
    shared = assert_same_evaluation_population(
        {
            "tgn": first["evaluation_row_ids"],
            "logistic_flow_baseline": second["evaluation_row_ids"],
        }
    )
    assert shared == ["row-0", "row-1", "row-2"]
    assert first["evaluation_population_sha256"] == second["evaluation_population_sha256"]
    reversed_rows = list(reversed(rows))
    reversed_metrics = _validation_metrics(
        reversed_rows,
        labels[::-1],
        np.asarray([0.4, 0.9, 0.2]),
        0.5,
    )
    with pytest.raises(ValueError, match="evaluation row ids differ"):
        assert_same_evaluation_population(
            {
                "tgn": first["evaluation_row_ids"],
                "logistic_flow_baseline": reversed_metrics["evaluation_row_ids"],
            }
        )


def test_evaluation_population_rejects_duplicate_row_ids():
    with pytest.raises(ValueError, match="repeats a row id"):
        assert_same_evaluation_population(
            {"tgn": ["row-0", "row-0"], "logistic_flow_baseline": ["row-0", "row-0"]}
        )


def test_wilson_interval_covers_precision_and_recall_counts():
    interval = wilson_interval(5, 10)
    assert interval is not None
    assert interval["method"] == "wilson"
    assert interval["point"] == pytest.approx(0.5)
    assert interval["low"] == pytest.approx(0.2365930905)
    assert interval["high"] == pytest.approx(0.7634069095)
    assert wilson_interval(0, 0) is None
    labels = np.asarray([1, 0, 1, 0], dtype=int)
    scores = np.asarray([0.9, 0.8, 0.1, 0.2], dtype=float)
    metrics = _validation_metrics(
        _rows(labels, ["DoS Hulk", "BENIGN", "Bot", "BENIGN"]),
        labels,
        scores,
        0.5,
    )
    precision = metrics["uncertainty"]["precision"]
    recall = metrics["uncertainty"]["recall"]
    assert precision["successes"] == metrics["true_positive"]
    assert precision["trials"] == metrics["true_positive"] + metrics["false_positive"]
    assert recall["trials"] == metrics["true_positive"] + metrics["false_negative"]
    assert precision["low"] <= metrics["precision"] <= precision["high"]
    assert recall["low"] <= metrics["recall"] <= recall["high"]
    assert metrics["per_category"]["Bot"]["rows"] == 1


def test_bootstrap_interval_on_a_synthetic_sample():
    labels = np.asarray([0, 0, 0, 0, 1, 1, 1, 1], dtype=int)
    scores = np.asarray([0.05, 0.2, 0.15, 0.1, 0.55, 0.95, 0.6, 0.8], dtype=float)
    report = bootstrap_interval(labels, scores, corrected_roc_auc, resamples=40, seed=1)
    assert report["method"] == "bootstrap_percentile"
    assert report["statistic"] == "corrected_roc_auc"
    assert report["resamples_used"] > 0
    assert report["point"] == pytest.approx(float(roc_auc_score(labels, scores)))
    assert report["low"] <= report["point"] <= report["high"]
    assert 0.0 <= report["low"] <= report["high"] <= 1.0


def test_historical_validation_file_keeps_its_measurement():
    path = Path(__file__).resolve().parents[1] / "eval" / "cicids2017_validation.json"
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    assert digest == HISTORICAL_VALIDATION_SHA256
    report = json.loads(path.read_text(encoding="utf-8"))
    assert report["final_holdout_evaluated"] is False
    assert report["holdout_scored"] is False
    ranking = report["ranking_on_validation"]
    assert ranking["tgn"]["pr_auc"] == pytest.approx(0.018783497704456635)
    assert ranking["tgn"]["attacks_rank_above_benign"] is False
    assert ranking["logistic_flow_baseline"]["pr_auc"] == pytest.approx(0.242914808733212)
    assert "corrected_average_precision" not in path.read_text(encoding="utf-8")


def _rows(labels: np.ndarray, categories: list[str]) -> list[dict[str, object]]:
    rows = []
    for index, (label, category) in enumerate(zip(labels, categories)):
        rows.append(
            {
                "row_id": f"row-{index}",
                "label": int(label),
                "category": category,
            }
        )
    return rows
