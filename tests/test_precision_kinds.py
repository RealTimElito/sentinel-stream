"""Precision aggregates recomputed from frozen scores.

Per-fold precision, the equal-fold mean, pooled precision, and
prevalence-adjusted precision are different numbers. This module does not
refit a model, does not retune a threshold, and does not read a CIC CSV.
The historical comparison file stays byte-for-byte.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.ml.development_folds import bayes_precision, precision_kinds

ROOT = Path(__file__).resolve().parents[1]
COMPARISON = ROOT / "coordination" / "evidence" / "DETECT" / "DEPLOYABLE_COMPARISON.json"
PI_0_1 = "deployment_0_1pct"


def _fold(true_positive: int, false_positive: int, positives: int, negatives: int) -> dict:
    recall = true_positive / positives if positives else 0.0
    false_positive_rate = false_positive / negatives if negatives else 0.0
    return {
        "test_rows": positives + negatives,
        "test_attacks": positives,
        "operating_points": {
            "1pct": {
                "estimable": True,
                "recall": recall,
                "false_positive_rate": false_positive_rate,
                "true_positive": true_positive,
                "false_positive": false_positive,
                "positives": positives,
                "negatives": negatives,
            }
        },
    }


def test_precision_kinds_keep_pooled_distinct_from_the_equal_fold_mean() -> None:
    folds = {
        "wednesday_late": _fold(50, 50, 100, 100),
        "thursday_web": _fold(0, 10, 10, 90),
        "friday_pre_holdout": _fold(0, 0, 5, 20),
    }
    report = precision_kinds(folds, operating_point="1pct", population_prevalence=0.14)
    adjusted = report["prevalence_adjusted_precision"]
    assert isinstance(adjusted, dict)
    per_fold = adjusted["per_fold"]
    assert isinstance(per_fold, dict)
    mean = adjusted["equal_fold_mean"]
    pooled = adjusted["pooled"]
    assert isinstance(mean, dict)
    assert isinstance(pooled, dict)
    assert mean[PI_0_1] != pytest.approx(pooled[PI_0_1])
    wednesday = per_fold["wednesday_late"]
    assert isinstance(wednesday, dict)
    assert wednesday[PI_0_1] == pytest.approx(bayes_precision(0.5, 0.5, 0.001))
    empirical = report["per_fold_precision"]
    assert isinstance(empirical, dict)
    wednesday_empirical = empirical["wednesday_late"]
    assert isinstance(wednesday_empirical, dict)
    assert wednesday_empirical["empirical_precision"] == pytest.approx(0.5)
    assert report["not_a_model_ranking"] is True


def _xgboost(report: dict, *, include_port: bool) -> dict:
    found = [
        item
        for item in report["models"]
        if item["model"] == "xgboost" and item["includes_destination_port"] is include_port
    ]
    assert len(found) == 1
    return found[0]


def test_xgboost_prevalence_adjusted_precision_matches_frozen_scores() -> None:
    report = json.loads(COMPARISON.read_text(encoding="utf-8"))
    prevalence = float(report["population"]["development_prevalence"])
    with_port = _xgboost(report, include_port=True)
    without_port = _xgboost(report, include_port=False)
    port_kinds = precision_kinds(
        with_port["folds"],
        operating_point="1pct",
        population_prevalence=prevalence,
    )
    plain_kinds = precision_kinds(
        without_port["folds"],
        operating_point="1pct",
        population_prevalence=prevalence,
    )
    port_adjusted = port_kinds["prevalence_adjusted_precision"]
    plain_adjusted = plain_kinds["prevalence_adjusted_precision"]
    assert isinstance(port_adjusted, dict)
    assert isinstance(plain_adjusted, dict)
    port_folds = port_adjusted["per_fold"]
    plain_folds = plain_adjusted["per_fold"]
    port_mean = port_adjusted["equal_fold_mean"]
    plain_mean = plain_adjusted["equal_fold_mean"]
    port_pooled = port_adjusted["pooled"]
    plain_pooled = plain_adjusted["pooled"]
    assert isinstance(port_folds, dict)
    assert isinstance(plain_folds, dict)
    assert isinstance(port_mean, dict)
    assert isinstance(plain_mean, dict)
    assert isinstance(port_pooled, dict)
    assert isinstance(plain_pooled, dict)
    wednesday = port_folds["wednesday_late"][PI_0_1]
    thursday = port_folds["thursday_web"][PI_0_1]
    friday = port_folds["friday_pre_holdout"][PI_0_1]
    equal_fold = port_mean[PI_0_1]
    pooled = port_pooled[PI_0_1]
    assert round(wednesday * 100, 2) == 19.02
    assert round(thursday * 100, 2) == 1.52
    assert friday == 0.0
    assert round(equal_fold * 100, 2) == 6.85
    assert round(pooled * 100, 2) == 11.74
    assert pooled != pytest.approx(equal_fold)
    for name, value in (
        ("wednesday_late", wednesday),
        ("thursday_web", thursday),
        ("friday_pre_holdout", friday),
    ):
        stored = with_port["folds"][name]["operating_points"]["1pct"]["precision"][PI_0_1]
        assert value == pytest.approx(stored)
    development_mean = port_mean["development_prevalence"]
    assert development_mean == pytest.approx(
        with_port["mean_precision_at_development_prevalence_at_1pct_target"]
    )
    plain_wednesday = plain_folds["wednesday_late"][PI_0_1]
    plain_thursday = plain_folds["thursday_web"][PI_0_1]
    plain_friday = plain_folds["friday_pre_holdout"][PI_0_1]
    plain_equal = plain_mean[PI_0_1]
    plain_pool = plain_pooled[PI_0_1]
    assert round(plain_wednesday * 100, 2) == 4.41
    assert round(plain_thursday * 100, 4) == 0.0185
    assert plain_friday == 0.0
    assert round(plain_equal * 100, 2) == 1.48
    assert round(plain_pool * 100, 2) == 8.23
    script = (ROOT / "scripts" / "compare_deployable_contract.py").read_text(encoding="utf-8")
    assert "precision_kinds(" in script
    assert '"ranked_by_mean_recall": False' in script
    assert '-(item["mean_recall_at_1pct"]' not in script
