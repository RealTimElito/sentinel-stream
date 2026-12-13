#!/usr/bin/env python3
"""Refit the published 80k development fold with LogisticRegression C=1.0.

Does not open the Friday holdout or the rows after each file's last selected
index. Does not overwrite eval/cicids2017_tabular_baselines.json or
eval/cicids2017_validation.json.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, Mapping

import numpy as np
import sklearn
from sklearn.linear_model import LogisticRegression

from scripts.compare_tabular_baselines import (
    fit_isolation_forest_scores,
    fit_supervised_scores,
    ranking_scores,
    select_operational_threshold,
)
from src.ml.cicids2017 import assert_no_machine_paths
from src.ml.development_folds import (
    HISTORICAL_VALIDATION_SHA256,
    REPRO_ABSOLUTE_TOLERANCE,
    assert_published_geometry,
    historical_development_sample_ids,
    id_digest,
    load_selected_rows,
)

EVIDENCE = Path("coordination/evidence/DETECT")
HISTORICAL_TABLE = Path("eval/cicids2017_tabular_baselines.json")
VALIDATION = Path("eval/cicids2017_validation.json")
MODEL_SEED = 7


def _json_default(value: object) -> object:
    if isinstance(value, np.floating):
        return float(value)
    if isinstance(value, np.integer):
        return int(value)
    raise TypeError(f"cannot serialize {type(value)}")


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _alpha_versus_c() -> Dict[str, Any]:
    """On sklearn 1.10, alpha=1 is defined as the old C=1 penalty."""
    rng = np.random.default_rng(0)
    matrix = rng.normal(size=(40, 3))
    labels = np.array([0] * 20 + [1] * 20)
    version = tuple(int(part) for part in sklearn.__version__.split(".")[:2])
    if version < (1, 10):
        model = LogisticRegression(C=1.0, solver="lbfgs", max_iter=200, random_state=0)
        model.fit(matrix, labels)
        return {
            "sklearn": sklearn.__version__,
            "alpha_parameter_available": False,
            "ci_constructor": "C=1.0",
            "constructed": True,
            "note": "sklearn 1.9 has no alpha parameter. C=1.0 is the constructor used here.",
        }
    with_alpha = LogisticRegression(alpha=1.0, solver="lbfgs", max_iter=200, random_state=0)
    with_c = LogisticRegression(C=1.0, solver="lbfgs", max_iter=200, random_state=0)
    with_alpha.fit(matrix, labels)
    with_c.fit(matrix, labels)
    gap = float(np.max(np.abs(with_alpha.coef_ - with_c.coef_)))
    return {
        "sklearn": sklearn.__version__,
        "alpha_parameter_available": True,
        "alpha_1_equals_C_1_on_this_draw": gap <= 1e-8,
        "max_abs_coefficient_gap": gap,
        "note": (
            "sklearn 1.10 documents that alpha=1/C matches the old C. "
            "alpha=1.0 and C=1.0 are the same penalty on this draw."
        ),
    }


def _metrics(labels: np.ndarray, scores: np.ndarray) -> Dict[str, Any]:
    choice = select_operational_threshold(scores[0], labels[0])
    threshold = float(choice["threshold"])
    predicted = scores[1] >= threshold
    positive = labels[1] == 1
    negative = labels[1] == 0
    true_positive = int(np.sum(predicted & positive))
    false_positive = int(np.sum(predicted & negative))
    predicted_positive = true_positive + false_positive
    positives = int(np.sum(positive))
    negatives = int(np.sum(negative))
    ranking = ranking_scores(labels[1], scores[1])
    return {
        "precision": true_positive / predicted_positive if predicted_positive else 0.0,
        "recall": true_positive / positives if positives else 0.0,
        "false_positive_rate": false_positive / negatives if negatives else 0.0,
        "pr_auc": ranking["pr_auc"],
        "roc_auc": ranking["roc_auc"],
        "threshold_selected_on": "development_calibration",
    }


def _compare(
    measured: Mapping[str, Mapping[str, Any]], historical: Mapping[str, Any]
) -> Dict[str, Any]:
    rows = []
    equivalent = True
    for name, metrics in measured.items():
        past = next(item for item in historical["development_test_table"] if item["model"] == name)
        gaps = {}
        for key, tolerance in REPRO_ABSOLUTE_TOLERANCE.items():
            gap = abs(float(metrics[key]) - float(past[key]))
            gaps[key] = gap
            if gap > tolerance:
                equivalent = False
        rows.append(
            {
                "model": name,
                "absolute_gaps": gaps,
                "within_tolerance": all(
                    gap <= REPRO_ABSOLUTE_TOLERANCE[key] for key, gap in gaps.items()
                ),
            }
        )
    return {"within_predeclared_tolerance": equivalent, "models": rows}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--raw-dir", required=True)
    args = parser.parse_args()
    before = {
        "validation": _sha256(VALIDATION),
        "historical_table": _sha256(HISTORICAL_TABLE),
    }
    if before["validation"] != HISTORICAL_VALIDATION_SHA256:
        raise SystemExit("historical validation file hash changed before the repro run")
    assert_published_geometry()
    samples = historical_development_sample_ids()
    for name, expected_length in (
        ("fit", 80000),
        ("development_calibration", 20000),
        ("development_test", 40000),
    ):
        if len(samples[name]) != expected_length:
            raise SystemExit(f"{name} sample size drifted")
        if id_digest(samples[name]) is None:
            raise SystemExit(name)
    ordered = samples["fit"] + samples["development_calibration"] + samples["development_test"]
    matrix, labels, _categories, _names = load_selected_rows(Path(args.raw_dir), ordered)
    fit_end = 80000
    calibration_end = 100000
    parts = {
        "fit": (matrix[:fit_end], labels[:fit_end]),
        "calibration": (matrix[fit_end:calibration_end], labels[fit_end:calibration_end]),
        "test": (matrix[calibration_end:], labels[calibration_end:]),
    }
    measured: Dict[str, Any] = {}
    for name in ("logistic_regression", "xgboost", "extra_trees", "hist_gradient_boosting"):
        print("repro", name, sklearn.__version__, flush=True)
        calibration_scores, test_scores, _spec = fit_supervised_scores(
            name,
            parts["fit"][0],
            parts["fit"][1],
            parts["calibration"][0],
            parts["test"][0],
            seed=MODEL_SEED,
            tiny=False,
        )
        measured[name] = _metrics(
            (parts["calibration"][1], parts["test"][1]),
            (calibration_scores, test_scores),
        )
    print("repro isolation_forest", flush=True)
    isolation_calibration, isolation_test, _spec = fit_isolation_forest_scores(
        parts["fit"][0],
        parts["calibration"][0],
        parts["test"][0],
        seed=MODEL_SEED,
        tiny=False,
    )
    measured["isolation_forest"] = _metrics(
        (parts["calibration"][1], parts["test"][1]),
        (isolation_calibration, isolation_test),
    )
    historical = json.loads(HISTORICAL_TABLE.read_text(encoding="utf-8"))
    comparison = _compare(measured, historical)
    payload = {
        "schema_version": "sentinel.cicids2017.repro_sklearn.v1",
        "sklearn": sklearn.__version__,
        "logistic_regression_constructor": "C=1.0",
        "historical_table_sha256": before["historical_table"],
        "historical_validation_sha256": _sha256(VALIDATION),
        "historical_file_rewritten": False,
        "holdout_scored": False,
        "alpha_versus_c": _alpha_versus_c(),
        "measured": measured,
        "comparison_to_published_development_fold": comparison,
        "predeclared_absolute_tolerance": dict(REPRO_ABSOLUTE_TOLERANCE),
    }
    assert_no_machine_paths(payload)
    version_tag = sklearn.__version__.replace(".", "_")
    path = EVIDENCE / f"REPRO_SKLEARN_{version_tag}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(payload, indent=2, sort_keys=True, default=_json_default) + "\n",
        encoding="utf-8",
    )
    sibling = None
    for candidate in EVIDENCE.glob("REPRO_SKLEARN_*.json"):
        if candidate.name != path.name and candidate.name != "REPRO_SKLEARN_VERDICT.json":
            sibling = candidate
    if sibling is not None:
        other = json.loads(sibling.read_text(encoding="utf-8"))
        verdict = {
            "schema_version": "sentinel.cicids2017.repro_sklearn_verdict.v1",
            "files": sorted([path.name, sibling.name]),
            "both_within_tolerance_of_historical": bool(
                payload["comparison_to_published_development_fold"]["within_predeclared_tolerance"]
                and other["comparison_to_published_development_fold"][
                    "within_predeclared_tolerance"
                ]
            ),
            "historical_validation_sha256": _sha256(VALIDATION),
            "historical_table_sha256": _sha256(HISTORICAL_TABLE),
            "historical_files_rewritten": False,
        }
        (EVIDENCE / "REPRO_SKLEARN_VERDICT.json").write_text(
            json.dumps(verdict, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    after = _sha256(VALIDATION)
    if after != before["validation"] or _sha256(HISTORICAL_TABLE) != before["historical_table"]:
        raise SystemExit("a historical measurement file changed during the repro run")
    print("repro_complete", path.name, comparison["within_predeclared_tolerance"], flush=True)


if __name__ == "__main__":
    sys.exit(main())
