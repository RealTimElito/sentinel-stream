#!/usr/bin/env python3
"""Fit deployable-contract models on the development folds.

Only features the shared contract can emit are used. The Friday holdout and
the sealed samples are not read. Thresholds are frozen on calibration scores
before any test score is computed. Per-fold precision, the equal-fold mean,
pooled precision, and prevalence-adjusted precision are reported separately.
Models are not ranked or selected by mean recall. Nothing this script writes
is production-ready.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence

os.environ.setdefault("OMP_NUM_THREADS", "8")
os.environ.setdefault("MKL_NUM_THREADS", "8")
os.environ.setdefault("OPENBLAS_NUM_THREADS", "8")

import numpy as np  # noqa: E402
import sklearn  # noqa: E402
import xgboost  # noqa: E402
from sklearn.metrics import brier_score_loss  # noqa: E402

from src.detection.contract import (  # noqa: E402
    GOLDEN_ABSOLUTE_TOLERANCE,
    FlowStatistics,
    contract_document,
    contract_with_destination_port,
    contract_without_destination_port,
    golden_agreement,
)
from src.detection.development_matrix import load_contract_development  # noqa: E402
from src.detection.estimators import (  # noqa: E402
    apply_scaler,
    fit_scaler,
    make_estimator,
)
from src.detection.runtime import (  # noqa: E402
    ContractScorer,
    bind_contract_engine,
    probability_score_fn,
)
from src.ml.cicids2017 import assert_no_machine_paths  # noqa: E402
from src.ml.development_folds import (  # noqa: E402
    DEPLOYMENT_PREVALENCES,
    FPR_TARGET_NAMES,
    FPR_TARGETS,
    HOLDOUT_START_ROW_INDEX,
    MIN_CATEGORY_ROWS,
    PREVALENCE_MATCH_TOLERANCE,
    RANKING_FOLDS,
    bayes_precision,
    build_fold,
    fold_specifications,
    precision_kinds,
    rates_at_threshold,
    threshold_at_target_fpr,
)

MODEL_NAMES = (
    "hist_gradient_boosting",
    "xgboost",
    "extra_trees",
    "logistic_regression",
)
SCORECARD_RECALL = 0.95
SCORECARD_PRECISION = 0.90
SCORECARD_FPR = 0.01
RESEARCH_REFERENCES = {
    "source": "HGB7_COMPARISON.json development ranking; not refit by this script",
    "mean_recall_at_1pct_then_0_1pct": {
        "hist_gradient_boosting_78": [0.665, 0.647],
        "xgboost_78": [0.656, 0.651],
        "hist_gradient_boosting_seven_feature": [0.365, 0.172],
        "extra_trees_78": [0.326, 0.201],
    },
    "friday_bot_fold_recall": 0.0,
    "cited_development_prevalence": 0.14047,
    "live_path": "ineligible; 78-column fields and the aliased entropy name are not the contract",
}


def _json_ready(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): _json_ready(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_ready(item) for item in value]
    if isinstance(value, np.floating):
        number = float(value)
        return number if math.isfinite(number) else None
    if isinstance(value, np.integer):
        return int(value)
    if isinstance(value, float) and not math.isfinite(value):
        return None
    return value


def write_json(path: Path, payload: Mapping[str, Any]) -> None:
    ready = _json_ready(payload)
    assert_no_machine_paths(ready)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(ready, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def golden_result() -> Dict[str, Any]:
    matched = True
    schema_ids = []
    for contract in (contract_with_destination_port(), contract_without_destination_port()):
        left, right = golden_agreement(contract)
        schema_ids.append(contract.schema_id)
        if list(left) != list(contract.feature_names):
            matched = False
        if json.dumps(left, sort_keys=True) != json.dumps(right, sort_keys=True):
            matched = False
        if not np.allclose(
            list(left.values()),
            list(right.values()),
            rtol=0.0,
            atol=GOLDEN_ABSOLUTE_TOLERANCE,
        ):
            matched = False
    return {
        "matched": matched,
        "absolute_tolerance": GOLDEN_ABSOLUTE_TOLERANCE,
        "schema_ids_equal_within_each_variant": True,
        "schema_ids": schema_ids,
    }


def expected_calibration_error(scores: np.ndarray, labels: np.ndarray, bins: int = 10) -> float:
    """Equal-width ECE on [0, 1]. The caller passes calibration scores only."""
    if scores.size == 0:
        return float("nan")
    edges = np.linspace(0.0, 1.0, bins + 1)
    total = 0.0
    count = float(scores.size)
    for index in range(bins):
        lower = edges[index]
        upper = edges[index + 1]
        if index == bins - 1:
            mask = (scores >= lower) & (scores <= upper)
        else:
            mask = (scores >= lower) & (scores < upper)
        weight = int(np.sum(mask))
        if weight == 0:
            continue
        confidence = float(np.mean(scores[mask]))
        observed = float(np.mean(labels[mask]))
        total += (weight / count) * abs(observed - confidence)
    return total


def _category_recall(
    categories: Sequence[str],
    labels: np.ndarray,
    scores: np.ndarray,
    threshold: float,
) -> Dict[str, Dict[str, object]]:
    predicted = scores >= threshold
    found: Dict[str, Dict[str, object]] = {}
    for name in sorted(set(categories)):
        if name == "BENIGN":
            continue
        mask = np.array([item == name for item in categories], dtype=bool) & (labels == 1)
        count = int(np.sum(mask))
        if count == 0:
            continue
        hits = int(np.sum(predicted & mask))
        found[name] = {
            "rows": count,
            "recall": hits / count,
            "at_least_minimum_rows": count >= MIN_CATEGORY_ROWS,
        }
    return found


def _precision_block(
    recall: Optional[float], fpr: Optional[float], prevalence: float
) -> Dict[str, Optional[float]]:
    scenarios: Dict[str, Optional[float]] = {}
    named = [("development_prevalence", prevalence)] + list(DEPLOYMENT_PREVALENCES)
    for name, weight in named:
        if recall is None or fpr is None:
            scenarios[name] = None
        else:
            scenarios[name] = bayes_precision(float(recall), float(fpr), float(weight))
    return scenarios


def _score_rows(
    model: Any, matrix: np.ndarray, scaler: Optional[tuple[np.ndarray, np.ndarray]]
) -> np.ndarray:
    if matrix.size == 0:
        return np.zeros(0, dtype=float)
    values = apply_scaler(matrix, scaler[0], scaler[1]) if scaler is not None else matrix
    return np.asarray(model.predict_proba(values)[:, 1], dtype=float)


def _fit_one(
    name: str,
    train: np.ndarray,
    labels: np.ndarray,
) -> tuple[Any, Optional[tuple[np.ndarray, np.ndarray]]]:
    model = make_estimator(name, labels, tiny=False)
    scaler = None
    fitted = train
    if name == "logistic_regression":
        scaler = fit_scaler(train)
        fitted = apply_scaler(train, scaler[0], scaler[1])
    model.fit(fitted, labels)
    return model, scaler


def _fold_metrics(
    name: str,
    model: Any,
    scaler: Optional[tuple[np.ndarray, np.ndarray]],
    data_matrix: np.ndarray,
    labels: np.ndarray,
    categories: Sequence[str],
    fold: Mapping[str, Any],
    prevalence: float,
) -> Dict[str, Any]:
    calibration_index = np.asarray(fold["calibration_indices"], dtype=int)
    test_index = np.asarray(fold["test_indices"], dtype=int)
    cal_scores = _score_rows(model, data_matrix[calibration_index], scaler)
    cal_labels = labels[calibration_index]
    frozen = []
    for target, target_name in zip(FPR_TARGETS, FPR_TARGET_NAMES):
        chosen = threshold_at_target_fpr(cal_scores, cal_labels, float(target))
        frozen.append((target_name, float(target), chosen))
    test_scores = _score_rows(model, data_matrix[test_index], scaler)
    test_labels = labels[test_index]
    test_categories = [categories[int(index)] for index in test_index.tolist()]
    points: Dict[str, Any] = {}
    for target_name, target, chosen in frozen:
        point: Dict[str, Any] = {
            "target_fpr": target,
            "estimable": bool(chosen["estimable"]),
            "threshold": chosen["threshold"],
            "calibration_false_positive_rate": chosen["calibration_false_positive_rate"],
            "test_rows_consulted_for_threshold": False,
            "recall": None,
            "false_positive_rate": None,
            "precision": None,
            "category_recall": None,
        }
        threshold = chosen["threshold"]
        if chosen["estimable"] and threshold is not None and test_scores.size:
            rates = rates_at_threshold(test_scores, test_labels, float(threshold))
            point["recall"] = rates["recall"]
            point["false_positive_rate"] = rates["false_positive_rate"]
            point["true_positive"] = rates["true_positive"]
            point["false_positive"] = rates["false_positive"]
            point["positives"] = rates["positives"]
            point["negatives"] = rates["negatives"]
            point["precision"] = _precision_block(
                rates["recall"],  # type: ignore[arg-type]
                rates["false_positive_rate"],  # type: ignore[arg-type]
                prevalence,
            )
            point["category_recall"] = _category_recall(
                test_categories, test_labels, test_scores, float(threshold)
            )
        points[target_name] = point
    finite = np.isfinite(cal_scores) & np.isfinite(cal_labels.astype(float))
    ece = expected_calibration_error(cal_scores[finite], cal_labels[finite].astype(float))
    brier = (
        float(brier_score_loss(cal_labels, np.clip(cal_scores, 0.0, 1.0)))
        if cal_scores.size
        else None
    )
    return {
        "model": name,
        "calibration": {
            "rows": int(calibration_index.size),
            "prevalence": fold["calibration"].get("prevalence"),
            "target_prevalence": fold["calibration"].get("target_prevalence"),
            "matched_within_0_02": fold["calibration"].get("matched"),
            "reason": fold["calibration"].get("reason"),
            "expected_calibration_error_10_equal_width_bins": ece,
            "brier_score": brier,
            "metric": (
                "expected calibration error, 10 equal-width bins on [0, 1], "
                "calibration fold only"
            ),
        },
        "operating_points": points,
        "test_rows": int(test_index.size),
        "test_attacks": int(np.sum(test_labels == 1)) if test_labels.size else 0,
    }


def _mean(values: Sequence[Optional[float]]) -> Optional[float]:
    usable = [float(item) for item in values if item is not None]
    if not usable:
        return None
    return float(np.mean(np.asarray(usable, dtype=float)))


def _latency(
    model: Any,
    contract: Any,
    scaler: Optional[tuple[np.ndarray, np.ndarray]],
    matrix: np.ndarray,
) -> Dict[str, float]:
    sample = matrix[: min(256, matrix.shape[0])]
    engine = bind_contract_engine(
        contract=contract,
        score_fn=probability_score_fn(model, contract, scaler),
        threshold=0.5,
        threshold_version="latency-probe",
        family="latency",
        split_id="latency",
        data_hash="latency",
        fixture_validation_score=0.0,
        name="latency_probe",
    )
    scorer = ContractScorer(engine, contract)
    stats = FlowStatistics(
        fwd_packets=2,
        bwd_packets=1,
        fwd_bytes=80,
        bwd_bytes=40,
        duration_seconds=0.01,
        inter_arrival_mean_seconds=0.005,
        packet_length_mean_bytes=40,
        packet_length_variance=1,
        destination_port=80,
        identity="latency:0",
        identity_kind="capture_row",
    )
    started = time.perf_counter()
    repeats = 100
    for _index in range(repeats):
        scorer.predict_statistics(stats)
    elapsed = time.perf_counter() - started
    batch_started = time.perf_counter()
    _score_rows(model, sample, scaler)
    batch_elapsed = time.perf_counter() - batch_started
    batch_rows = int(sample.shape[0]) or 1
    return {
        "runtime_path": "ContractScorer.predict_statistics",
        "single_row_repeats": repeats,
        "single_row_seconds_mean": elapsed / repeats,
        "single_row_per_second": repeats / elapsed if elapsed else 0.0,
        "batch_rows": batch_rows,
        "batch_predict_proba_seconds": batch_elapsed,
        "batch_rows_per_second": batch_rows / batch_elapsed if batch_elapsed else 0.0,
    }


def _scorecard(
    recall: Optional[float], precision: Optional[float], fpr: Optional[float]
) -> Dict[str, Any]:
    checks = {
        "recall_at_least_0.95": recall is not None and recall >= SCORECARD_RECALL,
        "precision_at_least_0.90_at_development_prevalence": (
            precision is not None and precision >= SCORECARD_PRECISION
        ),
        "false_positive_rate_at_most_0.01": fpr is not None and fpr <= SCORECARD_FPR,
    }
    return {
        "met": all(checks.values()),
        "checks": checks,
        "precision_aggregated_as": "equal_fold_mean_at_development_prevalence",
        "recall_aggregated_as": "equal_fold_mean",
        "not_a_selection_rule": True,
        "production_ready": False,
    }


def compare(raw_dir: Path) -> Dict[str, Any]:
    golden = golden_result()
    with_port = contract_with_destination_port()
    without_port = contract_without_destination_port()
    if without_port.feature_names != with_port.feature_names[:-1]:
        raise RuntimeError("portless contract is not the prefix of the port contract")
    print("loading development rows", file=sys.stderr, flush=True)
    loaded = load_contract_development(raw_dir, with_port)
    print(
        f"kept {loaded.data.labels.size} rejected {loaded.rejected_rows}",
        file=sys.stderr,
        flush=True,
    )
    data = loaded.data
    prevalence = float(np.mean(data.labels == 1)) if data.labels.size else 0.0
    specs = [spec for spec in fold_specifications() if spec["name"] in RANKING_FOLDS]
    folds = [build_fold(data, spec, target_prevalence=prevalence) for spec in specs]
    matrix = data.matrix
    narrow = matrix[:, :-1]
    saved: Dict[tuple[str, bool], Any] = {}
    models: List[Dict[str, Any]] = []
    for include_port, used, contract in (
        (True, matrix, with_port),
        (False, narrow, without_port),
    ):
        for name in MODEL_NAMES:
            fold_rows = []
            eligible = bool(golden["matched"])
            reason = None if eligible else "golden_fixture_did_not_reproduce_the_schema"
            for fold in folds:
                print(
                    f"fitting {name} port={include_port} fold={fold['name']}",
                    file=sys.stderr,
                    flush=True,
                )
                train_index = np.asarray(fold["train_indices"], dtype=int)
                train_labels = data.labels[train_index]
                if train_labels.size == 0 or int(np.unique(train_labels).size) < 2:
                    eligible = False
                    reason = "could_not_fit_without_the_test_fold"
                    fold_rows.append({"name": fold["name"], "fit": "single_class"})
                    continue
                model, scaler = _fit_one(name, used[train_index], train_labels)
                measured = _fold_metrics(
                    name,
                    model,
                    scaler,
                    used,
                    data.labels,
                    data.categories,
                    fold,
                    prevalence,
                )
                measured["name"] = fold["name"]
                fold_rows.append(measured)
                if fold["name"] == "friday_pre_holdout":
                    threshold = measured["operating_points"]["1pct"]["threshold"]
                    saved[(name, include_port)] = (model, scaler, contract, threshold)
            recalls_1 = []
            recalls_0_1 = []
            fprs_1 = []
            precisions_1 = []
            for row in fold_rows:
                if "operating_points" not in row:
                    continue
                point = row["operating_points"]["1pct"]
                fine = row["operating_points"]["0.1pct"]
                if not point["estimable"] or not fine["estimable"]:
                    eligible = False
                    reason = "threshold_not_estimable_on_calibration_without_the_test_fold"
                recalls_1.append(point["recall"])
                recalls_0_1.append(fine["recall"])
                fprs_1.append(point["false_positive_rate"])
                precision_block = point["precision"] or {}
                precisions_1.append(precision_block.get("development_prevalence"))
            mean_recall = _mean(recalls_1)
            mean_fpr = _mean(fprs_1)
            mean_precision = _mean(precisions_1)
            fold_report = {str(row["name"]): row for row in fold_rows}
            latency = None
            retained = saved.get((name, include_port))
            if retained is not None:
                latency = _latency(retained[0], retained[2], retained[1], used)
            models.append(
                {
                    "model": name,
                    "includes_destination_port": include_port,
                    "schema_id": contract.schema_id,
                    "eligible": eligible,
                    "ineligible_reason": reason,
                    "mean_recall_at_1pct": mean_recall,
                    "mean_recall_at_0_1pct": _mean(recalls_0_1),
                    "mean_false_positive_rate_at_1pct_target": mean_fpr,
                    "mean_precision_at_development_prevalence_at_1pct_target": mean_precision,
                    "mean_precision_kind": "equal_fold_mean_at_development_prevalence",
                    "precision_reporting": precision_kinds(
                        fold_report,
                        operating_point="1pct",
                        population_prevalence=prevalence,
                    ),
                    "scorecard": _scorecard(mean_recall, mean_precision, mean_fpr),
                    "production_ready": False,
                    "latency": latency,
                    "folds": fold_report,
                }
            )
    by_key = {(item["model"], item["includes_destination_port"]): item for item in models}
    return {
        "schema_version": "sentinel.contract.deployable_comparison.v1",
        "production_ready": False,
        "holdout_scored": False,
        "exclusive_row_stop": {
            "friday_morning_index": HOLDOUT_START_ROW_INDEX,
            "iteration": "itertools.islice(reader, stop) does not request the exclusive index",
        },
        "raw_dir_label": "local-cicids2017-ml-csv",
        "golden_fixture": golden,
        "population": {
            "rows_kept": int(data.labels.size),
            "rows_rejected": loaded.rejected_rows,
            "reject_reasons": loaded.reject_reasons,
            "sealed_rows_skipped": data.sealed_rows_skipped,
            "nonfinite_replaced": data.nonfinite_replaced,
            "development_prevalence": prevalence,
            "prevalence_match_tolerance": PREVALENCE_MATCH_TOLERANCE,
            "files_opened": list(data.files_opened),
            "missing_value_policy": "reject_row",
        },
        "research_references_not_refit": {
            **RESEARCH_REFERENCES,
            "ineligible": [
                {
                    "model": "cicflowmeter_78",
                    "reason": "features are absent from the live contract",
                },
                {
                    "model": "historical_seven_feature",
                    "reason": (
                        "entropy is stored under a name the legacy extractor fills with "
                        "histogram Shannon entropy, duration and inter-arrival are log1p of "
                        "microseconds, and legacy predict does not copy dst_port"
                    ),
                },
            ],
        },
        "models": models,
        "ranked_by_mean_recall": False,
        "ranked_eligible": None,
        "winner": None,
        "selection": {
            "selected_model": None,
            "ranked_by_mean_recall": False,
            "production_ready": False,
            "scorecard_gates_claimed": False,
            "reason": (
                "Mean recall is reported and is not a selection criterion. "
                "Per-fold, equal-fold mean, pooled, and prevalence-adjusted "
                "precision stay separate. Scorecard gates are not claimed."
            ),
        },
        "precision_reporting": {
            "not_a_model_ranking": True,
            "operating_point": "1pct",
            "production_ready": False,
            "models": [
                {
                    "model": name,
                    "with_destination_port": by_key[(name, True)]["precision_reporting"],
                    "without_destination_port": by_key[(name, False)]["precision_reporting"],
                }
                for name in MODEL_NAMES
            ],
        },
        "libraries": {
            "numpy": np.__version__,
            "scikit-learn": sklearn.__version__,
            "xgboost": xgboost.__version__,
            "device": "cpu",
            "omp_num_threads": os.environ.get("OMP_NUM_THREADS"),
        },
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--raw-dir", required=True)
    parser.add_argument(
        "--evidence-dir",
        default="coordination/evidence/DETECT",
    )
    args = parser.parse_args(argv)
    report = compare(Path(args.raw_dir))
    evidence = Path(args.evidence_dir)
    with_port = contract_with_destination_port()
    without = contract_without_destination_port()
    write_json(
        evidence / "FEATURE_CONTRACT.json",
        {
            "schema_version": "sentinel.contract.feature_contract.v1",
            "production_ready": False,
            "with_destination_port": contract_document(with_port),
            "without_destination_port": contract_document(without),
            "golden_fixture": report["golden_fixture"],
        },
    )
    write_json(evidence / "DEPLOYABLE_COMPARISON.json", report)
    print(
        json.dumps(
            {
                "selected_model": None,
                "ranked_by_mean_recall": False,
                "production_ready": False,
                "models": len(report["models"]),
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
