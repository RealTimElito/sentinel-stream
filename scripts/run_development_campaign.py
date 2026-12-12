#!/usr/bin/env python3
"""Fit the frozen development-fold protocol and write new evidence files.

The manifest is flushed before the first model fit. The Friday holdout is not
opened. Thresholds are computed from calibration scores before test scores.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence

import numpy as np
from sklearn.ensemble import ExtraTreesClassifier, HistGradientBoostingClassifier
from sklearn.metrics import average_precision_score, roc_auc_score
from xgboost import XGBClassifier

from src.ml.cicids2017 import assert_no_machine_paths
from src.ml.development_folds import (
    DEPLOYMENT_PREVALENCES,
    FIT_ROW_CAP,
    FPR_TARGET_NAMES,
    FPR_TARGETS,
    MIN_CATEGORY_ROWS,
    PORT_HOLDOUT_RECALL_RATIO,
    PORT_RECALL_DROP_LIMIT,
    RANKING_FOLDS,
    SEVEN_FEATURE_NAMES,
    bayes_precision,
    build_fold,
    drop_named_column,
    fold_specifications,
    id_digest,
    load_development_matrix,
    meets_target_fpr,
    pipeline_gap,
    rates_at_threshold,
    seven_feature_matrix,
    static_protocol,
    threshold_at_target_fpr,
)

CAMPAIGN_JOBS = 8
MODEL_SEED = 7
EVIDENCE_DIR = Path("coordination/evidence/DETECT")
PRIMARY_MODELS = ("hgb7", "hgb_full", "xgboost", "extra_trees")
NO_PORT_TWIN = {"hgb7": "hgb7_no_port", "hgb_full": "hgb_full_no_port"}


def _json_default(value: object) -> object:
    if isinstance(value, np.ndarray):
        return value.tolist()
    if isinstance(value, np.floating):
        return float(value)
    if isinstance(value, np.integer):
        return int(value)
    raise TypeError(f"cannot serialize {type(value)}")


def write_json(path: Path, payload: Mapping[str, Any]) -> None:
    assert_no_machine_paths(payload)
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2, sort_keys=True, default=_json_default)
    path.write_text(text + "\n", encoding="utf-8")
    with path.open("rb") as handle:
        os.fsync(handle.fileno())


def _positive_weight(labels: np.ndarray) -> float:
    positive = int(np.sum(labels == 1))
    negative = int(labels.size - positive)
    if positive == 0:
        return 1.0
    return float(negative) / float(positive)


def fit_model(name: str, matrix: np.ndarray, labels: np.ndarray) -> Any:
    if name == "hist_gradient_boosting":
        model = HistGradientBoostingClassifier(
            max_iter=200,
            learning_rate=0.08,
            max_depth=8,
            max_leaf_nodes=31,
            early_stopping=False,
            class_weight="balanced",
            random_state=MODEL_SEED,
        )
    elif name == "xgboost":
        model = XGBClassifier(
            n_estimators=200,
            max_depth=6,
            learning_rate=0.1,
            subsample=0.8,
            colsample_bytree=0.8,
            objective="binary:logistic",
            tree_method="hist",
            device="cpu",
            n_jobs=CAMPAIGN_JOBS,
            random_state=MODEL_SEED,
            scale_pos_weight=_positive_weight(labels),
            eval_metric="logloss",
            verbosity=0,
        )
    elif name == "extra_trees":
        model = ExtraTreesClassifier(
            n_estimators=100,
            max_depth=16,
            min_samples_leaf=2,
            max_features="sqrt",
            class_weight="balanced_subsample",
            n_jobs=CAMPAIGN_JOBS,
            random_state=MODEL_SEED,
        )
    else:
        raise ValueError(name)
    model.fit(matrix, labels)
    return model


def _ranking(labels: np.ndarray, scores: np.ndarray) -> Dict[str, Optional[float]]:
    if labels.size == 0 or int(labels.min()) == int(labels.max()):
        return {"pr_auc": None, "roc_auc": None}
    return {
        "pr_auc": float(average_precision_score(labels, scores)),
        "roc_auc": float(roc_auc_score(labels, scores)),
    }


def _mean_std(values: Sequence[float]) -> Dict[str, Optional[float]]:
    if not values:
        return {"mean": None, "std": None, "min": None, "max": None, "folds": 0}
    array = np.asarray(values, dtype=float)
    std = float(array.std(ddof=1)) if array.size > 1 else None
    return {
        "mean": float(array.mean()),
        "std": std,
        "min": float(array.min()),
        "max": float(array.max()),
        "folds": int(array.size),
    }


def _precision_block(
    recall: Optional[float],
    false_positive_rate: Optional[float],
    population_prevalence: float,
) -> Dict[str, Optional[float]]:
    scenarios: List[tuple[str, float]] = [("development_population", population_prevalence)]
    scenarios.extend(DEPLOYMENT_PREVALENCES)
    output: Dict[str, Optional[float]] = {}
    for name, prevalence in scenarios:
        if recall is None or false_positive_rate is None:
            output[name] = None
        else:
            output[name] = bayes_precision(recall, false_positive_rate, prevalence)
    return output


def score_frozen_thresholds(
    calibration_scores: np.ndarray,
    calibration_labels: np.ndarray,
    test_scores: np.ndarray,
    test_labels: np.ndarray,
    test_categories: Sequence[str],
    population_prevalence: float,
) -> Dict[str, Any]:
    """Freeze every threshold before the test rates are computed."""
    frozen = []
    for target, name in zip(FPR_TARGETS, FPR_TARGET_NAMES):
        frozen.append(
            (name, target, threshold_at_target_fpr(calibration_scores, calibration_labels, target))
        )
    points = []
    for name, target, choice in frozen:
        if not choice["estimable"]:
            points.append(
                {
                    "fpr_name": name,
                    "target_fpr": target,
                    "estimable": False,
                    "minimum_achievable_fpr": choice["minimum_achievable_fpr"],
                    "calibration_benign_rows": choice["calibration_benign_rows"],
                    "threshold_selected_on": "development_calibration",
                    "test_rows_consulted_for_threshold": False,
                }
            )
            continue
        rates = rates_at_threshold(test_scores, test_labels, float(choice["threshold"]))
        empirical = rates["false_positive_rate"]
        recall = rates["recall"]
        points.append(
            {
                "fpr_name": name,
                "target_fpr": target,
                "estimable": True,
                "threshold": choice["threshold"],
                "calibration_false_positive_rate": choice["calibration_false_positive_rate"],
                "calibration_benign_rows": choice["calibration_benign_rows"],
                "minimum_achievable_fpr": choice["minimum_achievable_fpr"],
                "test_recall": recall,
                "test_false_positive_rate": empirical,
                "test_positives": rates["positives"],
                "test_negatives": rates["negatives"],
                "meets_target_fpr": meets_target_fpr(
                    None if empirical is None else float(empirical),
                    target,
                    int(rates["negatives"]),
                ),
                "precision_at_prevalence": _precision_block(
                    None if recall is None else float(recall),
                    None if empirical is None else float(empirical),
                    population_prevalence,
                ),
                "threshold_selected_on": "development_calibration",
                "test_rows_consulted_for_threshold": False,
            }
        )
    categories: Dict[str, Any] = {}
    counts = Counter(test_categories)
    for category, rows in sorted(counts.items()):
        mask = np.asarray([item == category for item in test_categories], dtype=bool)
        per_target = []
        for name, target, choice in frozen:
            if not choice["estimable"]:
                per_target.append({"fpr_name": name, "estimable": False})
                continue
            rates = rates_at_threshold(
                test_scores[mask],
                test_labels[mask],
                float(choice["threshold"]),
            )
            per_target.append(
                {
                    "fpr_name": name,
                    "estimable": True,
                    "recall": rates["recall"],
                    "positives": rates["positives"],
                    "too_few_attack_rows": category != "BENIGN"
                    and int(rates["positives"]) < MIN_CATEGORY_ROWS,
                }
            )
        categories[category] = {"rows": rows, "operating_points": per_target}
    return {
        "operating_points": points,
        "categories": categories,
        "ranking": _ranking(test_labels, test_scores),
    }


def _view(kind: str, matrices: Mapping[str, np.ndarray], indices: np.ndarray) -> np.ndarray:
    return matrices[kind][indices]


def evaluate_variant(
    model_name: str,
    kind: str,
    fold: Mapping[str, Any],
    labels: np.ndarray,
    categories: Sequence[str],
    matrices: Mapping[str, np.ndarray],
    population_prevalence: float,
) -> Dict[str, Any]:
    train_idx = fold["train_indices"]
    calibration_idx = fold["calibration_indices"]
    test_idx = fold["test_indices"]
    train_labels = labels[train_idx]
    if train_idx.size == 0 or calibration_idx.size == 0 or test_idx.size == 0:
        return {"status": "empty_partition", "fitted": False}
    if int(np.unique(train_labels).size) < 2:
        return {"status": "single_class_train", "fitted": False, "train_rows": int(train_idx.size)}
    model = fit_model(model_name, _view(kind, matrices, train_idx), train_labels)
    calibration_scores = model.predict_proba(_view(kind, matrices, calibration_idx))[:, 1]
    # Thresholds are frozen before any test score is requested.
    frozen_probe = [
        threshold_at_target_fpr(calibration_scores, labels[calibration_idx], target)
        for target in FPR_TARGETS
    ]
    if any(item["test_rows_consulted"] for item in frozen_probe):
        raise RuntimeError("threshold function reported test access")
    test_matrix = _view(kind, matrices, test_idx)
    test_scores = model.predict_proba(test_matrix)[:, 1]
    scored = score_frozen_thresholds(
        calibration_scores,
        labels[calibration_idx],
        test_scores,
        labels[test_idx],
        [categories[int(index)] for index in test_idx.tolist()],
        population_prevalence,
    )
    permutation = None
    if fold["name"] == "wednesday_late" and kind in {"full", "seven"}:
        shuffled = test_matrix.copy()
        column = 3 if kind == "seven" else 0
        generator = np.random.default_rng(MODEL_SEED)
        shuffled[:, column] = generator.permutation(shuffled[:, column])
        shuffled_scores = model.predict_proba(shuffled)[:, 1]
        base = next(point for point in scored["operating_points"] if point["fpr_name"] == "1pct")
        if base.get("estimable") and base.get("threshold") is not None:
            permuted = rates_at_threshold(
                shuffled_scores, labels[test_idx], float(base["threshold"])
            )
            base_recall = base.get("test_recall")
            permuted_recall = permuted["recall"]
            drop = None
            if base_recall is not None and permuted_recall is not None:
                drop = float(base_recall) - float(permuted_recall)
            permutation = {
                "fold": "wednesday_late",
                "column": "dst_port" if kind == "seven" else "Destination Port",
                "recall_at_frozen_1pct": permuted_recall,
                "recall_drop": drop,
            }
    return {
        "status": "fit",
        "fitted": True,
        "train_rows": int(train_idx.size),
        "train_attacks": int(np.sum(train_labels == 1)),
        "calibration_rows": int(calibration_idx.size),
        "test_rows": int(test_idx.size),
        "operating_points": scored["operating_points"],
        "categories": scored["categories"],
        "ranking": scored["ranking"],
        "destination_port_permutation": permutation,
    }


def _point(result: Mapping[str, Any], fpr_name: str) -> Optional[Mapping[str, Any]]:
    if result.get("status") != "fit":
        return None
    for point in result["operating_points"]:
        if point["fpr_name"] == fpr_name:
            return point
    return None


def _recall(result: Mapping[str, Any], fpr_name: str) -> Optional[float]:
    point = _point(result, fpr_name)
    if point is None or not point.get("estimable"):
        return None
    value = point.get("test_recall")
    return None if value is None else float(value)


def summarize_models(
    results: Mapping[str, Mapping[str, Mapping[str, Any]]],
) -> List[Dict[str, Any]]:
    rows = []
    for model in PRIMARY_MODELS:
        record: Dict[str, Any] = {"model": model, "fpr": {}}
        for fpr_name in FPR_TARGET_NAMES:
            recalls = []
            meets = []
            precisions: Dict[str, List[float]] = {}
            for fold_name in RANKING_FOLDS:
                point = _point(results[model][fold_name], fpr_name)
                if point is None or not point.get("estimable"):
                    meets.append(False)
                    continue
                if point.get("test_recall") is not None:
                    recalls.append(float(point["test_recall"]))
                meets.append(bool(point["meets_target_fpr"]))
                for key, value in point["precision_at_prevalence"].items():
                    if value is not None:
                        precisions.setdefault(key, []).append(float(value))
            record["fpr"][fpr_name] = {
                "recall": _mean_std(recalls),
                "meets_target_on_every_ranking_fold": all(meets) if meets else False,
                "precision_mean": {
                    key: _mean_std(values)["mean"] for key, values in precisions.items()
                },
            }
        rows.append(record)
    return rows


def apply_demotions(
    results: Mapping[str, Mapping[str, Mapping[str, Any]]],
    gap: Mapping[str, Any],
) -> List[Dict[str, Any]]:
    demotions = []
    for model in PRIMARY_MODELS:
        reasons = [
            "not_reproducible_by_the_live_feature_extractor",
            "csv_feature_recipe_differs_from_extract_flow_features",
        ]
        if model in {"hgb_full", "xgboost", "extra_trees"}:
            reasons.append("uses_cicflowmeter_columns_the_extractor_does_not_emit")
        if model == "hgb7":
            reasons.append("entropy_uses_packet_length_variance_absent_from_the_extractor")
            reasons.append("dst_port_is_not_copied_into_features_by_predict")
        twin = NO_PORT_TWIN.get(model)
        if twin is not None:
            with_port = [
                value
                for value in (_recall(results[model][fold], "1pct") for fold in RANKING_FOLDS)
                if value is not None
            ]
            without = [
                value
                for value in (_recall(results[twin][fold], "1pct") for fold in RANKING_FOLDS)
                if value is not None
            ]
            if with_port and without:
                drop = float(np.mean(with_port) - np.mean(without))
                if drop > PORT_RECALL_DROP_LIMIT:
                    reasons.append("destination_port_ablation_drop")
        permutation = results[model]["wednesday_late"].get("destination_port_permutation")
        if permutation and permutation.get("recall_drop") is not None:
            if float(permutation["recall_drop"]) > PORT_RECALL_DROP_LIMIT:
                reasons.append("destination_port_permutation_drop")
        later = _recall(results[model]["wednesday_late"], "1pct")
        held = _recall(results[model]["port_mod4"], "1pct")
        if (
            later is not None
            and held is not None
            and later > 0.0
            and held < PORT_HOLDOUT_RECALL_RATIO * later
        ):
            reasons.append("held_out_port_bucket_does_not_generalize")
        one_percent = results[model]
        meets = all(
            bool((_point(one_percent[fold], "1pct") or {}).get("meets_target_fpr"))
            for fold in RANKING_FOLDS
            if _point(one_percent[fold], "1pct") is not None
        )
        estimable = all(
            bool((_point(one_percent[fold], "1pct") or {}).get("estimable"))
            for fold in RANKING_FOLDS
        )
        if not estimable or not meets:
            reasons.append("does_not_meet_1pct_fpr_on_every_ranking_fold")
        demotions.append(
            {
                "model": model,
                "pipeline_deployable": False,
                "reasons": reasons,
                "missing_live_fields_sample": list(gap["missing_from_live_extractor"][:12]),
                "missing_live_field_count": len(list(gap["missing_from_live_extractor"])),
            }
        )
    return demotions


def rare_ports(labels: np.ndarray, ports: np.ndarray) -> List[Dict[str, Any]]:
    """Descriptive attack rates by destination port. Not an input to thresholds."""
    finite = np.isfinite(ports)
    keys = np.floor(ports[finite]).astype(np.int64)
    y = labels[finite]
    order = np.argsort(keys, kind="mergesort")
    keys = keys[order]
    y = y[order]
    splits = np.flatnonzero(np.diff(keys)) + 1
    bounds = [0] + [int(item) for item in splits] + [int(keys.size)]
    rows = []
    for start, end in zip(bounds, bounds[1:]):
        count = end - start
        if count < 30:
            continue
        attacks = int(np.sum(y[start:end] == 1))
        rate = attacks / count
        if rate >= 0.95:
            rows.append({"destination_port": int(keys[start]), "rows": count, "attack_rate": rate})
    rows.sort(key=lambda item: (-int(item["rows"]), int(item["destination_port"])))
    return rows[:25]


def category_inventory(categories: Sequence[str]) -> Dict[str, Any]:
    counts = dict(Counter(categories))
    observed = sorted(name for name in counts if name != "BENIGN")
    refused = [
        {
            "category": "DDoS",
            "reason": "The entire Friday afternoon DDoS capture is inside the sealed time holdout.",
        },
        {
            "category": "PortScan",
            "reason": (
                "Friday-WorkingHours-Afternoon-PortScan is an environment holdout. "
                "No DATA_SPEC authorizes it as development data."
            ),
        },
        {
            "category": "Infiltration",
            "reason": (
                "Thursday-WorkingHours-Afternoon-Infilteration is an environment holdout. "
                "No DATA_SPEC authorizes it as development data."
            ),
        },
    ]
    too_few = [
        {"category": name, "rows": counts[name], "reason": "fewer than 20 development rows"}
        for name in observed
        if counts[name] < MIN_CATEGORY_ROWS
    ]
    return {
        "observed_attack_categories": observed,
        "development_counts": counts,
        "refused": refused,
        "too_few_in_development_population": too_few,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--raw-dir", required=True)
    parser.add_argument("--index-only", action="store_true")
    args = parser.parse_args()
    evidence = EVIDENCE_DIR
    protocol = static_protocol()
    print("loading development matrix", flush=True)
    data = load_development_matrix(Path(args.raw_dir))
    print(
        f"stored={data.labels.size} prevalence={data.prevalence:.6f} "
        f"skipped_sealed={data.sealed_rows_skipped}",
        flush=True,
    )
    folds = []
    for spec in fold_specifications():
        print(f"assign {spec['name']}", flush=True)
        folds.append(build_fold(data, spec, target_prevalence=data.prevalence))
    manifest = {
        "protocol": protocol,
        "files_opened": data.files_opened,
        "sealed_rows_skipped": data.sealed_rows_skipped,
        "development_rows": int(data.labels.size),
        "development_prevalence": data.prevalence,
        "development_id_sha256": id_digest(data.row_ids),
        "block_counts": dict(Counter(data.assigned_blocks)),
        "category_counts": dict(Counter(data.categories)),
        "nonfinite_replaced": data.nonfinite_replaced,
        "folds": [
            {
                "name": fold["name"],
                "role": fold["role"],
                "train_rows": fold["train_rows"],
                "train_attacks": fold["train_attacks"],
                "test_rows": fold["test_rows"],
                "test_attacks": fold["test_attacks"],
                "calibration": fold["calibration"],
                "group_overlap": fold["group_overlap"],
            }
            for fold in folds
        ],
        "fit_row_cap": FIT_ROW_CAP,
        "holdout_scored": False,
        "sealed_validation_sample_scored": False,
    }
    write_json(evidence / "FOLD_MANIFEST.json", manifest)
    print("MANIFEST_FROZEN", flush=True)
    if args.index_only:
        return
    seven = seven_feature_matrix(data.matrix, data.feature_names)
    full_no_port, _names = drop_named_column(data.matrix, data.feature_names, "Destination Port")
    matrices = {
        "full": data.matrix,
        "full_no_port": full_no_port,
        "seven": seven,
        "seven_no_port": np.delete(seven, 3, axis=1),
    }
    variants = (
        ("hgb7", "hist_gradient_boosting", "seven", True),
        ("hgb7_no_port", "hist_gradient_boosting", "seven_no_port", False),
        ("hgb_full", "hist_gradient_boosting", "full", True),
        ("hgb_full_no_port", "hist_gradient_boosting", "full_no_port", False),
        ("xgboost", "xgboost", "full", True),
        ("extra_trees", "extra_trees", "full", True),
    )
    results: Dict[str, Dict[str, Any]] = {
        name: {} for name, _estimator, _kind, _primary in variants
    }
    for fold in folds:
        for name, estimator, kind, primary in variants:
            if fold["role"] == "port_holdout" and not primary:
                continue
            print(f"fit {name} {fold['name']}", flush=True)
            results[name][fold["name"]] = evaluate_variant(
                estimator,
                kind,
                fold,
                data.labels,
                data.categories,
                matrices,
                data.prevalence,
            )
    gap = pipeline_gap(data.feature_names)
    summary = summarize_models(results)
    demotions = apply_demotions(results, gap)
    inventory = category_inventory(data.categories)
    calibration_payload = {
        "schema_version": "sentinel.cicids2017.calibration_folds.v1",
        "development_prevalence": data.prevalence,
        "precision_formula": protocol["precision_formula"],
        "holdout_scored": False,
        "sealed_validation_sample_scored": False,
        "folds": manifest["folds"],
        "models": results,
        "scorecard_gates_met": False,
    }
    comparison_payload = {
        "schema_version": "sentinel.cicids2017.hgb7_comparison.v1",
        "seven_features": list(SEVEN_FEATURE_NAMES),
        "seven_feature_source": (
            "packet_count and total_bytes are sums of the forward and backward "
            "CSV columns, then log1p. duration, size_mean, and inter_arrival_mean "
            "are log1p of Flow Duration, Packet Length Mean, and Flow IAT Mean. "
            "dst_port is Destination Port. entropy is the Gaussian differential "
            "entropy of Packet Length Variance."
        ),
        "pipeline_gap": gap,
        "summary": summary,
        "demotions": demotions,
        "deployable_models": [],
        "research_order_by_recall_at_1pct_then_0_1pct": sorted(
            summary,
            key=lambda row: (
                (
                    -1.0
                    if row["fpr"]["1pct"]["recall"]["mean"] is None
                    else -float(row["fpr"]["1pct"]["recall"]["mean"])
                ),
                (
                    -1.0
                    if row["fpr"]["0.1pct"]["recall"]["mean"] is None
                    else -float(row["fpr"]["0.1pct"]["recall"]["mean"])
                ),
            ),
        ),
        "categories": inventory,
        "rare_attack_ports_descriptive_only": rare_ports(data.labels, data.ports),
        "scorecard_gates_met": False,
        "holdout_scored": False,
        "tgn_retrained": False,
    }
    write_json(evidence / "CALIBRATION_FOLDS.json", calibration_payload)
    write_json(evidence / "HGB7_COMPARISON.json", comparison_payload)
    print("campaign_complete", flush=True)


if __name__ == "__main__":
    sys.exit(main())
