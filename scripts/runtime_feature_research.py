#!/usr/bin/env python3
"""Runtime-feature Bot dependence and cross-capture thresholds.

Reads authorized development captures only. Friday morning is scanned by an
iterator that stops before row 78426. Friday DDoS, Infiltration, and PortScan
are not opened. Sealed validation and calibration rows are not features.
Thresholds are frozen before destination test labels are read. Nothing here
is production-ready, and no model is selected on mean recall.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

os.environ.setdefault("OMP_NUM_THREADS", "8")
os.environ.setdefault("MKL_NUM_THREADS", "8")
os.environ.setdefault("OPENBLAS_NUM_THREADS", "8")


def _allow_light_ml_imports() -> None:
    """Import fold helpers without the temporal-graph trainer stack.

    ``src.ml``'s package init loads the trainer, which needs pandas and
    torch-geometric. This measurement uses the fold geometry and the contract
    only. The stubbed quantile helper is not called.
    """
    import sys
    import types
    from pathlib import Path

    if "src.ml" in sys.modules and getattr(sys.modules["src.ml"], "__file__", None):
        return
    root = Path(__file__).resolve().parents[1]
    package = types.ModuleType("src.ml")
    package.__path__ = [str(root / "src" / "ml")]  # type: ignore[attr-defined]
    package.__package__ = "src.ml"
    sys.modules["src.ml"] = package
    if "src.ml.validation_measurement" not in sys.modules:
        stub = types.ModuleType("src.ml.validation_measurement")
        stub.quantile_bounds = lambda count, train_q, val_q: (0, 0)  # type: ignore[attr-defined]
        sys.modules["src.ml.validation_measurement"] = stub


_allow_light_ml_imports()

import numpy as np  # noqa: E402
import sklearn  # noqa: E402
import xgboost  # noqa: E402

from src.detection.bounded_scan import load_bounded_contract_development  # noqa: E402
from src.detection.contract import (  # noqa: E402
    contract_with_destination_port,
    contract_without_destination_port,
)
from src.detection.estimators import apply_scaler, fit_scaler, make_estimator  # noqa: E402
from src.ml.cicids2017 import assert_no_machine_paths  # noqa: E402
from src.ml.development_folds import (  # noqa: E402
    DevelopmentData,
    RANKING_FOLDS,
    bayes_precision,
    build_fold,
    fold_specifications,
    meets_target_fpr,
    rates_at_threshold,
    threshold_at_target_fpr,
)
from tests.test_independent_contract_parity import (  # noqa: E402
    ABSOLUTE_TOLERANCE,
    measured_max_abs_difference,
)

MODEL_NAMES = (
    "hist_gradient_boosting",
    "xgboost",
    "extra_trees",
    "logistic_regression",
)
FOCUS_TARGETS = ((0.001, "0.1pct"), (0.01, "1pct"))
SEPARATION_RECALL = 0.5
RECALL_SHIFT_LIMIT = 0.05
ASSUMED_PREVALENCE = 0.001
SCHEMA_VERSION = "sentinel.runtime_feature_research.v1"

PRESERVED = {
    "source": "deployable comparison and bot-gap measurement; not recomputed as a replacement",
    "schema_with_port": "sentinel.contract.c0fa614f6027ec613980",
    "schema_without_port": "sentinel.contract.8d5a869048c0231fae69",
    "mean_recall_and_achieved_fpr_at_1pct_target": {
        "xgboost_with_port": [0.375, 0.0052],
        "hist_gradient_boosting_with_port": [0.372, 0.0037],
        "extra_trees_with_port": [0.263, 0.0040],
        "hist_gradient_boosting_without_port": [0.262, 0.0076],
        "xgboost_without_port": [0.256, 0.0074],
        "extra_trees_without_port": [0.064, 0.0042],
        "logistic_with_port": [0.014, 0.0156],
        "logistic_without_port": [0.001, 0.0128],
    },
    "friday_bot_recall_every_model": 0.0,
    "wednesday_dos_is_where_port_models_move": True,
    "calibration_mixes": [0.078, 0.117, 0.109],
    "development_prevalence": 0.140,
    "calibration_mixes_left_unmatched": True,
    "xgboost_with_port_precision_at_0_1pct_assumed_prevalence": {
        "wednesday": 0.1902,
        "thursday": 0.0152,
        "friday": 0.0,
        "equal_fold_mean": 0.0685,
        "not_the_overall_figure": "wednesday",
    },
    "bot_rows_in_friday_pre_holdout_test": 122,
    "bot_rows_in_that_fold_training_side": 0,
    "capacity_when_shown_earlier_87_bot_rows": {
        "held_out_bot_rows": 35,
        "hist_gradient_boosting_recall_at_0_1pct": 1.0,
        "rerun_here": False,
    },
    "isolation_forest_and_duration_rules_meet_fpr_targets": False,
    "cicflowmeter_78_column_models": "ineligible research references",
    "production_ready": False,
}


def _json_ready(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): _json_ready(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_ready(item) for item in value]
    if isinstance(value, np.ndarray):
        return _json_ready(value.tolist())
    if isinstance(value, np.floating):
        number = float(value)
        return number if math.isfinite(number) else None
    if isinstance(value, np.integer):
        return int(value)
    if isinstance(value, np.bool_):
        return bool(value)
    if isinstance(value, float) and not math.isfinite(value):
        return None
    return value


def _mean(values: Sequence[Optional[float]]) -> Optional[float]:
    usable = [float(item) for item in values if item is not None and math.isfinite(float(item))]
    if len(usable) != len(values) or not usable:
        return None
    return float(np.mean(np.asarray(usable, dtype=float)))


def _as_index(values: Any) -> np.ndarray:
    return np.asarray(values, dtype=int)


def _fit_one(
    name: str, matrix: np.ndarray, labels: np.ndarray
) -> Tuple[Any, Optional[Tuple[np.ndarray, np.ndarray]]]:
    model = make_estimator(name, labels, tiny=False)
    scaler = None
    fitted = matrix
    if name == "logistic_regression":
        scaler = fit_scaler(matrix)
        fitted = apply_scaler(matrix, scaler[0], scaler[1])
    model.fit(fitted, labels)
    return model, scaler


def _score(
    model: Any, matrix: np.ndarray, scaler: Optional[Tuple[np.ndarray, np.ndarray]]
) -> np.ndarray:
    if matrix.shape[0] == 0:
        return np.zeros(0, dtype=float)
    values = apply_scaler(matrix, scaler[0], scaler[1]) if scaler is not None else matrix
    return np.asarray(model.predict_proba(values)[:, 1], dtype=float)


def _point(
    scores: np.ndarray,
    labels: np.ndarray,
    bot: np.ndarray,
    threshold: float,
    target: float,
    prevalence: float,
) -> Dict[str, Any]:
    rates = rates_at_threshold(scores, labels, float(threshold))
    recall = rates["recall"]
    fpr = rates["false_positive_rate"]
    bot_rows = int(np.sum(bot))
    bot_hits = int(np.sum((scores >= threshold) & bot)) if scores.size else 0
    bot_recall = (bot_hits / bot_rows) if bot_rows else None
    true_positive = int(rates["true_positive"])
    false_positive = int(rates["false_positive"])
    predicted_positive = true_positive + false_positive
    empirical = (true_positive / predicted_positive) if predicted_positive else None
    recall_f = float(recall) if recall is not None else None
    fpr_f = float(fpr) if fpr is not None else None
    meets = meets_target_fpr(fpr_f, target, int(rates["negatives"]))
    return {
        "threshold": float(threshold),
        "target_fpr": target,
        "recall": recall_f,
        "false_positive_rate": fpr_f,
        "meets_target_fpr": bool(meets),
        "true_positive": true_positive,
        "false_positive": false_positive,
        "positives": int(rates["positives"]),
        "negatives": int(rates["negatives"]),
        "bot_rows": bot_rows,
        "bot_recall": bot_recall,
        "empirical_precision_at_fold_mix": empirical,
        "prevalence_adjusted_precision_at_0_1pct": (
            None
            if recall_f is None or fpr_f is None
            else bayes_precision(recall_f, fpr_f, ASSUMED_PREVALENCE)
        ),
        "prevalence_adjusted_precision_at_development_prevalence": (
            None
            if recall_f is None or fpr_f is None
            else bayes_precision(recall_f, fpr_f, prevalence)
        ),
        "test_rows_consulted_for_threshold": False,
        "attack_labels_used_for_threshold": False,
    }


def _precision_summary(named_points: Sequence[Tuple[str, Mapping[str, Any]]]) -> Dict[str, Any]:
    complete = [item for item in named_points if "true_positive" in item[1]]
    per_capture = {
        name: point.get("prevalence_adjusted_precision_at_0_1pct") for name, point in named_points
    }
    values = [per_capture[name] for name, _point in named_points]
    true_positive = sum(int(point["true_positive"]) for _name, point in complete)
    false_positive = sum(int(point["false_positive"]) for _name, point in complete)
    positives = sum(int(point["positives"]) for _name, point in complete)
    negatives = sum(int(point["negatives"]) for _name, point in complete)
    all_captures = len(complete) == len(named_points) and len(named_points) > 0
    pooled_recall = (true_positive / positives) if positives and all_captures else None
    pooled_fpr = (false_positive / negatives) if negatives and all_captures else None
    pooled = None
    if pooled_recall is not None and pooled_fpr is not None:
        pooled = bayes_precision(pooled_recall, pooled_fpr, ASSUMED_PREVALENCE)
    return {
        "prevalence_weight": ASSUMED_PREVALENCE,
        "formula": "precision(pi) = recall * pi / (recall * pi + fpr * (1 - pi))",
        "per_capture": per_capture,
        "equal_capture_mean": _mean(values),
        "pooled_recall": pooled_recall,
        "pooled_false_positive_rate": pooled_fpr,
        "pooled_prevalence_adjusted_precision_at_0_1pct": pooled,
        "a_single_capture_is_not_the_overall_figure": True,
    }


def _save_cache(path: Path, data: DevelopmentData, audit: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(
        path,
        matrix=data.matrix,
        labels=data.labels,
        order_keys=data.order_keys,
        ports=data.ports,
        group_ids=data.group_ids,
        categories=np.asarray(data.categories),
        blocks=np.asarray(data.assigned_blocks),
        feature_names=np.asarray(data.feature_names),
    )
    audit_path = Path(str(path) + ".audit.json")
    audit_path.write_text(
        json.dumps(_json_ready(audit), indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def _load_cache(path: Path) -> Tuple[DevelopmentData, Dict[str, Any]]:
    audit_path = Path(str(path) + ".audit.json")
    audit = json.loads(audit_path.read_text(encoding="utf-8"))
    if audit.get("holdout_requested") is not False:
        raise RuntimeError("cache does not record a closed holdout")
    if int(audit.get("friday_morning_max_row_index_read", -1)) >= 78426:
        raise RuntimeError("cache records a forbidden Friday morning index")
    packed = np.load(path, allow_pickle=False)
    count = int(packed["labels"].shape[0])
    data = DevelopmentData(
        matrix=packed["matrix"],
        feature_names=[str(item) for item in packed["feature_names"].tolist()],
        labels=packed["labels"],
        categories=[str(item) for item in packed["categories"].tolist()],
        row_ids=[""] * count,
        order_keys=packed["order_keys"],
        ports=packed["ports"],
        group_ids=packed["group_ids"],
        assigned_blocks=[str(item) for item in packed["blocks"].tolist()],
        files_opened=[str(item) for item in audit["files_opened"]],
        sealed_rows_skipped=int(audit["sealed_rows_skipped"]),
        nonfinite_replaced=0,
    )
    return data, audit


def _load(raw_dir: Optional[Path], cache: Optional[Path]) -> Tuple[DevelopmentData, Dict[str, Any]]:
    if cache is not None and cache.is_file() and Path(str(cache) + ".audit.json").is_file():
        print("loading cached development matrix", file=sys.stderr, flush=True)
        return _load_cache(cache)
    if raw_dir is None:
        raise SystemExit("a raw directory or an existing cache is required")
    contract = contract_with_destination_port()
    print(
        "scanning development captures with a bounded Friday iterator", file=sys.stderr, flush=True
    )
    data, audit = load_bounded_contract_development(raw_dir, contract)
    if cache is not None:
        _save_cache(cache, data, audit)
    return data, audit


def _bot_mask(categories: Sequence[str]) -> np.ndarray:
    return np.asarray([item == "Bot" for item in categories], dtype=bool)


def _coverage(
    data: DevelopmentData, folds: Mapping[str, Mapping[str, Any]], bot: np.ndarray
) -> Dict[str, Any]:
    by_block: Dict[str, int] = {}
    for block in sorted(set(data.assigned_blocks)):
        mask = np.asarray([item == block for item in data.assigned_blocks], dtype=bool)
        by_block[block] = int(np.sum(bot & mask))
    friday = folds["friday_pre_holdout"]

    def _count(indices: Any) -> int:
        chosen = _as_index(indices)
        return int(np.sum(bot[chosen])) if chosen.size else 0

    train_bot = _count(friday["train_indices"])
    calibration_bot = _count(friday["calibration_indices"])
    test_bot = _count(friday["test_indices"])
    kept = int(np.sum(bot))
    return {
        "kept_bot_rows": kept,
        "by_assigned_block": by_block,
        "friday_pre_holdout": {
            "train": train_bot,
            "calibration": calibration_bot,
            "test": test_bot,
        },
        "bot_groups": int(np.unique(data.group_ids[bot]).size) if kept else 0,
        "all_kept_bot_rows_are_in_the_friday_test": test_bot == kept and train_bot == 0,
        "training_side_has_no_bot": train_bot == 0 and calibration_bot == 0,
    }


def _tail_table(
    matrix: np.ndarray,
    labels: np.ndarray,
    bot: np.ndarray,
    feature_names: Sequence[str],
    calibration: np.ndarray,
    test: np.ndarray,
    prevalence: float,
) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    cal_labels = labels[calibration]
    test_labels = labels[test]
    test_bot = bot[test]
    for column, name in enumerate(feature_names):
        values = matrix[:, column]
        directions: Dict[str, Any] = {}
        for direction, sign in (("high_tail", 1.0), ("low_tail", -1.0)):
            cal_scores = sign * values[calibration]
            operating: Dict[str, Any] = {}
            for target, target_name in FOCUS_TARGETS:
                chosen = threshold_at_target_fpr(cal_scores, cal_labels, target)
                point: Dict[str, Any] = {
                    "estimable": bool(chosen["estimable"]),
                    "threshold": chosen["threshold"],
                    "calibration_false_positive_rate": chosen["calibration_false_positive_rate"],
                    "separates_bot_at_frozen_fpr": False,
                    "direction_fixed_before_bot_labels": True,
                }
                threshold = chosen["threshold"]
                if chosen["estimable"] and threshold is not None:
                    measured = _point(
                        sign * values[test],
                        test_labels,
                        test_bot,
                        float(threshold),
                        target,
                        prevalence,
                    )
                    point.update(measured)
                    bot_recall = measured["bot_recall"]
                    point["separates_bot_at_frozen_fpr"] = bool(
                        bot_recall is not None
                        and bot_recall >= SEPARATION_RECALL
                        and measured["meets_target_fpr"]
                    )
                operating[target_name] = point
            directions[direction] = operating
        rows.append(
            {
                "feature": name,
                "uses_destination_port": name == "dst_port",
                "directions": directions,
            }
        )
    return rows


def _port_rarity(
    ports: np.ndarray,
    labels: np.ndarray,
    bot: np.ndarray,
    calibration: np.ndarray,
    test: np.ndarray,
    prevalence: float,
) -> Dict[str, Any]:
    benign = calibration[labels[calibration] == 0]
    counts: Dict[int, int] = {}
    for port in ports[benign].tolist():
        key = int(port)
        counts[key] = counts.get(key, 0) + 1

    def _score(indices: np.ndarray) -> np.ndarray:
        scored = np.empty(indices.size, dtype=float)
        for position, port in enumerate(ports[indices].tolist()):
            scored[position] = -math.log(counts.get(int(port), 0) + 1.0)
        return scored

    operating: Dict[str, Any] = {}
    cal_scores = _score(calibration)
    test_scores = _score(test)
    for target, target_name in FOCUS_TARGETS:
        chosen = threshold_at_target_fpr(cal_scores, labels[calibration], target)
        point: Dict[str, Any] = {
            "estimable": bool(chosen["estimable"]),
            "separates_bot_at_frozen_fpr": False,
            "uses_destination_port": True,
        }
        threshold = chosen["threshold"]
        if chosen["estimable"] and threshold is not None:
            measured = _point(
                test_scores, labels[test], bot[test], float(threshold), target, prevalence
            )
            point.update(measured)
            bot_recall = measured["bot_recall"]
            point["separates_bot_at_frozen_fpr"] = bool(
                bot_recall is not None
                and bot_recall >= SEPARATION_RECALL
                and measured["meets_target_fpr"]
            )
        operating[target_name] = point
    return {
        "feature": "destination_port_rarity",
        "definition": "negative log of calibration-benign port frequency; unseen ports score 0",
        "operating_points": operating,
    }


def _any_separates(rows: Sequence[Mapping[str, Any]], *, port: bool) -> bool:
    found = False
    for row in rows:
        uses_port = bool(row["uses_destination_port"])
        if uses_port != port:
            continue
        directions = row["directions"]
        for operating in directions.values():
            for point in operating.values():
                if point.get("separates_bot_at_frozen_fpr"):
                    found = True
    return found


def _split_groups(data: DevelopmentData, test_index: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
    first: Dict[int, float] = {}
    groups = data.group_ids[test_index]
    keys = data.order_keys[test_index]
    for group, key in zip(groups.tolist(), keys.tolist()):
        current = first.get(int(group))
        if current is None or float(key) < current:
            first[int(group)] = float(key)
    ordered = sorted(first, key=lambda group: (first[group], group))
    cut = len(ordered) // 2
    source_groups = set(ordered[:cut])
    source_rows: List[int] = []
    held_rows: List[int] = []
    for index, group in zip(test_index.tolist(), groups.tolist()):
        if int(group) in source_groups:
            source_rows.append(int(index))
        else:
            held_rows.append(int(index))
    return np.asarray(source_rows, dtype=int), np.asarray(held_rows, dtype=int)


def _drop_every_tenth_benign(
    indices: np.ndarray,
    labels: np.ndarray,
    order_keys: np.ndarray,
) -> np.ndarray:
    benign = indices[labels[indices] == 0]
    attacks = indices[labels[indices] == 1]
    if benign.size == 0:
        return indices
    order = np.argsort(order_keys[benign], kind="mergesort")
    ordered = benign[order]
    kept = [int(row) for position, row in enumerate(ordered.tolist()) if position % 10 != 9]
    parts = [np.asarray(kept, dtype=int)]
    if attacks.size:
        parts.append(attacks)
    return np.concatenate(parts)


def _survives(base: Mapping[str, Any], shifted: Mapping[str, Any], target: float) -> bool:
    if base.get("recall") is None or shifted.get("recall") is None:
        return False
    if shifted.get("false_positive_rate") is None:
        return False
    fpr_ok = meets_target_fpr(
        float(shifted["false_positive_rate"]),
        target,
        int(shifted["negatives"]),
    )
    recall_ok = abs(float(shifted["recall"]) - float(base["recall"])) <= RECALL_SHIFT_LIMIT
    return bool(fpr_ok and recall_ok)


def _operating_from_scores(
    scores: np.ndarray,
    labels: np.ndarray,
    chosen_labels: np.ndarray,
    threshold_scores: np.ndarray,
    bot: np.ndarray,
    prevalence: float,
) -> Dict[str, Any]:
    points: Dict[str, Any] = {}
    for target, target_name in FOCUS_TARGETS:
        chosen = threshold_at_target_fpr(threshold_scores, chosen_labels, target)
        payload: Dict[str, Any] = {
            "estimable": bool(chosen["estimable"]),
            "calibration_false_positive_rate": chosen["calibration_false_positive_rate"],
            "calibration_benign_rows": chosen["calibration_benign_rows"],
        }
        threshold = chosen["threshold"]
        if chosen["estimable"] and threshold is not None and scores.size:
            payload.update(_point(scores, labels, bot, float(threshold), target, prevalence))
        points[target_name] = payload
    return points


def _fit_matrix(include_port: bool, matrix: np.ndarray) -> np.ndarray:
    if include_port:
        return matrix
    return matrix[:, :-1]


def _disjoint(left: np.ndarray, right: np.ndarray) -> bool:
    if left.size == 0 or right.size == 0:
        return True
    return np.intersect1d(left, right).size == 0


def _model_bundle(
    data: DevelopmentData,
    folds: Mapping[str, Mapping[str, Any]],
    bot: np.ndarray,
    prevalence: float,
) -> Dict[str, Any]:
    wednesday = folds["wednesday_late"]
    train = _as_index(wednesday["train_indices"])
    early_calibration = _as_index(wednesday["calibration_indices"])
    for name in RANKING_FOLDS:
        test = _as_index(folds[name]["test_indices"])
        if not _disjoint(train, test) or not _disjoint(early_calibration, test):
            raise RuntimeError(f"shared training overlaps the {name} test")
    shared: Dict[str, Any] = {}
    official_friday: Dict[str, Any] = {}
    capture_thresholds: Dict[str, Any] = {}
    attack_mix_check: Dict[str, Any] = {}
    for include_port in (True, False):
        used = _fit_matrix(include_port, data.matrix)
        port_key = "with_port" if include_port else "without_port"
        shared[port_key] = {}
        official_friday[port_key] = {}
        capture_thresholds[port_key] = {}
        for model_name in MODEL_NAMES:
            print(f"fitting shared {model_name} {port_key}", file=sys.stderr, flush=True)
            model, scaler = _fit_one(model_name, used[train], data.labels[train])
            cal_scores = _score(model, used[early_calibration], scaler)
            benign_only = early_calibration[data.labels[early_calibration] == 0]
            benign_scores = _score(model, used[benign_only], scaler)
            full_choice = threshold_at_target_fpr(cal_scores, data.labels[early_calibration], 0.01)
            benign_choice = threshold_at_target_fpr(
                benign_scores,
                np.zeros(benign_only.size, dtype=int),
                0.01,
            )
            if model_name == "hist_gradient_boosting" and include_port:
                attack_mix_check = {
                    "model": model_name,
                    "port": True,
                    "target_fpr": 0.01,
                    "threshold_with_attack_rows_present": full_choice["threshold"],
                    "threshold_on_benign_rows_only": benign_choice["threshold"],
                    "equal": full_choice["threshold"] == benign_choice["threshold"],
                    "statement": (
                        "The frozen threshold is a benign quantile. Changing the "
                        "attack mix of calibration does not move it."
                    ),
                }
            capture_scores: Dict[str, Tuple[np.ndarray, np.ndarray]] = {}
            for fold_name in RANKING_FOLDS:
                test = _as_index(folds[fold_name]["test_indices"])
                scores = _score(model, used[test], scaler)
                capture_scores[fold_name] = (test, scores)
                operating = {}
                for target, target_name in FOCUS_TARGETS:
                    chosen = threshold_at_target_fpr(
                        cal_scores, data.labels[early_calibration], target
                    )
                    payload: Dict[str, Any] = {
                        "estimable": bool(chosen["estimable"]),
                        "threshold_source": "wednesday_late_fold_calibration",
                        "threshold": chosen["threshold"],
                    }
                    if chosen["estimable"] and chosen["threshold"] is not None:
                        payload.update(
                            _point(
                                scores,
                                data.labels[test],
                                bot[test],
                                float(chosen["threshold"]),
                                target,
                                prevalence,
                            )
                        )
                    operating[target_name] = payload
                if fold_name not in shared[port_key]:
                    shared[port_key][fold_name] = {}
                shared[port_key][fold_name][model_name] = operating
            capture_thresholds[port_key][model_name] = _capture_transfer(
                data,
                folds,
                bot,
                prevalence,
                capture_scores,
            )
            official_friday[port_key][model_name] = _friday_official(
                data,
                folds["friday_pre_holdout"],
                bot,
                prevalence,
                used,
                model_name,
            )
            shared[port_key]["precision_at_1pct_" + model_name] = _precision_summary(
                [
                    (fold_name, shared[port_key][fold_name][model_name]["1pct"])
                    for fold_name in RANKING_FOLDS
                ]
            )
            shared[port_key]["precision_at_0_1pct_" + model_name] = _precision_summary(
                [
                    (fold_name, shared[port_key][fold_name][model_name]["0.1pct"])
                    for fold_name in RANKING_FOLDS
                ]
            )
    return {
        "shared_early_model": shared,
        "threshold_frozen_on_one_capture": capture_thresholds,
        "friday_fold_models": official_friday,
        "attack_mix_does_not_move_threshold": attack_mix_check,
    }


def _capture_transfer(
    data: DevelopmentData,
    folds: Mapping[str, Mapping[str, Any]],
    bot: np.ndarray,
    prevalence: float,
    capture_scores: Mapping[str, Tuple[np.ndarray, np.ndarray]],
) -> Dict[str, Any]:
    score_of: Dict[int, float] = {}
    for fold_name, (indices, scores) in capture_scores.items():
        for index, score in zip(indices.tolist(), scores.tolist()):
            score_of[int(index)] = float(score)
        del fold_name

    def _gather(indices: np.ndarray) -> np.ndarray:
        return np.asarray([score_of[int(index)] for index in indices.tolist()], dtype=float)

    report: Dict[str, Any] = {}
    splits = {
        name: _split_groups(data, _as_index(folds[name]["test_indices"])) for name in RANKING_FOLDS
    }
    for source in RANKING_FOLDS:
        source_idx, held_idx = splits[source]
        if not _disjoint(source_idx, held_idx):
            raise RuntimeError(f"{source} threshold rows overlap its held-out half")
        source_scores = _gather(source_idx)
        shifted_idx = _drop_every_tenth_benign(source_idx, data.labels, data.order_keys)
        destinations: Dict[str, Any] = {}
        base_points = _operating_from_scores(
            source_scores,
            data.labels[source_idx],
            data.labels[source_idx],
            source_scores,
            bot[source_idx],
            prevalence,
        )
        shifted_points_on_source = _operating_from_scores(
            source_scores,
            data.labels[source_idx],
            data.labels[shifted_idx],
            _gather(shifted_idx),
            bot[source_idx],
            prevalence,
        )
        for destination in RANKING_FOLDS:
            if destination == source:
                eval_idx = held_idx
                role = "source_held_out_half"
            else:
                eval_idx = _as_index(folds[destination]["test_indices"])
                role = "other_capture_full_test"
                if not _disjoint(source_idx, eval_idx):
                    raise RuntimeError(f"{source} threshold overlaps {destination}")
            eval_scores = _gather(eval_idx)
            base = _operating_from_scores(
                eval_scores,
                data.labels[eval_idx],
                data.labels[source_idx],
                source_scores,
                bot[eval_idx],
                prevalence,
            )
            shifted = _operating_from_scores(
                eval_scores,
                data.labels[eval_idx],
                data.labels[shifted_idx],
                _gather(shifted_idx),
                bot[eval_idx],
                prevalence,
            )
            survival = {}
            for _target, target_name in FOCUS_TARGETS:
                target = 0.001 if target_name == "0.1pct" else 0.01
                survival[target_name] = _survives(base[target_name], shifted[target_name], target)
            destinations[destination] = {
                "role": role,
                "rows": int(eval_idx.size),
                "base": base,
                "after_dropping_every_10th_source_benign_row": shifted,
                "shift_survives": survival,
            }
        report[source] = {
            "threshold_rows": int(source_idx.size),
            "threshold_benign_rows": int(np.sum(data.labels[source_idx] == 0)),
            "source_half_is_not_an_fpr_test": True,
            "source_half_operating_point_not_used_as_test_fpr": {
                "base_on_threshold_rows": base_points,
                "shifted_threshold_on_same_rows": shifted_points_on_source,
            },
            "applied_to": destinations,
        }
    return report


def _friday_official(
    data: DevelopmentData,
    fold: Mapping[str, Any],
    bot: np.ndarray,
    prevalence: float,
    used: np.ndarray,
    model_name: str,
) -> Dict[str, Any]:
    print(f"fitting friday-fold {model_name}", file=sys.stderr, flush=True)
    train = _as_index(fold["train_indices"])
    calibration = _as_index(fold["calibration_indices"])
    test = _as_index(fold["test_indices"])
    if int(np.sum(bot[train])) != 0 or int(np.sum(bot[calibration])) != 0:
        raise RuntimeError("friday fold training side contains Bot")
    model, scaler = _fit_one(model_name, used[train], data.labels[train])
    cal_scores = _score(model, used[calibration], scaler)
    test_scores = _score(model, used[test], scaler)
    operating: Dict[str, Any] = {}
    for target, target_name in FOCUS_TARGETS:
        chosen = threshold_at_target_fpr(cal_scores, data.labels[calibration], target)
        payload: Dict[str, Any] = {
            "estimable": bool(chosen["estimable"]),
            "threshold": chosen["threshold"],
            "bot_rows_in_train": int(np.sum(bot[train])),
            "bot_rows_in_calibration": int(np.sum(bot[calibration])),
        }
        if chosen["estimable"] and chosen["threshold"] is not None:
            payload.update(
                _point(
                    test_scores,
                    data.labels[test],
                    bot[test],
                    float(chosen["threshold"]),
                    target,
                    prevalence,
                )
            )
        operating[target_name] = payload
    return operating


def _separation_summary(
    rows: Sequence[Mapping[str, Any]], rarity: Mapping[str, Any]
) -> Dict[str, Any]:
    non_port = _any_separates(rows, port=False)
    port = _any_separates(rows, port=True)
    rarity_separates = any(
        bool(point.get("separates_bot_at_frozen_fpr"))
        for point in rarity["operating_points"].values()
    )
    return {
        "rule": (
            "A feature separates Bot only when a pre-specified tail, thresholded on "
            "calibration benign scores, has Bot recall >= 0.5 and the test "
            "false-positive rate meets the target. The tail is not chosen by Bot recall."
        ),
        "any_non_port_runtime_feature_separates_bot": non_port,
        "destination_port_numeric_tail_separates_bot": port,
        "destination_port_rarity_separates_bot": rarity_separates,
        "negative_result_kept": not non_port,
    }


def _shift_rollup(capture_thresholds: Mapping[str, Any]) -> Dict[str, Any]:
    checked = 0
    survived = 0
    base_meets = 0
    shift_breaks_a_passing_transfer = 0
    for port_key in ("with_port", "without_port"):
        for _model_name, sources in capture_thresholds[port_key].items():
            for source, payload in sources.items():
                for destination, applied in payload["applied_to"].items():
                    if destination == source:
                        continue
                    for target_name, flag in applied["shift_survives"].items():
                        checked += 1
                        survived += int(bool(flag))
                        base_met = bool(applied["base"][target_name].get("meets_target_fpr"))
                        base_meets += int(base_met)
                        if base_met and not flag:
                            shift_breaks_a_passing_transfer += 1
    return {
        "definition": (
            "Drop every 10th source-capture benign row in time order, refreeze the "
            "threshold at the same target, and apply it to each other capture. "
            "It survives when that capture still meets the original false-positive "
            "target and recall moves by at most 0.05."
        ),
        "transferred_points": checked,
        "points_that_survive": survived,
        "points_whose_unshifted_transfer_already_meets_fpr": base_meets,
        "shift_breaks_a_passing_transfer": shift_breaks_a_passing_transfer,
        "survives_on_every_transferred_point": checked > 0 and survived == checked,
        "survives_on_every_transfer_that_already_met_the_target": (
            base_meets > 0 and shift_breaks_a_passing_transfer == 0
        ),
    }


def _markdown(payload: Mapping[str, Any]) -> str:
    coverage = payload["bot_coverage"]
    friday = coverage["friday_pre_holdout"]
    separation = payload["feature_dependence"]["summary"]
    parity = payload["independent_parity"]
    shift = payload["calibration_shift"]
    lines = [
        "# Runtime feature research",
        "",
        "Development rows only. The Friday holdout was not requested. "
        "`production_ready` is false. No model is selected on mean recall.",
        "",
        "## Precision",
        "",
        "Prevalence-adjusted precision at an assumed prevalence of 0.1% is",
        "",
        "`precision(0.001) = recall * 0.001 / (recall * 0.001 + fpr * 0.999)`.",
        "",
        "Per-capture, equal-capture mean, and pooled are different numbers. "
        "The published XGBoost with-port figures at this prevalence are "
        "Wednesday 19.02%, Thursday 1.52%, Friday 0%, and the equal-fold mean "
        "6.85%. Wednesday is not the overall figure.",
        "",
        "## Preserved negatives",
        "",
        "Friday Bot recall of every published deployable model is 0. "
        "All 122 development Bot rows are in the Friday pre-holdout test and "
        "none are in that fold's training side. A model shown the earlier 87 Bot "
        "rows recalls the later 35 groups (full HGB recall 1.0 at 0.1% FPR); "
        "that capacity fit was not rerun. Isolation forest and the earlier "
        "duration rules do not meet the false-positive targets. 78-column "
        "CICFlowMeter models stay ineligible.",
        "",
        "## This measurement",
        "",
        f"Kept Bot rows: {coverage['kept_bot_rows']}. "
        f"Friday fold train/calibration/test Bot rows: "
        f"{friday['train']}/{friday['calibration']}/{friday['test']}.",
        "",
        "Any runtime feature other than destination port separates Bot at a "
        f"frozen low FPR: {separation['any_non_port_runtime_feature_separates_bot']}. "
        "Numeric destination-port tail separates Bot: "
        f"{separation['destination_port_numeric_tail_separates_bot']}. "
        "Port-rarity score separates Bot: "
        f"{separation['destination_port_rarity_separates_bot']}.",
        "",
        "The 10% benign calibration shift survives on every transferred "
        f"point: {shift['survives_on_every_transferred_point']} "
        f"({shift['points_that_survive']} of {shift['transferred_points']}). "
        f"{shift['points_whose_unshifted_transfer_already_meets_fpr']} points "
        "already meet the destination false-positive target before the shift, "
        "and the shift breaks "
        f"{shift['shift_breaks_a_passing_transfer']} of those.",
        "",
        "Independent contract parity maximum absolute difference: "
        f"{parity['maximum_absolute_difference']}.",
        "",
        "## Shared early model at the 1% target",
        "",
        "One model per family is fit on the Wednesday-late training rows. "
        "The threshold is frozen on that fold's earlier-block calibration and "
        "applied to Wednesday, Thursday, and Friday pre-holdout. "
        "Recall is attack recall. Bot recall is separate. FPR is the test rate.",
        "",
        "| Model | Port | Capture | Recall | FPR | Bot recall | Precision at 0.1% |",
        "| --- | --- | --- | ---: | ---: | ---: | ---: |",
    ]
    shared = payload["models"]["shared_early_model"]
    for port_key, port_label in (("with_port", "yes"), ("without_port", "no")):
        for model_name in MODEL_NAMES:
            for fold_name in RANKING_FOLDS:
                point = shared[port_key][fold_name][model_name]["1pct"]
                lines.append(
                    "| {model} | {port} | {fold} | {recall} | {fpr} | {bot} | {precision} |".format(
                        model=model_name,
                        port=port_label,
                        fold=fold_name,
                        recall=_fmt(point.get("recall")),
                        fpr=_fmt(point.get("false_positive_rate")),
                        bot=_fmt(point.get("bot_recall")),
                        precision=_fmt(point.get("prevalence_adjusted_precision_at_0_1pct")),
                    )
                )
    lines.extend(
        [
            "",
            "Equal-capture means of the 0.1% prevalence-adjusted precision for that "
            "shared threshold are in the JSON under `precision_at_1pct_*`. "
            "They are not the published Wednesday 19.02% figure.",
            "",
            "## Official Friday-fold Bot recall",
            "",
            "These models use the Friday fold's own training rows and its own "
            "calibration. Test labels do not choose the threshold.",
            "",
            "| Model | Port | Target | Bot recall | Attack recall | FPR | Meets FPR |",
            "| --- | --- | --- | ---: | ---: | ---: | --- |",
        ]
    )
    friday_models = payload["models"]["friday_fold_models"]
    for port_key, port_label in (("with_port", "yes"), ("without_port", "no")):
        for model_name in MODEL_NAMES:
            for target_name in ("0.1pct", "1pct"):
                point = friday_models[port_key][model_name][target_name]
                lines.append(
                    "| {model} | {port} | {target} | {bot} | {recall} | {fpr} | {meets} |".format(
                        model=model_name,
                        port=port_label,
                        target=target_name,
                        bot=_fmt(point.get("bot_recall")),
                        recall=_fmt(point.get("recall")),
                        fpr=_fmt(point.get("false_positive_rate")),
                        meets=point.get("meets_target_fpr"),
                    )
                )
    lines.extend(
        [
            "",
            "Holdout requested: false. Friday morning maximum row index read: "
            f"{payload['friday_morning_max_row_index_read']}.",
            "",
        ]
    )
    return "\n".join(lines)


def _fmt(value: Any) -> str:
    if value is None:
        return "n/a"
    return f"{float(value):.4f}"


def run(raw_dir: Optional[Path], cache: Optional[Path]) -> Dict[str, Any]:
    contract = contract_with_destination_port()
    other = contract_without_destination_port()
    data, audit = _load(raw_dir, cache)
    if list(data.feature_names) != list(contract.feature_names):
        raise RuntimeError("loaded matrix is not the with-port contract")
    if list(other.feature_names) != list(contract.feature_names[:-1]):
        raise RuntimeError("no-port contract is not the with-port prefix")
    prevalence = float(data.prevalence)
    specs = [spec for spec in fold_specifications() if spec["name"] in RANKING_FOLDS]
    folds = {
        str(spec["name"]): build_fold(data, spec, target_prevalence=prevalence) for spec in specs
    }
    bot = _bot_mask(data.categories)
    friday = folds["friday_pre_holdout"]
    calibration = _as_index(friday["calibration_indices"])
    test = _as_index(friday["test_indices"])
    print("scoring univariate tails", file=sys.stderr, flush=True)
    tails = _tail_table(
        data.matrix,
        data.labels,
        bot,
        data.feature_names,
        calibration,
        test,
        prevalence,
    )
    rarity = _port_rarity(data.ports, data.labels, bot, calibration, test, prevalence)
    print("measuring independent parity", file=sys.stderr, flush=True)
    parity_gap = float(measured_max_abs_difference())
    models = _model_bundle(data, folds, bot, prevalence)
    capture = models["threshold_frozen_on_one_capture"]
    shift = _shift_rollup(capture)
    payload: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "production_ready": False,
        "model_selected": False,
        "selection_rule": "mean recall is not a selection criterion",
        "holdout_requested": False,
        "forbidden_index_requested": False,
        "friday_morning_max_row_index_read": audit["friday_morning_max_row_index_read"],
        "friday_morning_rows_read": audit["friday_morning_rows_read"],
        "files_opened": audit["files_opened"],
        "files_not_opened": audit["files_not_opened"],
        "sealed_rows_skipped": audit["sealed_rows_skipped"],
        "sealed_rows_used_as_features": 0,
        "rejected_rows": audit["rejected_rows"],
        "rejected_bot_rows": audit["rejected_bot_rows"],
        "kept_rows": audit["kept_rows"],
        "development_prevalence": prevalence,
        "libraries": {
            "scikit_learn": sklearn.__version__,
            "xgboost": xgboost.__version__,
            "numpy": np.__version__,
            "omp_num_threads": os.environ.get("OMP_NUM_THREADS"),
            "device": "cpu",
        },
        "precision_definition": {
            "assumed_prevalence": ASSUMED_PREVALENCE,
            "formula": "precision(pi) = recall * pi / (recall * pi + fpr * (1 - pi))",
            "per_capture": "Bayes precision using that capture's recall and FPR",
            "equal_capture_mean": "unweighted mean of the per-capture Bayes precisions",
            "pooled": "one recall and one FPR from concatenated captures, then Bayes",
            "empirical_precision_at_fold_mix": "true positives / predicted positives on that fold",
            "published_xgboost_with_port_at_0_1pct": PRESERVED[
                "xgboost_with_port_precision_at_0_1pct_assumed_prevalence"
            ],
        },
        "preserved_results": PRESERVED,
        "fold_calibration_mix": {
            name: {
                "prevalence": folds[name]["calibration"].get("prevalence"),
                "matched_within_0_02": folds[name]["calibration"].get("matched"),
                "reason": folds[name]["calibration"].get("reason"),
                "rows": folds[name]["calibration"].get("rows"),
            }
            for name in RANKING_FOLDS
        },
        "bot_coverage": _coverage(data, folds, bot),
        "feature_dependence": {
            "summary": _separation_summary(tails, rarity),
            "univariate_tails": tails,
            "destination_port_rarity": rarity,
            "duration_feature": "duration_seconds_log1p",
            "isolation_forest_rerun": False,
        },
        "calibration_shift": shift,
        "models": models,
        "independent_parity": {
            "reference": "tests/test_independent_contract_parity.py",
            "reference_calls_production_math": False,
            "absolute_tolerance": ABSOLUTE_TOLERANCE,
            "maximum_absolute_difference": parity_gap,
            "match": parity_gap <= ABSOLUTE_TOLERANCE,
        },
        "protocol": "coordination/evidence/DETECT/METADATA_DATASET_PROTOCOL.md",
        "cicflowmeter_78_column_models_fit": False,
    }
    ready = _json_ready(payload)
    assert_no_machine_paths(ready)
    return ready


def main() -> None:
    parser = argparse.ArgumentParser(description="Runtime feature research on development rows")
    parser.add_argument("--raw-dir", type=Path)
    parser.add_argument("--cache", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    payload = run(args.raw_dir, args.cache)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    args.output.write_text(text, encoding="utf-8")
    markdown_path = args.output.with_suffix(".md")
    markdown_path.write_text(_markdown(payload), encoding="utf-8")
    print(f"wrote {args.output.name} and {markdown_path.name}", file=sys.stderr)


if __name__ == "__main__":
    main()
