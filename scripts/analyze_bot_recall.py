#!/usr/bin/env python3
"""Why the development-fold models scored zero Bot recall.

Reads Monday, Tuesday, Wednesday, Thursday morning, and Friday morning
through row 78425. Does not open the Friday holdout, Friday DDoS,
Infiltration, or PortScan. Does not score the sealed validation or
calibration samples. Does not rewrite eval/cicids2017_validation.json.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

import numpy as np
from sklearn.ensemble import (
    ExtraTreesClassifier,
    HistGradientBoostingClassifier,
    IsolationForest,
)
from sklearn.metrics import average_precision_score, roc_auc_score
from xgboost import XGBClassifier

from src.ml.cicids2017 import assert_no_machine_paths, binary_label, normalize_category
from src.ml.development_folds import (
    FPR_TARGET_NAMES,
    FPR_TARGETS,
    RAW_HEADER,
    _sample_rows,
    _sealed_id_set,
    build_fold,
    fold_specifications,
    id_digest,
    load_development_matrix,
    open_development_capture,
    pre_holdout_files,
    rates_at_threshold,
    row_stop_exclusive,
    seven_feature_matrix,
    threshold_at_target_fpr,
)

# Published development-population digest from the frozen fold manifest.
PUBLISHED_DEVELOPMENT_ID_SHA256 = "40a42cf4d0449a540e5a15d238fd5d9313769e0ac64577e0d29a657bfe10ae55"
PUBLISHED_DEVELOPMENT_ROWS = 1911322
PUBLISHED_BOT_ROWS = 122
SEPARABLE_AUC = 0.80
CHANCE_AUC = 0.65
USEFUL_RECALL = 0.50
FAILED_RECALL = 0.10
MODEL_SEED = 7
FIT_JOBS = 4
QUANTILES = (0.0, 0.01, 0.05, 0.25, 0.5, 0.75, 0.95, 0.99, 0.999, 1.0)

POOLED_PACKET_PROXIES = frozenset(
    {
        "Flow Duration",
        "Flow Bytes/s",
        "Flow Packets/s",
        "Flow IAT Mean",
        "Flow IAT Std",
        "Flow IAT Max",
        "Flow IAT Min",
        "Min Packet Length",
        "Max Packet Length",
        "Packet Length Mean",
        "Packet Length Std",
        "Average Packet Size",
    }
)
DIRECTION_EXACT = frozenset(
    {
        "Down/Up Ratio",
        "Init_Win_bytes_forward",
        "Init_Win_bytes_backward",
        "act_data_pkt_fwd",
        "min_seg_size_forward",
    }
)
PIPELINE_PROXY_ORDER = (
    "packet_count",
    "total_bytes",
    "duration",
    "inter_arrival_mean",
    "inter_arrival_std",
    "inter_arrival_min",
    "inter_arrival_max",
    "size_mean",
    "size_std",
    "size_min",
    "size_max",
)


def development_capture_names() -> List[str]:
    """Captures this analysis may open. The holdout files are not in the list."""
    return [name for name, _rows in pre_holdout_files()]


def classify_column(name: str) -> str:
    """Where a CIC column sits relative to live inference.

    ``event_field`` is on the sentinel event (destination port) and is not
    copied into ``extract_flow_features``. ``pooled_packet_proxy`` can be
    approximated from the packet list that extractor already consumes.
    ``direction_specific`` needs a forward/backward split the extractor does
    not emit. Everything else is absent from live inference.
    """
    if name == "Destination Port":
        return "event_field"
    if name in POOLED_PACKET_PROXIES:
        return "pooled_packet_proxy"
    if (
        name in DIRECTION_EXACT
        or name.startswith(("Fwd ", "Bwd ", "Subflow ", "Avg Fwd ", "Avg Bwd "))
        or "Fwd " in name
        or "Bwd " in name
        or "Backward" in name
    ):
        return "direction_specific"
    return "absent_from_live_inference"


def _json_default(value: object) -> object:
    if isinstance(value, np.ndarray):
        return value.tolist()
    if isinstance(value, np.floating):
        return float(value)
    if isinstance(value, np.integer):
        return int(value)
    if isinstance(value, np.bool_):
        return bool(value)
    raise TypeError(f"cannot serialize {type(value)}")


def write_json(path: Path, payload: Mapping[str, Any]) -> None:
    assert_no_machine_paths(payload)
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2, sort_keys=True, default=_json_default)
    path.write_text(text + "\n", encoding="utf-8")
    with path.open("rb") as handle:
        os.fsync(handle.fileno())


def distribution(scores: np.ndarray) -> Dict[str, Any]:
    values = np.asarray(scores, dtype=float)
    values = values[np.isfinite(values)]
    if values.size == 0:
        return {"count": 0, "mean": None, "quantiles": {}}
    quantiles = {str(q): float(np.quantile(values, q)) for q in QUANTILES}
    return {"count": int(values.size), "mean": float(values.mean()), "quantiles": quantiles}


def separation(auc: Optional[float]) -> Optional[float]:
    if auc is None:
        return None
    return float(max(auc, 1.0 - auc))


def column_auc(positive: np.ndarray, negative: np.ndarray) -> Optional[float]:
    """ROC-AUC of one column. Ties and constant columns return 0.5."""
    pos = np.asarray(positive, dtype=float)
    neg = np.asarray(negative, dtype=float)
    pos = pos[np.isfinite(pos)]
    neg = neg[np.isfinite(neg)]
    if pos.size == 0 or neg.size == 0:
        return None
    scores = np.concatenate([pos, neg])
    if np.unique(scores).size < 2:
        return 0.5
    labels = np.concatenate([np.ones(pos.size), np.zeros(neg.size)])
    try:
        return float(roc_auc_score(labels, scores))
    except ValueError:
        return 0.5


def fpr_at_recall(
    attack_scores: np.ndarray, benign_scores: np.ndarray, target_recall: float
) -> Optional[Dict[str, float]]:
    """Empirical benign FPR at the attack quantile that targets ``target_recall``."""
    attack = np.asarray(attack_scores, dtype=float)
    benign = np.asarray(benign_scores, dtype=float)
    attack = attack[np.isfinite(attack)]
    benign = benign[np.isfinite(benign)]
    if attack.size == 0 or benign.size == 0:
        return None
    threshold = float(np.quantile(attack, max(0.0, 1.0 - target_recall)))
    return {
        "target_recall": float(target_recall),
        "threshold": threshold,
        "recall": float(np.mean(attack >= threshold)),
        "false_positive_rate": float(np.mean(benign >= threshold)),
    }


def fpr_at_max_attack(
    attack_scores: np.ndarray, benign_scores: np.ndarray
) -> Optional[Dict[str, float]]:
    """FPR at the highest attack score. This is the cheapest non-zero recall."""
    attack = np.asarray(attack_scores, dtype=float)
    benign = np.asarray(benign_scores, dtype=float)
    attack = attack[np.isfinite(attack)]
    benign = benign[np.isfinite(benign)]
    if attack.size == 0 or benign.size == 0:
        return None
    threshold = float(np.max(attack))
    return {
        "threshold": threshold,
        "recall": float(np.mean(attack >= threshold)),
        "false_positive_rate": float(np.mean(benign >= threshold)),
    }


def recall_at_fpr_name(points: Sequence[Mapping[str, Any]], name: str) -> Optional[float]:
    for point in points:
        if point.get("fpr_name") == name and point.get("estimable"):
            recall = point.get("recall")
            return None if recall is None else float(recall)
    return None


def score_operating_points(
    calibration_scores: np.ndarray,
    calibration_labels: np.ndarray,
    attack_scores: np.ndarray,
    benign_scores: np.ndarray,
) -> Dict[str, Any]:
    """Freeze thresholds on calibration, then score attack and benign rows."""
    attack = np.asarray(attack_scores, dtype=float)
    benign = np.asarray(benign_scores, dtype=float)
    test_scores = np.concatenate([attack, benign]) if attack.size or benign.size else attack
    test_labels = np.concatenate(
        [np.ones(attack.size, dtype=int), np.zeros(benign.size, dtype=int)]
    )
    points: List[Dict[str, Any]] = []
    for target, name in zip(FPR_TARGETS, FPR_TARGET_NAMES):
        choice = threshold_at_target_fpr(calibration_scores, calibration_labels, target)
        point: Dict[str, Any] = {
            "fpr_name": name,
            "target_fpr": target,
            "estimable": bool(choice["estimable"]),
            "minimum_achievable_fpr": choice["minimum_achievable_fpr"],
            "calibration_benign_rows": choice["calibration_benign_rows"],
            "test_rows_consulted_for_threshold": False,
        }
        if choice["estimable"]:
            rates = rates_at_threshold(test_scores, test_labels, float(choice["threshold"]))
            point.update(
                {
                    "threshold": choice["threshold"],
                    "calibration_false_positive_rate": choice["calibration_false_positive_rate"],
                    "recall": rates["recall"],
                    "false_positive_rate": rates["false_positive_rate"],
                    "true_positive": rates["true_positive"],
                    "false_positive": rates["false_positive"],
                    "positives": rates["positives"],
                    "negatives": rates["negatives"],
                }
            )
        points.append(point)
    ranking: Dict[str, Optional[float]] = {"pr_auc": None, "roc_auc": None}
    if attack.size and benign.size and int(test_labels.min()) != int(test_labels.max()):
        try:
            ranking["roc_auc"] = float(roc_auc_score(test_labels, test_scores))
            ranking["pr_auc"] = float(average_precision_score(test_labels, test_scores))
        except ValueError:
            ranking = {"pr_auc": None, "roc_auc": None}
    benign_calibration = np.asarray(calibration_scores, dtype=float)[
        np.asarray(calibration_labels) == 0
    ]
    return {
        "operating_points": points,
        "ranking": ranking,
        "attack_score_distribution": distribution(attack),
        "benign_score_distribution": distribution(benign),
        "calibration_benign_score_distribution": distribution(benign_calibration),
        "fpr_for_recall_0_5": fpr_at_recall(attack, benign, 0.5),
        "fpr_at_max_attack_score": fpr_at_max_attack(attack, benign),
        "recall_at_1pct": recall_at_fpr_name(points, "1pct"),
    }


def rare_port_scores(ports: np.ndarray, calibration_benign_ports: np.ndarray) -> np.ndarray:
    """Higher means the port was rarer among calibration benign flows.

    Labels are not an argument. Unseen ports outrank ports that dominate
    the calibration benign set.
    """
    reference = np.asarray(calibration_benign_ports, dtype=np.int64)
    values, counts = np.unique(reference, return_counts=True)
    observed = np.asarray(ports, dtype=np.int64)
    total = max(int(reference.size), 1)
    matched = np.zeros(observed.size, dtype=float)
    if values.size:
        positions = np.searchsorted(values, observed)
        clipped = np.clip(positions, 0, values.size - 1)
        found = values[clipped] == observed
        matched = np.where(found, counts[clipped], 0).astype(float)
    return -np.log((matched + 1.0) / (float(total) + 1.0))


def slow_flow_scores(duration: np.ndarray, packet_count: np.ndarray) -> np.ndarray:
    """Long duration per packet. Pre-specified; Bot labels do not choose the sign."""
    duration_term = np.log1p(np.clip(np.asarray(duration, dtype=float), 0.0, None))
    packet_term = np.log1p(np.clip(np.asarray(packet_count, dtype=float), 0.0, None))
    return duration_term - packet_term


def _useful(recall: Optional[float]) -> bool:
    return recall is not None and float(recall) >= USEFUL_RECALL


def _failed(recall: Optional[float]) -> bool:
    return recall is not None and float(recall) < FAILED_RECALL


def summarize_hypotheses(evidence: Mapping[str, Any]) -> Dict[str, Any]:
    """Turn measurements into per-hypothesis flags and one primary cause.

    Feature availability is "supported" when Bot's separation sits only on
    columns live inference does not emit, or only on destination port. That
    flag does not by itself explain a CSV model that was given those columns.
    Training coverage explains the published zero when Bot was absent from
    the training side and the same columns can still separate the class.
    """
    bot_rows = int(evidence["bot_development_rows"])
    normalized = [str(item) for item in evidence["bot_normalized_categories"]]
    labeling = (
        int(evidence["bot_binary_label_not_attack"]) > 0
        or int(evidence["bot_strings_normalized_to_benign"]) > 0
        or any(item != "Bot" for item in normalized)
        or (bot_rows == 0 and int(evidence["raw_rows_whose_text_contains_bot"]) > 0)
    )
    coverage = (
        bot_rows > 0
        and int(evidence["bot_in_train"]) == 0
        and int(evidence["bot_in_friday_test"]) == bot_rows
    )
    best = evidence["best_csv_separation"]
    best_separation = None if best is None else float(best)
    explains_zero = best_separation is not None and best_separation < CHANCE_AUC
    within = evidence["within_modal_port_best_separation"]
    within_separation = None if within is None else float(within)
    port_fpr = evidence["port_set_false_positive_rate"]
    port_fpr_f = None if port_fpr is None else float(port_fpr)
    only_port = (
        port_fpr_f is not None
        and port_fpr_f <= 0.01
        and (within_separation is None or within_separation < CHANCE_AUC)
    )
    high = list(evidence["high_separation_features"])
    only_non_live = bool(high) and all(
        item["live_status"] in {"absent_from_live_inference", "direction_specific"} for item in high
    )
    differs = (best_separation is not None and best_separation >= SEPARABLE_AUC) or only_port
    feature_supported = bool(differs and (only_port or only_non_live))

    friday_distance = float(evidence["seven_feature_l2_to_friday_benign"])
    attack_distance = float(evidence["seven_feature_l2_to_nearest_training_attack"])
    overlaps_benign = friday_distance < 1.0
    closer_to_benign = friday_distance + 0.05 < attack_distance
    shift_supported = overlaps_benign and closer_to_benign

    model_rows = list(evidence["models_without_bot"])
    recalls = [item.get("recall_at_1pct") for item in model_rows]
    aucs = [float(item["roc_auc"]) for item in model_rows if item.get("roc_auc") is not None]
    half_fprs = [
        float(item["fpr_for_recall_0_5"])
        for item in model_rows
        if item.get("fpr_for_recall_0_5") is not None
    ]
    all_zero = bool(recalls) and all(value == 0.0 for value in recalls)
    ranked = bool(aucs) and max(aucs) >= 0.60
    near_tail = bool(half_fprs) and min(half_fprs) <= 0.20
    threshold_supported = all_zero and ranked and near_tail

    estimable = bool(evidence["capacity_held_out_estimable"])
    bot_model = evidence["bot_versus_benign_recall_at_1pct"]
    ceiling = evidence["descriptive_best_column_recall_at_1pct"]
    bot_model_f = None if bot_model is None else float(bot_model)
    ceiling_f = None if ceiling is None else float(ceiling)
    capacity_supported = bool(estimable and _failed(bot_model_f) and _failed(ceiling_f))
    coverage_explains = bool(
        coverage and not explains_zero and (_useful(bot_model_f) or _useful(ceiling_f))
    )

    if labeling:
        primary = "labeling"
    elif explains_zero:
        primary = "feature_availability"
    elif coverage_explains:
        primary = "training_coverage"
    elif capacity_supported:
        primary = "model_capacity"
    elif threshold_supported:
        primary = "calibration_threshold"
    elif feature_supported:
        primary = "feature_availability"
    elif shift_supported:
        primary = "distribution_shift"
    elif coverage:
        primary = "training_coverage"
    else:
        primary = "undetermined"

    hypotheses = {
        "labeling": {
            "supported": labeling,
            "explains_published_zero_recall": labeling,
        },
        "training_coverage": {
            "supported": coverage,
            "explains_published_zero_recall": coverage_explains
            or (coverage and primary == "training_coverage"),
        },
        "feature_availability": {
            "supported": feature_supported,
            "explains_published_zero_recall": explains_zero
            or (feature_supported and primary == "feature_availability" and not coverage_explains),
            "explains_csv_model_zero_recall": explains_zero,
            "differs_only_on_destination_port": only_port,
            "high_separation_columns_absent_from_live_inference": only_non_live,
        },
        "distribution_shift": {
            "supported": shift_supported,
            "explains_published_zero_recall": shift_supported and primary == "distribution_shift",
            "overlaps_friday_benign": overlaps_benign,
            "closer_to_friday_benign_than_training_attacks": closer_to_benign,
        },
        "calibration_threshold": {
            "supported": threshold_supported,
            "explains_published_zero_recall": threshold_supported
            and primary == "calibration_threshold",
        },
        "model_capacity": {
            "supported": capacity_supported,
            "explains_published_zero_recall": capacity_supported,
            "held_out_estimable": estimable,
        },
    }
    return {
        "primary_cause": primary,
        "cause_statement": cause_statement(
            primary,
            coverage_explains,
            estimable,
            bot_model_recall=bot_model_f,
            column_recall=ceiling_f,
        ),
        "hypotheses": hypotheses,
    }


def cause_statement(
    primary: str,
    coverage_explains: bool,
    estimable: bool,
    *,
    bot_model_recall: Optional[float] = None,
    column_recall: Optional[float] = None,
) -> str:
    if primary == "training_coverage" and coverage_explains:
        learned = []
        if _useful(bot_model_recall):
            learned.append(
                "a model shown Bot from earlier groups in that Friday block recalls "
                "the held-out Bot groups"
            )
        if _useful(column_recall):
            learned.append("a one-column rule meets the same false-positive targets")
        if not learned:
            learned.append("holding Bot out of the training side is enough to force a zero")
        learned_text = "; ".join(learned)
        return (
            "Every development Bot row sits in the Friday pre-holdout test, so "
            "the training side of that fold has no Bot. Models fit without those "
            "rows leave Bot scores inside the benign body, and the frozen "
            f"low false-positive thresholds never fire. {learned_text[0].upper()}"
            f"{learned_text[1:]}. The raw label is the attack name Bot."
        )
    if primary == "training_coverage" and not estimable:
        return (
            "Every development Bot row sits in the Friday pre-holdout test, so "
            "the training side of that fold has no Bot. The Bot rows form fewer "
            "than two near-duplicate groups, so a held-out Bot-versus-benign fit "
            "is not estimable. The published zero is the missing class. "
            "Generalization to another Bot episode is not measurable here."
        )
    if primary == "training_coverage":
        return (
            "Bot is absent from the training side of the Friday pre-holdout fold. "
            "That is the coverage failure behind the published zero recall."
        )
    if primary == "feature_availability":
        return (
            "Bot is not separable from Friday benign on the CSV columns, or the "
            "only separating columns are destination port or fields live inference "
            "does not emit. A model that only sees the live feature map cannot "
            "recover the published Bot contrast from this export."
        )
    if primary == "labeling":
        return (
            "The Bot label string does not survive normalization as an attack "
            "named Bot. The zero recall is a labeling failure."
        )
    if primary == "calibration_threshold":
        return (
            "Bot scores rank above the benign bulk, but they stay below the "
            "frozen low-FPR threshold. Recall is zero at the reported operating "
            "points because the threshold never fires, and a modestly higher FPR "
            "would start to catch them."
        )
    if primary == "model_capacity":
        return (
            "A simple column rule and a model trained with Bot in the fit both "
            "miss held-out Bot at 1% FPR. The zero is not fixed by showing the "
            "class to this feature set."
        )
    if primary == "distribution_shift":
        return (
            "Friday Bot sits nearer the Friday benign center than any training "
            "attack, inside the benign spread. The class does not form a tail "
            "the earlier-attack models can cut at a low false-positive rate."
        )
    return "The measurements do not single out one hypothesis."


def dataset_required(
    summary: Mapping[str, Any], group_count: int, *, identity_present: bool
) -> bool:
    """True when this export cannot answer a live behavioral detector for Bot."""
    feature = summary["hypotheses"]["feature_availability"]
    return bool(
        not identity_present
        or feature["supported"]
        or feature["high_separation_columns_absent_from_live_inference"]
        or group_count < 2
        or not summary["hypotheses"]["model_capacity"]["held_out_estimable"]
    )


def decision_for_user(summary: Mapping[str, Any]) -> str:
    primary = str(summary["primary_cause"])
    if primary == "training_coverage":
        return (
            "Whether to treat CIC-IDS2017 Bot as an unseen class under the "
            "forward-chain folds, and whether to authorize a later metadata-rich "
            "dataset before any Bot detector is claimed. This does not authorize "
            "a purchase, a capture, or a merge."
        )
    if primary in {"feature_availability", "model_capacity", "distribution_shift"}:
        return (
            "Whether to authorize a later metadata-rich dataset that can test a "
            "live Bot detector. CIC-IDS2017 cannot answer that question. This "
            "does not authorize a purchase, a capture, or a merge."
        )
    return (
        "Whether the published zero Bot recall should stay a coverage finding "
        "or be reopened after a new dataset. This does not authorize a purchase, "
        "a capture, or a merge."
    )


def _positive_weight(labels: np.ndarray) -> float:
    positive = int(np.sum(labels == 1))
    negative = int(labels.size - positive)
    if positive == 0:
        return 1.0
    return float(negative) / float(positive)


def fit_supervised(name: str, matrix: np.ndarray, labels: np.ndarray) -> Any:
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
            n_jobs=FIT_JOBS,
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
            n_jobs=FIT_JOBS,
            random_state=MODEL_SEED,
        )
    else:
        raise ValueError(name)
    model.fit(matrix, labels)
    return model


def positive_scores(model: Any, matrix: np.ndarray) -> np.ndarray:
    return np.asarray(model.predict_proba(matrix)[:, 1], dtype=float)


def fit_isolation_forest(matrix: np.ndarray) -> Any:
    model = IsolationForest(
        n_estimators=200,
        max_samples=min(8192, int(matrix.shape[0])),
        contamination="auto",
        n_jobs=FIT_JOBS,
        random_state=MODEL_SEED,
    )
    model.fit(matrix)
    return model


def isolation_scores(model: Any, matrix: np.ndarray) -> np.ndarray:
    """Higher means more anomalous. Labels are not used."""
    return -np.asarray(model.decision_function(matrix), dtype=float)


def split_bot_groups(
    bot_indices: np.ndarray,
    group_ids: np.ndarray,
    order_keys: np.ndarray,
) -> Dict[str, Any]:
    """Hold out the later Bot groups. One group cannot be split honestly."""
    members: Dict[int, List[int]] = {}
    for index in bot_indices.tolist():
        members.setdefault(int(group_ids[index]), []).append(int(index))
    ordered = sorted(
        members,
        key=lambda group_id: (float(np.min(order_keys[members[group_id]])), group_id),
    )
    sizes = [len(members[group_id]) for group_id in ordered]
    if len(ordered) < 2:
        return {
            "estimable": False,
            "reason": "fewer_than_two_bot_groups",
            "group_count": len(ordered),
            "rows_per_group": sizes,
            "selection": np.zeros(0, dtype=int),
            "heldout": np.asarray(bot_indices, dtype=int),
        }
    cut = max(1, len(ordered) // 2)
    selection_ids = ordered[:cut]
    held_ids = ordered[cut:]
    if not held_ids:
        selection_ids = ordered[:-1]
        held_ids = ordered[-1:]
    selection = np.asarray(
        [index for group_id in selection_ids for index in members[group_id]], dtype=int
    )
    heldout = np.asarray([index for group_id in held_ids for index in members[group_id]], dtype=int)
    return {
        "estimable": True,
        "reason": "later_groups_held_out",
        "group_count": len(ordered),
        "rows_per_group": sizes,
        "selection_groups": len(selection_ids),
        "heldout_groups": len(held_ids),
        "selection": selection,
        "heldout": heldout,
    }


def median_l2(source: np.ndarray, reference: np.ndarray, scale: np.ndarray) -> float:
    safe = np.maximum(np.abs(scale), 1e-9)
    return float(np.linalg.norm((source - reference) / safe))


def census_labels(raw_dir: Path) -> Dict[str, Any]:
    """Count raw label strings. Feature cells are not parsed. Sealed ids are skipped."""
    sealed = _sealed_id_set()
    header = list(RAW_HEADER)
    label_index = header.index("Label")
    raw_counts: Counter[str] = Counter()
    normalized_counts: Counter[str] = Counter()
    by_file: Dict[str, Counter[str]] = {}
    replacement_counts: Counter[str] = Counter()
    bot_binary_not_attack = 0
    bot_to_benign = 0
    text_contains_bot = 0
    skipped = 0
    files: List[str] = []
    for name, scan_rows in pre_holdout_files():
        stop = row_stop_exclusive(name)
        if stop is not None and scan_rows > stop:
            raise RuntimeError("label census crossed the holdout boundary")
        files.append(name)
        seen = 0
        handle, stop = open_development_capture(Path(raw_dir) / name)
        file_counts: Counter[str] = Counter()
        with handle:
            reader = csv.reader(handle)
            found = [item.strip().lstrip("\ufeff") for item in next(reader)]
            if found != header:
                raise ValueError(f"{name} header does not match the published Monday header")
            for row_index, record in enumerate(reader):
                if stop is not None and row_index >= stop:
                    break
                seen += 1
                row_id = f"{name}:{row_index}"
                if row_id in sealed:
                    skipped += 1
                    continue
                if len(record) <= label_index:
                    raise ValueError(f"{row_id} has too few columns")
                raw = record[label_index].strip()
                label, category = binary_label(raw)
                raw_counts[raw] += 1
                normalized_counts[category] += 1
                file_counts[category] += 1
                if "\ufffd" in raw or "–" in raw or "—" in raw:
                    replacement_counts[category] += 1
                if "bot" in raw.lower():
                    text_contains_bot += 1
                    if category == "BENIGN" or label == 0:
                        bot_to_benign += 1
                if category == "Bot" and label != 1:
                    bot_binary_not_attack += 1
        if seen != scan_rows:
            raise RuntimeError(f"{name} scanned {seen} label rows; expected {scan_rows}")
        by_file[name] = file_counts
    bot_raw = sorted(raw for raw, _count in raw_counts.items() if normalize_category(raw) == "Bot")
    return {
        "files_opened": files,
        "sealed_rows_skipped": skipped,
        "raw_label_counts": dict(raw_counts),
        "normalized_label_counts": dict(normalized_counts),
        "bot_rows_by_file": {name: int(counts.get("Bot", 0)) for name, counts in by_file.items()},
        "bot_raw_strings": bot_raw,
        "bot_normalized_categories": sorted({normalize_category(raw) for raw in bot_raw}),
        "bot_binary_label_not_attack": bot_binary_not_attack,
        "bot_strings_normalized_to_benign": bot_to_benign,
        "raw_rows_whose_text_contains_bot": text_contains_bot,
        "replacement_character_category_counts": dict(replacement_counts),
    }


def _indices_where(mask: np.ndarray) -> np.ndarray:
    return np.flatnonzero(mask)


def feature_separation(
    matrix: np.ndarray,
    names: Sequence[str],
    bot_idx: np.ndarray,
    friday_benign_idx: np.ndarray,
    earlier_benign_sample: np.ndarray,
    ports: np.ndarray,
) -> Dict[str, Any]:
    rows: List[Dict[str, Any]] = []
    for position, name in enumerate(names):
        if name == "Destination Port":
            continue
        column = matrix[:, position]
        auc = column_auc(column[bot_idx], column[friday_benign_idx])
        earlier_auc = column_auc(column[bot_idx], column[earlier_benign_sample])
        gap = separation(auc)
        rows.append(
            {
                "feature": name,
                "live_status": classify_column(name),
                "auc_vs_friday_benign": auc,
                "separation_vs_friday_benign": gap,
                "auc_vs_earlier_benign_sample": earlier_auc,
                "bot_median": float(np.median(column[bot_idx])) if bot_idx.size else None,
                "friday_benign_median": (
                    float(np.median(column[friday_benign_idx])) if friday_benign_idx.size else None
                ),
            }
        )
    rows.sort(
        key=lambda item: (
            (
                -1.0
                if item["separation_vs_friday_benign"] is None
                else -float(item["separation_vs_friday_benign"])
            ),
            str(item["feature"]),
        )
    )
    best = rows[0]["separation_vs_friday_benign"] if rows else None
    high = [
        item
        for item in rows
        if item["separation_vs_friday_benign"] is not None
        and float(item["separation_vs_friday_benign"]) >= SEPARABLE_AUC
    ]
    bot_ports = ports[bot_idx].astype(np.int64)
    friday_ports = ports[friday_benign_idx].astype(np.int64)
    unique_ports, port_counts = np.unique(bot_ports, return_counts=True)
    order = np.argsort(-port_counts)
    port_histogram = [
        {
            "destination_port": int(unique_ports[index]),
            "bot_rows": int(port_counts[index]),
            "friday_benign_rows": int(np.sum(friday_ports == unique_ports[index])),
        }
        for index in order.tolist()
    ]
    bot_port_set = {int(port) for port in unique_ports.tolist()}
    port_set_fpr = (
        float(np.mean(np.isin(friday_ports, list(bot_port_set)))) if friday_ports.size else None
    )
    modal = port_histogram[0]["destination_port"] if port_histogram else None
    within_best: Optional[float] = None
    within_top: List[Dict[str, Any]] = []
    within_benign = 0
    within_estimable = False
    if modal is not None:
        bot_sub = bot_idx[bot_ports == modal]
        benign_sub = friday_benign_idx[friday_ports == modal]
        within_benign = int(benign_sub.size)
        within_estimable = within_benign >= 50 and bot_sub.size >= 20
        if within_estimable:
            for position, name in enumerate(names):
                if name == "Destination Port":
                    continue
                column = matrix[:, position]
                auc = column_auc(column[bot_sub], column[benign_sub])
                gap = separation(auc)
                within_top.append(
                    {
                        "feature": name,
                        "live_status": classify_column(name),
                        "auc_vs_friday_benign_on_modal_port": auc,
                        "separation": gap,
                    }
                )
            within_top.sort(
                key=lambda item: (
                    -1.0 if item["separation"] is None else -float(item["separation"]),
                    str(item["feature"]),
                )
            )
            if within_top:
                within_best = within_top[0]["separation"]
    return {
        "best_csv_separation": best,
        "best_csv_feature": rows[0]["feature"] if rows else None,
        "top_features": rows[:12],
        "high_separation_features": [
            {
                "feature": item["feature"],
                "live_status": item["live_status"],
                "separation": item["separation_vs_friday_benign"],
            }
            for item in high
        ],
        "destination_port_histogram": port_histogram,
        "port_set_false_positive_rate": port_set_fpr,
        "port_set_recall": 1.0 if bot_idx.size else None,
        "modal_destination_port": modal,
        "within_modal_port_friday_benign_rows": within_benign,
        "within_modal_port_estimable": within_estimable,
        "within_modal_port_best_separation": within_best,
        "within_modal_port_top_features": within_top[:8],
    }


def seven_feature_shift(
    seven: np.ndarray,
    labels: np.ndarray,
    categories: Sequence[str],
    bot_idx: np.ndarray,
    friday_benign_idx: np.ndarray,
    earlier_idx: np.ndarray,
) -> Dict[str, Any]:
    earlier_benign = earlier_idx[labels[earlier_idx] == 0]
    scale = np.subtract(*np.percentile(seven[earlier_benign], [75, 25], axis=0))
    bot_median = np.median(seven[bot_idx], axis=0)
    friday_median = np.median(seven[friday_benign_idx], axis=0)
    friday_distance = median_l2(bot_median, friday_median, scale)
    nearest_name = None
    nearest_distance = None
    category_distances: List[Dict[str, Any]] = []
    earlier_categories = [categories[index] for index in earlier_idx.tolist()]
    counts = Counter(earlier_categories)
    for category, count in sorted(counts.items()):
        if category == "BENIGN" or count < 20:
            continue
        mask = np.asarray([item == category for item in earlier_categories], dtype=bool)
        median = np.median(seven[earlier_idx[mask]], axis=0)
        distance = median_l2(bot_median, median, scale)
        category_distances.append({"category": category, "rows": int(count), "l2_iqr": distance})
        if nearest_distance is None or distance < nearest_distance:
            nearest_distance = distance
            nearest_name = category
    if nearest_distance is None:
        raise RuntimeError("no training attack category has 20 development rows")
    return {
        "scale": "earlier_benign_interquartile_range",
        "seven_feature_l2_to_friday_benign": friday_distance,
        "seven_feature_l2_to_nearest_training_attack": nearest_distance,
        "nearest_training_attack": nearest_name,
        "training_attack_distances": category_distances,
    }


def signed_column(
    column: np.ndarray, bot_median: float, benign_median: float
) -> Tuple[np.ndarray, str]:
    if bot_median >= benign_median:
        return column, "upper_tail"
    return -column, "lower_tail"


def select_pipeline_rule(
    pipeline: np.ndarray,
    names: Sequence[str],
    selection: np.ndarray,
    calibration_idx: np.ndarray,
    labels: np.ndarray,
) -> Dict[str, Any]:
    """Pick one pipeline column using selection Bot only. Held-out Bot is not used."""
    calibration_benign = calibration_idx[labels[calibration_idx] == 0]
    best: Optional[Dict[str, Any]] = None
    for position, name in enumerate(names):
        column = pipeline[:, position]
        direction_source = column
        sign_column, direction = signed_column(
            direction_source,
            float(np.median(column[selection])),
            float(np.median(column[calibration_benign])),
        )
        scored = score_operating_points(
            sign_column[calibration_idx],
            labels[calibration_idx],
            sign_column[selection],
            sign_column[calibration_benign],
        )
        recall = scored["recall_at_1pct"]
        recall_key = -1.0 if recall is None else float(recall)
        candidate = {
            "feature": name,
            "direction": direction,
            "selection_recall_at_1pct": recall,
        }
        best_key = (
            -1.0
            if best is None
            else (
                -1.0
                if best["selection_recall_at_1pct"] is None
                else float(best["selection_recall_at_1pct"])
            )
        )
        if best is None or recall_key > best_key:
            best = candidate
        elif recall_key == best_key and name < str(best["feature"]):
            best = candidate
    if best is None:
        raise RuntimeError("pipeline rule selection had no columns")
    return best


def descriptive_best_column(
    matrix: np.ndarray,
    names: Sequence[str],
    bot_idx: np.ndarray,
    friday_benign_idx: np.ndarray,
    calibration_idx: np.ndarray,
    labels: np.ndarray,
) -> Dict[str, Any]:
    """Existence of a one-column rule. Direction uses the evaluation Bot rows."""
    best_gap = -1.0
    best_position = 0
    best_name = names[0]
    for position, name in enumerate(names):
        if name == "Destination Port":
            continue
        gap = separation(column_auc(matrix[bot_idx, position], matrix[friday_benign_idx, position]))
        if gap is not None and (gap > best_gap or (gap == best_gap and name < best_name)):
            best_gap = gap
            best_position = position
            best_name = name
    column = matrix[:, best_position]
    signed, direction = signed_column(
        column,
        float(np.median(column[bot_idx])),
        float(np.median(column[friday_benign_idx])),
    )
    scored = score_operating_points(
        signed[calibration_idx],
        labels[calibration_idx],
        signed[bot_idx],
        signed[friday_benign_idx],
    )
    return {
        "feature": best_name,
        "live_status": classify_column(best_name),
        "direction": direction,
        "separation_vs_friday_benign": best_gap,
        "direction_selected_on": "all_development_bot_rows",
        "threshold_selected_on": "development_calibration",
        "evaluation": scored,
        "recall_at_1pct": scored["recall_at_1pct"],
    }


def pipeline_matrix(matrix: np.ndarray, names: Sequence[str]) -> Tuple[np.ndarray, List[str]]:
    index = {name: position for position, name in enumerate(names)}

    def column(name: str) -> np.ndarray:
        return matrix[:, index[name]]

    stacked = np.column_stack(
        [
            column("Total Fwd Packets") + column("Total Backward Packets"),
            column("Total Length of Fwd Packets") + column("Total Length of Bwd Packets"),
            column("Flow Duration"),
            column("Flow IAT Mean"),
            column("Flow IAT Std"),
            column("Flow IAT Min"),
            column("Flow IAT Max"),
            column("Packet Length Mean"),
            column("Packet Length Std"),
            column("Min Packet Length"),
            column("Max Packet Length"),
        ]
    )
    return stacked, list(PIPELINE_PROXY_ORDER)


def model_brief(scored: Mapping[str, Any]) -> Dict[str, Any]:
    half = scored["fpr_for_recall_0_5"]
    return {
        "recall_at_1pct": scored["recall_at_1pct"],
        "roc_auc": scored["ranking"]["roc_auc"],
        "fpr_for_recall_0_5": None if half is None else half["false_positive_rate"],
    }


def evaluate_published_models(
    full: np.ndarray,
    seven: np.ndarray,
    fold: Mapping[str, Any],
    labels: np.ndarray,
    bot_idx: np.ndarray,
    friday_benign_idx: np.ndarray,
) -> Dict[str, Any]:
    train = np.asarray(fold["train_indices"], dtype=int)
    calibration = np.asarray(fold["calibration_indices"], dtype=int)
    specs = (
        ("hgb7", "hist_gradient_boosting", seven),
        ("hgb_full", "hist_gradient_boosting", full),
        ("xgboost", "xgboost", full),
        ("extra_trees", "extra_trees", full),
    )
    results: Dict[str, Any] = {}
    briefs = []
    for name, estimator, matrix in specs:
        print(f"fit {name}", flush=True)
        model = fit_supervised(estimator, matrix[train], labels[train])
        calibration_scores = positive_scores(model, matrix[calibration])
        attack_scores = positive_scores(model, matrix[bot_idx])
        benign_scores = positive_scores(model, matrix[friday_benign_idx])
        scored = score_operating_points(
            calibration_scores, labels[calibration], attack_scores, benign_scores
        )
        results[name] = {
            "trained_on_bot_rows": 0,
            "train_rows": int(train.size),
            "features": "seven" if name == "hgb7" else "full_csv",
            **scored,
        }
        briefs.append({"name": name, **model_brief(scored)})
    return {"models": results, "briefs": briefs}


def evaluate_capacity(
    full: np.ndarray,
    fold: Mapping[str, Any],
    labels: np.ndarray,
    order_keys: np.ndarray,
    bot_split: Mapping[str, Any],
    friday_benign_idx: np.ndarray,
) -> Dict[str, Any]:
    calibration = np.asarray(fold["calibration_indices"], dtype=int)
    train = np.asarray(fold["train_indices"], dtype=int)
    if not bot_split["estimable"]:
        return {
            "held_out_estimable": False,
            "reason": bot_split["reason"],
            "bot_versus_benign_recall_at_1pct": None,
            "attack_mixture_plus_bot_recall_at_1pct": None,
        }
    selection = np.asarray(bot_split["selection"], dtype=int)
    heldout = np.asarray(bot_split["heldout"], dtype=int)
    benign_pool = train[labels[train] == 0]
    benign_fit = _sample_rows(benign_pool, order_keys, 20000)
    bot_fit = np.concatenate([benign_fit, selection])
    bot_labels = np.concatenate(
        [np.zeros(benign_fit.size, dtype=int), np.ones(selection.size, dtype=int)]
    )
    print("fit bot_versus_benign hgb_full", flush=True)
    bot_model = fit_supervised("hist_gradient_boosting", full[bot_fit], bot_labels)
    bot_scored = score_operating_points(
        positive_scores(bot_model, full[calibration]),
        labels[calibration],
        positive_scores(bot_model, full[heldout]),
        positive_scores(bot_model, full[friday_benign_idx]),
    )
    mixture_idx = np.concatenate([train, selection])
    mixture_labels = np.concatenate([labels[train], np.ones(selection.size, dtype=int)])
    print("fit attack_mixture_plus_bot hgb_full", flush=True)
    mixture = fit_supervised("hist_gradient_boosting", full[mixture_idx], mixture_labels)
    mixture_scored = score_operating_points(
        positive_scores(mixture, full[calibration]),
        labels[calibration],
        positive_scores(mixture, full[heldout]),
        positive_scores(mixture, full[friday_benign_idx]),
    )
    return {
        "held_out_estimable": True,
        "reason": bot_split["reason"],
        "selection_bot_rows": int(selection.size),
        "heldout_bot_rows": int(heldout.size),
        "benign_fit_rows": int(benign_fit.size),
        "bot_versus_benign": bot_scored,
        "bot_versus_benign_recall_at_1pct": bot_scored["recall_at_1pct"],
        "attack_mixture_plus_bot": mixture_scored,
        "attack_mixture_plus_bot_recall_at_1pct": mixture_scored["recall_at_1pct"],
    }


def evaluate_complementary(
    pipeline: np.ndarray,
    pipeline_names: Sequence[str],
    ports: np.ndarray,
    fold: Mapping[str, Any],
    labels: np.ndarray,
    bot_idx: np.ndarray,
    bot_split: Mapping[str, Any],
    friday_benign_idx: np.ndarray,
) -> Dict[str, Any]:
    calibration = np.asarray(fold["calibration_indices"], dtype=int)
    train = np.asarray(fold["train_indices"], dtype=int)
    calibration_benign = calibration[labels[calibration] == 0]
    duration = pipeline[:, pipeline_names.index("duration")]
    packets = pipeline[:, pipeline_names.index("packet_count")]
    slow = slow_flow_scores(duration, packets)
    slow_scored = score_operating_points(
        slow[calibration],
        labels[calibration],
        slow[bot_idx],
        slow[friday_benign_idx],
    )
    rare = rare_port_scores(ports, ports[calibration_benign])
    rare_scored = score_operating_points(
        rare[calibration],
        labels[calibration],
        rare[bot_idx],
        rare[friday_benign_idx],
    )
    print("fit isolation_forest pipeline", flush=True)
    forest = fit_isolation_forest(pipeline[train])
    forest_scored = score_operating_points(
        isolation_scores(forest, pipeline[calibration]),
        labels[calibration],
        isolation_scores(forest, pipeline[bot_idx]),
        isolation_scores(forest, pipeline[friday_benign_idx]),
    )
    with_port = np.column_stack([pipeline, ports])
    print("fit isolation_forest pipeline_plus_port", flush=True)
    forest_port = fit_isolation_forest(with_port[train])
    forest_port_scored = score_operating_points(
        isolation_scores(forest_port, with_port[calibration]),
        labels[calibration],
        isolation_scores(forest_port, with_port[bot_idx]),
        isolation_scores(forest_port, with_port[friday_benign_idx]),
    )
    selected_rule: Dict[str, Any]
    if bot_split["estimable"]:
        selection = np.asarray(bot_split["selection"], dtype=int)
        heldout = np.asarray(bot_split["heldout"], dtype=int)
        chosen = select_pipeline_rule(pipeline, pipeline_names, selection, calibration, labels)
        position = pipeline_names.index(str(chosen["feature"]))
        column = pipeline[:, position]
        signed, _direction = signed_column(
            column,
            float(np.median(column[selection])),
            float(np.median(column[calibration_benign])),
        )
        held_scored = score_operating_points(
            signed[calibration],
            labels[calibration],
            signed[heldout],
            signed[friday_benign_idx],
        )
        selected_rule = {
            "labels_used_to_choose_feature": "selection_bot_groups_only",
            "heldout_bot_used_for_selection": False,
            **chosen,
            "heldout_evaluation": held_scored,
        }
    else:
        selected_rule = {
            "heldout_estimable": False,
            "reason": bot_split["reason"],
        }
    return {
        "slow_flow_rule": {
            "definition": "log1p(duration) - log1p(packet_count), upper tail",
            "fields": ["duration", "packet_count"],
            "bot_labels_used_for_training_or_threshold": False,
            "evaluation": slow_scored,
        },
        "rare_destination_port_rule": {
            "definition": "negative log frequency of destination port in calibration benign",
            "fields": ["dst_port"],
            "dst_port_is_event_field": True,
            "dst_port_in_extract_flow_features": False,
            "bot_labels_used_for_training_or_threshold": False,
            "evaluation": rare_scored,
        },
        "isolation_forest_pipeline": {
            "trained_on_labels": False,
            "bot_rows_in_fit": 0,
            "features": list(pipeline_names),
            "evaluation": forest_scored,
        },
        "isolation_forest_pipeline_plus_port": {
            "trained_on_labels": False,
            "bot_rows_in_fit": 0,
            "features": list(pipeline_names) + ["dst_port"],
            "evaluation": forest_port_scored,
        },
        "selected_pipeline_rule": selected_rule,
    }


def build_hypothesis_inputs(
    census: Mapping[str, Any],
    features: Mapping[str, Any],
    shift: Mapping[str, Any],
    briefs: Sequence[Mapping[str, Any]],
    capacity: Mapping[str, Any],
    descriptive: Mapping[str, Any],
    bot_in_train: int,
    bot_in_friday_test: int,
) -> Dict[str, Any]:
    return {
        "bot_development_rows": int(census["normalized_label_counts"].get("Bot", 0)),
        "bot_normalized_categories": list(census["bot_normalized_categories"]),
        "bot_binary_label_not_attack": int(census["bot_binary_label_not_attack"]),
        "bot_strings_normalized_to_benign": int(census["bot_strings_normalized_to_benign"]),
        "raw_rows_whose_text_contains_bot": int(census["raw_rows_whose_text_contains_bot"]),
        "bot_in_train": bot_in_train,
        "bot_in_friday_test": bot_in_friday_test,
        "best_csv_separation": features["best_csv_separation"],
        "within_modal_port_best_separation": features["within_modal_port_best_separation"],
        "port_set_false_positive_rate": features["port_set_false_positive_rate"],
        "high_separation_features": features["high_separation_features"],
        "seven_feature_l2_to_friday_benign": shift["seven_feature_l2_to_friday_benign"],
        "seven_feature_l2_to_nearest_training_attack": shift[
            "seven_feature_l2_to_nearest_training_attack"
        ],
        "models_without_bot": list(briefs),
        "capacity_held_out_estimable": bool(capacity["held_out_estimable"]),
        "bot_versus_benign_recall_at_1pct": capacity["bot_versus_benign_recall_at_1pct"],
        "descriptive_best_column_recall_at_1pct": descriptive["recall_at_1pct"],
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--raw-dir")
    parser.add_argument(
        "--output",
        default="coordination/evidence/DETECT/BOT_RECALL.json",
    )
    parser.add_argument(
        "--verdict-only",
        action="store_true",
        help="Recompute the hypothesis block from hypothesis_inputs in --output.",
    )
    args = parser.parse_args()
    output = Path(args.output)
    if args.verdict_only:
        payload = json.loads(output.read_text(encoding="utf-8"))
        summary = summarize_hypotheses(payload["hypothesis_inputs"])
        payload["summary"] = summary
        payload["dataset_required"] = dataset_required(
            summary,
            int(payload["bot_groups"]["group_count"]),
            identity_present=bool(payload["cic_flow_identity_present"]),
        )
        payload["decision_for_user"] = decision_for_user(summary)
        write_json(output, payload)
        print(summary["primary_cause"], flush=True)
        return
    if not args.raw_dir:
        parser.error("--raw-dir is required unless --verdict-only is set")

    raw_dir = Path(args.raw_dir)
    print("label census", flush=True)
    census = census_labels(raw_dir)
    print("loading development matrix", flush=True)
    data = load_development_matrix(raw_dir)
    digest = id_digest(data.row_ids)
    if digest != PUBLISHED_DEVELOPMENT_ID_SHA256:
        raise RuntimeError("development row ids do not match the published manifest")
    if data.labels.size != PUBLISHED_DEVELOPMENT_ROWS or data.sealed_rows_skipped != 6000:
        raise RuntimeError("development population size does not match the published manifest")
    forbidden = [name for name in data.files_opened if name not in development_capture_names()]
    if forbidden:
        raise RuntimeError("a forbidden capture was opened")
    print(
        f"stored={data.labels.size} prevalence={data.prevalence:.6f} "
        f"skipped_sealed={data.sealed_rows_skipped}",
        flush=True,
    )
    spec = next(item for item in fold_specifications() if item["name"] == "friday_pre_holdout")
    fold = build_fold(data, spec, target_prevalence=data.prevalence)
    labels = np.asarray(data.labels, dtype=int)
    bot_idx = np.asarray(
        [index for index, category in enumerate(data.categories) if category == "Bot"],
        dtype=int,
    )
    if int(census["normalized_label_counts"].get("Bot", 0)) != int(bot_idx.size):
        raise RuntimeError("label census and matrix Bot counts differ")
    train = np.asarray(fold["train_indices"], dtype=int)
    test = np.asarray(fold["test_indices"], dtype=int)
    train_set = set(train.tolist())
    test_set = set(test.tolist())
    bot_in_train = sum(1 for index in bot_idx.tolist() if index in train_set)
    bot_in_friday_test = sum(1 for index in bot_idx.tolist() if index in test_set)
    friday_benign_idx = test[labels[test] == 0]
    earlier_idx = np.asarray(
        [
            index
            for index, block in enumerate(data.assigned_blocks)
            if block != "friday_pre_holdout"
        ],
        dtype=int,
    )
    earlier_benign = earlier_idx[labels[earlier_idx] == 0]
    earlier_sample = _sample_rows(earlier_benign, data.order_keys, 20000)
    print("feature separation", flush=True)
    features = feature_separation(
        data.matrix,
        data.feature_names,
        bot_idx,
        friday_benign_idx,
        earlier_sample,
        data.ports,
    )
    seven = seven_feature_matrix(data.matrix, data.feature_names)
    shift = seven_feature_shift(
        seven, labels, data.categories, bot_idx, friday_benign_idx, earlier_idx
    )
    bot_split = split_bot_groups(bot_idx, data.group_ids, data.order_keys)
    published = evaluate_published_models(
        data.matrix, seven, fold, labels, bot_idx, friday_benign_idx
    )
    capacity = evaluate_capacity(
        data.matrix, fold, labels, data.order_keys, bot_split, friday_benign_idx
    )
    print("descriptive column rule", flush=True)
    descriptive = descriptive_best_column(
        data.matrix,
        data.feature_names,
        bot_idx,
        friday_benign_idx,
        np.asarray(fold["calibration_indices"], dtype=int),
        labels,
    )
    pipeline, pipeline_names = pipeline_matrix(data.matrix, data.feature_names)
    complementary = evaluate_complementary(
        pipeline,
        pipeline_names,
        data.ports,
        fold,
        labels,
        bot_idx,
        bot_split,
        friday_benign_idx,
    )
    hypothesis_inputs = build_hypothesis_inputs(
        census,
        features,
        shift,
        published["briefs"],
        capacity,
        descriptive,
        bot_in_train,
        bot_in_friday_test,
    )
    summary = summarize_hypotheses(hypothesis_inputs)
    block_counts = Counter(data.assigned_blocks[index] for index in bot_idx.tolist())
    payload = {
        "schema_version": "sentinel.cicids2017.bot_recall.v1",
        "holdout_scored": False,
        "sealed_validation_sample_scored": False,
        "sealed_calibration_sample_scored": False,
        "tgn_retrained": False,
        "files_opened": data.files_opened,
        "friday_morning_stop_exclusive": 78426,
        "sealed_rows_skipped": data.sealed_rows_skipped,
        "development_rows": int(data.labels.size),
        "development_id_sha256": digest,
        "development_prevalence": data.prevalence,
        "published_bot_rows": PUBLISHED_BOT_ROWS,
        "label_census": census,
        "bot_rows_by_block": dict(block_counts),
        "friday_pre_holdout": {
            "train_rows": int(train.size),
            "train_attacks": int(np.sum(labels[train] == 1)),
            "bot_in_train": bot_in_train,
            "test_rows": int(test.size),
            "test_attacks": int(np.sum(labels[test] == 1)),
            "bot_in_test": bot_in_friday_test,
            "friday_benign_rows": int(friday_benign_idx.size),
            "calibration_rows": int(fold["calibration_indices"].size),
            "calibration_benign_rows": int(
                np.sum(labels[np.asarray(fold["calibration_indices"], dtype=int)] == 0)
            ),
        },
        "bot_groups": {
            "group_count": bot_split["group_count"],
            "rows_per_group": bot_split["rows_per_group"],
            "estimable": bot_split["estimable"],
            "reason": bot_split["reason"],
        },
        "feature_separation": features,
        "distribution_shift": shift,
        "models_without_bot": published["models"],
        "capacity": {
            key: value
            for key, value in capacity.items()
            if key
            not in {
                "bot_versus_benign",
                "attack_mixture_plus_bot",
            }
        },
        "capacity_models": {
            "bot_versus_benign": capacity.get("bot_versus_benign"),
            "attack_mixture_plus_bot": capacity.get("attack_mixture_plus_bot"),
        },
        "descriptive_best_column": descriptive,
        "complementary_detectors": complementary,
        "hypothesis_inputs": hypothesis_inputs,
        "summary": summary,
        "dataset_required": dataset_required(
            summary, int(bot_split["group_count"]), identity_present=False
        ),
        "dataset_spec": "coordination/evidence/DETECT/DATASET_SPEC.md",
        "decision_for_user": decision_for_user(summary),
        "cic_flow_identity_present": False,
        "cic_fields_absent": [
            "timestamp",
            "source IP",
            "destination IP",
            "source port",
            "protocol",
            "per-packet size sequence",
        ],
    }
    write_json(output, payload)
    print(summary["primary_cause"], flush=True)


if __name__ == "__main__":
    sys.exit(main())
