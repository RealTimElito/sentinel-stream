#!/usr/bin/env python3
"""Fit CIC-IDS2017 on the train slice and score the validation slice only.

Current inventory lists Friday DDoS, Infiltration, and PortScan and does not
open them. Current indexing does not request Friday morning index 78426.
The historical inventory pass did open Infiltration and PortScan to count
labels, and the older calendar index did read Friday morning and Friday DDoS
to place the split. Those reads happened and are not recomputed. Feature
reloads use ``load_selected_rows``, which fails before the record is read when
asked for Friday morning index 78426 or later, or for Friday DDoS, Infiltration,
or PortScan. The time holdout is not scored. Numbers from this script are
validation measurements, not a final holdout result.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
from pathlib import Path
from typing import Any, Dict, Mapping, Sequence

from src.ml.cicids2017 import (
    ENVIRONMENT_HOLDOUT_FILENAMES,
    FEATURE_MAP_VERSION,
    HoldoutCaptureError,
    assert_no_machine_paths,
    composition,
    file_sha256,
    index_eligible_captures,
    inventory_directory,
    load_selected_rows,
    time_split_index,
)
from src.ml.evaluation import state_dict_sha256
from src.ml.validation_measurement import (
    class_capped_training_sample,
    measure_assigned_splits,
    ranking_claim,
    split_ordered_training_period,
    systematic_sample,
)

SAMPLING_RULE = (
    "Time order is the published capture calendar, then file row order. "
    "Environment-holdout captures are not opened for fit, calibration, or scoring. "
    "The final time holdout is not scored. "
    "Inside the pre-validation training period, the later calibration_fraction is the "
    "calibration pool and the earlier remainder is the fit pool. "
    "The fit sample keeps each attack category in that pool, in calendar order, up to "
    "fit_class_cap rows via a systematic sample. BENIGN uses the same cap and is also "
    "capped at the number of selected attack rows, so the fit sample is not a 98 percent "
    "benign draw when any attack is present. Categories are concatenated with BENIGN "
    "first and then attack names in sorted order. The model seed is not used. "
    "The calibration sample is a systematic, prevalence-preserving sample of the "
    "calibration pool and is disjoint from the fit sample. The decision threshold and "
    "the Platt calibrator are fit on that calibration sample only, then frozen. "
    "The validation sample is a systematic, prevalence-preserving sample of the "
    "validation split. It does not choose the threshold and it excludes the time holdout. "
    "The export has no timestamp, IP, protocol, or source port. Those fields are not "
    "invented as measurements. The label is not a graph feature. The calendar order key "
    "is withheld from the graph time encoder."
)

LIMITATIONS = (
    "metrics_are_validation_not_final_holdout",
    "decision_threshold_is_frozen_on_a_training_period_calibration_slice",
    "validation_rows_are_not_used_to_choose_the_threshold",
    "fit_sample_is_class_capped_inside_the_pre_validation_training_period",
    "calibration_and_validation_samples_are_systematic_and_prevalence_preserving",
    "export_has_no_timestamp_ip_protocol_or_source_port",
    "those_fields_are_not_invented_as_measured_features",
    "time_axis_is_capture_calendar_then_file_row_order",
    "calendar_order_key_is_not_a_graph_time_feature",
    "graphs_do_not_use_the_label_as_a_feature",
    "each_graph_is_one_flow_and_memory_resets_every_forward",
    "environment_holdout_files_are_not_opened_by_the_trainer",
    "time_holdout_rows_are_not_scored",
    "one_validation_report_after_the_protocol_fix",
    "not_a_release_measurement",
)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    args = _parse_args()
    device = os.environ.get("TORCH_DEVICE", "cpu")
    raw_dir = Path(args.raw_dir)
    print("inventory", flush=True)
    inventory = inventory_directory(raw_dir)
    print("index eligible captures", flush=True)
    flows, _stats = index_eligible_captures(raw_dir)
    _refuse_unopened_reserved_captures(inventory)
    parts = time_split_index(
        flows,
        train_quantile=args.train_quantile,
        validation_quantile=args.validation_quantile,
    )
    fit_pool, calibration_pool = split_ordered_training_period(
        parts["train"], args.calibration_fraction
    )
    fit_sample = class_capped_training_sample(
        fit_pool, args.fit_class_cap, lambda item: item.category
    )
    calibration_sample = systematic_sample(calibration_pool, args.max_calibration)
    validation_sample = systematic_sample(parts["validation"], args.max_validation)
    _assert_sample_boundaries(
        fit_sample, calibration_sample, validation_sample, parts["held_out_time"]
    )
    fit_benign_fraction = _benign_fraction(fit_sample)
    fit_attack_categories = sorted(
        {item.category for item in fit_sample if item.category != "BENIGN"}
    )
    if fit_attack_categories and fit_benign_fraction > 0.9:
        raise RuntimeError(
            "class cap failed: the fit sample is still more than 90 percent benign "
            f"({fit_benign_fraction:.4f}) while attacks are present: {fit_attack_categories}"
        )
    population = (
        "full_validation_split"
        if len(validation_sample) == len(parts["validation"])
        else "systematic_sample_of_validation_split"
    )
    print(
        f"load fit={len(fit_sample)} calibration={len(calibration_sample)} "
        f"validation={len(validation_sample)} time_holdout={len(parts['held_out_time'])} "
        f"device={device} fit_benign_fraction={fit_benign_fraction:.4f}",
        flush=True,
    )
    print("fit_sample_labels", composition(fit_sample), flush=True)
    print("calibration_sample_labels", composition(calibration_sample), flush=True)
    print("validation_sample_labels", composition(validation_sample), flush=True)
    train_rows = load_selected_rows(raw_dir, fit_sample, "train")
    calibration_rows = load_selected_rows(raw_dir, calibration_sample, "calibration")
    validation_rows = load_selected_rows(raw_dir, validation_sample, "validation")
    environment_rows = _holdout_row_count(inventory)
    report = measure_assigned_splits(
        train_rows,
        validation_rows,
        held_out_captures=ENVIRONMENT_HOLDOUT_FILENAMES,
        held_out_time_start=parts["held_out_time"][0].order_key,
        held_out_time_count=len(parts["held_out_time"]),
        held_out_environment_count=environment_rows,
        train_quantile=args.train_quantile,
        validation_quantile=args.validation_quantile,
        seed=args.seed,
        epochs=args.epochs,
        learning_rate=args.learning_rate,
        weight_decay=args.weight_decay,
        device=device,
        metrics_population=population,
        include_row_ids=False,
        calibration_rows=calibration_rows,
        calibration_fraction=args.calibration_fraction,
        verbose=False,
    )
    trainer = report.pop("trainer")
    model = report.pop("model")
    checkpoint = Path(args.checkpoint)
    checkpoint.parent.mkdir(parents=True, exist_ok=True)
    trainer.save_model(str(checkpoint))
    summary = _summary(
        report,
        inventory=inventory,
        parts=parts,
        fit_pool=fit_pool,
        calibration_pool=calibration_pool,
        fit_sample=fit_sample,
        calibration_sample=calibration_sample,
        validation_sample=validation_sample,
        fit_class_cap=args.fit_class_cap,
        calibration_fraction=args.calibration_fraction,
        checkpoint_name=checkpoint.name,
        state_dict_sha256=state_dict_sha256(model.state_dict()),
        checkpoint_sha256=file_sha256(checkpoint),
    )
    assert_no_machine_paths(summary)
    _write(Path(args.summary), summary)
    if args.evidence:
        evidence = {
            "raw_dir": str(raw_dir.resolve()),
            "inventory": inventory,
            "summary": summary,
            "holdout_scored": False,
            "final_time_holdout_scored": False,
            "environment_holdout_captures_scored": False,
            "validation_scoring_passes": 1,
            "note": "Local paths stay in this evidence file and out of git.",
        }
        _write(Path(args.evidence), evidence)
    validation = summary["measurement"]["comparison"]["validation"]
    print("validation_not_holdout", population, flush=True)
    print("holdout_scored", False, flush=True)
    for name, metrics in validation.items():
        ranking = summary["ranking_on_validation"][name]
        print(
            name,
            "precision",
            metrics["precision"],
            "recall",
            metrics["recall"],
            "fpr",
            metrics["false_positive_rate"],
            "pr_auc",
            metrics["pr_auc"],
            "prevalence",
            metrics["positive_prevalence"],
            "roc_auc",
            metrics["roc_auc"],
            "ranking_metric",
            ranking["ranking_metric"],
            "positives_rank_above_negatives",
            ranking["positives_rank_above_negatives"],
            flush=True,
        )


def _summary(
    report: Mapping[str, Any],
    *,
    inventory: Mapping[str, Any],
    parts: Mapping[str, Sequence[Any]],
    fit_pool: Sequence[Any],
    calibration_pool: Sequence[Any],
    fit_sample: Sequence[Any],
    calibration_sample: Sequence[Any],
    validation_sample: Sequence[Any],
    fit_class_cap: int,
    calibration_fraction: float,
    checkpoint_name: str,
    state_dict_sha256: str,
    checkpoint_sha256: str,
) -> Dict[str, Any]:
    files = []
    for item in inventory["files"]:
        files.append(
            {
                "name": item["name"],
                "bytes": item["bytes"],
                "sha256": item["sha256"],
                "data_rows": item["data_rows"],
                "blank_labels": item["blank_labels"],
                "bad_column_counts": item["bad_column_counts"],
                "nonfinite_numeric_cells": item["nonfinite_numeric_cells"],
                "labels": item["labels"],
                "environment_holdout": item["environment_holdout"],
                "timestamp_column_present": item["timestamp_column_present"],
                "endpoint_columns_present": item["endpoint_columns_present"],
                "protocol_column_present": item["protocol_column_present"],
            }
        )
    validation_metrics = report["comparison"]["validation"]
    return {
        "schema_version": "sentinel.cicids2017.validation_summary.v2",
        "metrics_split": "validation",
        "final_holdout_evaluated": False,
        "holdout_scored": False,
        "release_metrics_claimed": False,
        "threshold_approval": "test",
        "production_ready": False,
        "download_executed": False,
        "capture_live": False,
        "validation_scoring_passes": 1,
        "feature_map_version": FEATURE_MAP_VERSION,
        "time_axis": inventory["time_axis"],
        "timestamp_column_present": inventory["timestamp_column_present"],
        "endpoint_columns_present": inventory["endpoint_columns_present"],
        "unmeasured_export_fields": [
            "timestamp",
            "src_ip",
            "dst_ip",
            "protocol",
            "src_port",
        ],
        "dataset_files": files,
        "sampling_rule": SAMPLING_RULE,
        "sample": {
            "method": "class_capped_fit_systematic_calibration_and_validation",
            "seed_used_for_row_selection": False,
            "fit_class_cap": fit_class_cap,
            "calibration_fraction_of_training_period": calibration_fraction,
            "benign_also_capped_at_selected_attack_rows": True,
            "train_rows_in_split": len(parts["train"]),
            "fit_pool_rows": len(fit_pool),
            "calibration_pool_rows": len(calibration_pool),
            "fit_rows": len(fit_sample),
            "calibration_rows": len(calibration_sample),
            "fit_benign_fraction": _benign_fraction(fit_sample),
            "validation_rows_in_split": len(parts["validation"]),
            "validation_rows_scored": len(validation_sample),
            "fit_population": "class_capped_sample_of_pre_validation_fit_pool",
            "calibration_population": "systematic_sample_of_training_period_calibration_pool",
            "scored_population": report["metrics_population"],
            "fit_composition": composition(fit_sample),
            "calibration_composition": composition(calibration_sample),
            "validation_sample_composition": composition(validation_sample),
            "excluded_from_fit_and_threshold": [
                "validation_split",
                "time_holdout",
                "environment_holdout_files",
            ],
        },
        "ranking_on_validation": {
            name: _ranking(metrics) for name, metrics in validation_metrics.items()
        },
        "split_composition_not_model_metrics": {
            "train": composition(parts["train"]),
            "fit_pool": composition(fit_pool),
            "calibration_pool": composition(calibration_pool),
            "validation": composition(parts["validation"]),
            "time_holdout_unscored": composition(parts["held_out_time"]),
        },
        "untouched_holdout": {
            "evaluated": False,
            "environment_filenames": list(ENVIRONMENT_HOLDOUT_FILENAMES),
            "environment_label_counts": _holdout_labels(inventory),
            "time_holdout_rows": len(parts["held_out_time"]),
            "time_holdout_first_capture": parts["held_out_time"][0].capture_id,
            "time_holdout_first_row_index": parts["held_out_time"][0].row_index,
        },
        "measurement": report,
        "checkpoint": {
            "file_name": checkpoint_name,
            "gitignored": True,
            "state_dict_sha256": state_dict_sha256,
            "file_sha256": checkpoint_sha256,
            "contains_raw_flows": False,
        },
        "limitations": list(LIMITATIONS),
    }


def _ranking(metrics: Mapping[str, Any]) -> Dict[str, Any]:
    """ROC-AUC ranking claim. Mean scores stay on the model metrics and are not the claim."""
    return ranking_claim(metrics)


def _benign_fraction(flows: Sequence[Any]) -> float:
    if not flows:
        return 0.0
    benign = sum(1 for item in flows if item.category == "BENIGN")
    return float(benign) / float(len(flows))


def _assert_sample_boundaries(
    fit_sample: Sequence[Any],
    calibration_sample: Sequence[Any],
    validation_sample: Sequence[Any],
    holdout: Sequence[Any],
) -> None:
    blocked = set(ENVIRONMENT_HOLDOUT_FILENAMES)
    groups = {
        "fit": fit_sample,
        "calibration": calibration_sample,
        "validation": validation_sample,
        "time_holdout": holdout,
    }
    seen: Dict[str, str] = {}
    bounds: Dict[str, tuple[float, float]] = {}
    for name, items in groups.items():
        if not items:
            raise ValueError(f"{name} sample is empty")
        keys = [float(item.order_key) for item in items]
        bounds[name] = (min(keys), max(keys))
        for item in items:
            if name != "time_holdout" and item.capture_id in blocked:
                raise ValueError(f"{name} sample includes environment holdout {item.capture_id}")
            previous = seen.get(item.row_id)
            if previous is not None:
                raise ValueError(f"row {item.row_id} is in both {previous} and {name}")
            seen[item.row_id] = name
    fit_end = bounds["fit"][1]
    calibration_start, calibration_end = bounds["calibration"]
    validation_start, validation_end = bounds["validation"]
    holdout_start = bounds["time_holdout"][0]
    ordered = (
        fit_end < calibration_start
        and calibration_end < validation_start
        and validation_end < holdout_start
    )
    if not ordered:
        raise ValueError("samples are not ordered fit, calibration, validation, then holdout")


def _refuse_unopened_reserved_captures(inventory: Mapping[str, Any]) -> None:
    """Stop before scoring when the current inventory did not read a reserved file.

    The historical label census stays in the validation record. An empty label
    map is not a new count of those captures.
    """
    unread = [str(item["name"]) for item in inventory["files"] if item.get("opened") is False]
    if unread:
        raise HoldoutCaptureError(
            "current inventory did not open reserved captures: "
            + ", ".join(unread)
            + ". Historical inventory counts are not recomputed."
        )


def _holdout_labels(inventory: Mapping[str, Any]) -> Dict[str, Dict[str, int]]:
    labels = {}
    for item in inventory["files"]:
        if not item["environment_holdout"] or item.get("opened") is False:
            continue
        labels[str(item["name"])] = dict(item["labels"])
    return labels


def _holdout_row_count(inventory: Mapping[str, Any]) -> int:
    total = 0
    for item in inventory["files"]:
        if not item["environment_holdout"]:
            continue
        if item.get("opened") is False or item.get("data_rows") is None:
            raise HoldoutCaptureError(
                "current inventory did not open "
                f"{item['name']}; historical label counts are not recomputed"
            )
        total += int(item["data_rows"])
    return total


def _write(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(_json_ready(payload), indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def _json_ready(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): _json_ready(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_ready(item) for item in value]
    if isinstance(value, float):
        return value
    return value


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--raw-dir", required=True)
    parser.add_argument("--fit-class-cap", type=int, default=400)
    parser.add_argument("--calibration-fraction", type=float, default=0.2)
    parser.add_argument("--max-calibration", type=int, default=2000)
    parser.add_argument("--max-validation", type=int, default=4000)
    parser.add_argument("--epochs", type=int, default=2)
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--train-quantile", type=float, default=0.70)
    parser.add_argument("--validation-quantile", type=float, default=0.85)
    parser.add_argument("--learning-rate", type=float, default=1e-3)
    parser.add_argument("--weight-decay", type=float, default=1e-5)
    parser.add_argument("--checkpoint", default="models/cicids2017_validation.pt")
    parser.add_argument("--summary", default="eval/cicids2017_validation.json")
    parser.add_argument("--evidence", default="")
    return parser.parse_args()


if __name__ == "__main__":
    main()
