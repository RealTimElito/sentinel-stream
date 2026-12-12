#!/usr/bin/env python3
"""Fit CIC-IDS2017 on the train slice and score the validation slice only.

Environment-holdout captures are inventoried for provenance and are not opened
by the trainer. The time holdout is not scored. Numbers from this script are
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
    assert_no_machine_paths,
    composition,
    file_sha256,
    index_eligible_captures,
    inventory_directory,
    load_selected_rows,
    time_split_index,
)
from src.ml.evaluation import state_dict_sha256
from src.ml.validation_measurement import measure_assigned_splits, systematic_sample

LIMITATIONS = (
    "metrics_are_validation_not_final_holdout",
    "threshold_was_selected_on_the_same_validation_rows",
    "operating_metrics_are_optimistic_relative_to_the_untouched_holdout",
    "scored_rows_are_a_systematic_sample_when_the_split_exceeds_the_cap",
    "export_has_no_timestamp_column",
    "time_axis_is_capture_calendar_then_file_row_order",
    "export_has_no_endpoint_addresses",
    "each_graph_is_one_flow_and_memory_resets_every_forward",
    "environment_holdout_files_are_not_opened_by_the_trainer",
    "time_holdout_rows_are_not_scored",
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
    parts = time_split_index(
        flows,
        train_quantile=args.train_quantile,
        validation_quantile=args.validation_quantile,
    )
    train_sample = systematic_sample(parts["train"], args.max_train)
    validation_sample = systematic_sample(parts["validation"], args.max_validation)
    population = (
        "full_validation_split"
        if len(validation_sample) == len(parts["validation"])
        else "systematic_sample_of_validation_split"
    )
    print(
        f"load train={len(train_sample)} validation={len(validation_sample)} "
        f"time_holdout={len(parts['held_out_time'])} device={device}",
        flush=True,
    )
    print("train_sample_labels", composition(train_sample), flush=True)
    print("validation_sample_labels", composition(validation_sample), flush=True)
    train_rows = load_selected_rows(raw_dir, train_sample, "train")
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
        train_sample_count=len(train_sample),
        validation_sample_count=len(validation_sample),
        full_train_count=len(parts["train"]),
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
            "note": "Local paths stay in this evidence file and out of git.",
        }
        _write(Path(args.evidence), evidence)
    validation = summary["measurement"]["comparison"]["validation"]
    print("validation_not_holdout", population, flush=True)
    for name, metrics in validation.items():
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
            flush=True,
        )


def _summary(
    report: Mapping[str, Any],
    *,
    inventory: Mapping[str, Any],
    parts: Mapping[str, Sequence[Any]],
    train_sample_count: int,
    validation_sample_count: int,
    full_train_count: int,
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
            }
        )
    return {
        "schema_version": "sentinel.cicids2017.validation_summary.v1",
        "metrics_split": "validation",
        "final_holdout_evaluated": False,
        "release_metrics_claimed": False,
        "threshold_approval": "test",
        "production_ready": False,
        "download_executed": False,
        "capture_live": False,
        "feature_map_version": FEATURE_MAP_VERSION,
        "time_axis": inventory["time_axis"],
        "timestamp_column_present": inventory["timestamp_column_present"],
        "endpoint_columns_present": inventory["endpoint_columns_present"],
        "dataset_files": files,
        "sample": {
            "method": "systematic_endpoints_included",
            "seed_used_for_row_selection": False,
            "train_rows_in_split": full_train_count,
            "train_rows_fit": train_sample_count,
            "validation_rows_in_split": len(parts["validation"]),
            "validation_rows_scored": validation_sample_count,
            "fit_population": (
                "full_train_split"
                if train_sample_count == full_train_count
                else "systematic_sample_of_train_split"
            ),
            "scored_population": report["metrics_population"],
        },
        "split_composition_not_model_metrics": {
            "train": composition(parts["train"]),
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


def _holdout_labels(inventory: Mapping[str, Any]) -> Dict[str, Dict[str, int]]:
    labels = {}
    for item in inventory["files"]:
        if item["environment_holdout"]:
            labels[str(item["name"])] = dict(item["labels"])
    return labels


def _holdout_row_count(inventory: Mapping[str, Any]) -> int:
    return sum(int(item["data_rows"]) for item in inventory["files"] if item["environment_holdout"])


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
    parser.add_argument("--max-train", type=int, default=4000)
    parser.add_argument("--max-validation", type=int, default=2000)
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
