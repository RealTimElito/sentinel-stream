#!/usr/bin/env python3
"""Score the synthetic contract fixture, or refuse a real dataset.

The command does not download a dataset, pcap, or CSV, and it does not open
the CIC-IDS2017 Friday holdout. It reads eval/cicids2017_validation.json only
to check the historical digest, and it does not rewrite that file.

Run from the repository root:

    PYTHONPATH=. python scripts/evaluate_cross_dataset.py --dataset synthetic
    PYTHONPATH=. python scripts/evaluate_cross_dataset.py --dataset ctu-13
    PYTHONPATH=. python scripts/evaluate_cross_dataset.py --dataset ctu-13-pcap
    PYTHONPATH=. python scripts/evaluate_cross_dataset.py --dataset cse-cic-ids2018
    PYTHONPATH=. python scripts/evaluate_cross_dataset.py --dataset unsw-nb15
    PYTHONPATH=. python scripts/evaluate_cross_dataset.py --dataset iot-23

Exit 0 writes the synthetic report to stdout. Exit 2 refuses a real dataset.
Exit 3 means the imported stack is not scikit-learn==1.9.1 and xgboost==3.4.1.
Exit 4 means the historical validation digest changed. A fit uses
LogisticRegression(C=1.0). production_ready stays false.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from src.ml.cross_dataset import (
    QUALIFICATION_RELATIVE,
    MeasurementPinError,
    QualificationError,
    assert_validation_digest,
    evaluate,
    load_qualification,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Cross-dataset evaluation with a qualification gate."
    )
    parser.add_argument("--dataset", required=True)
    parser.add_argument("--qualification", default=str(QUALIFICATION_RELATIVE))
    args = parser.parse_args(argv)
    qualification_path = Path(args.qualification)
    try:
        assert_validation_digest(Path("."))
        if args.dataset.strip().lower() == "synthetic":
            report = evaluate("synthetic")
        else:
            report = evaluate(args.dataset, load_qualification(qualification_path))
    except MeasurementPinError as exc:
        print(str(exc), file=sys.stderr)
        return 3
    except QualificationError as exc:
        payload = {
            "dataset_id": args.dataset.strip().lower(),
            "refused": True,
            "fetched": False,
            "production_ready": False,
            "scorecard_gates_claimed": False,
            "model_selected_by_mean_recall": False,
            "message": str(exc),
        }
        json.dump(payload, sys.stdout, indent=2)
        sys.stdout.write("\n")
        return 2
    json.dump(report, sys.stdout, indent=2)
    sys.stdout.write("\n")
    if report.get("production_ready") is not False:
        print("production_ready must stay false", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
