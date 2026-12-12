#!/usr/bin/env python3
"""Replay synthetic ingestion fixtures offline.

This script does not open a network interface and does not start live capture.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from src.ingestion.adapters import ingest_fixture
from src.ingestion.publish import Publisher


def _refused(path: Path) -> bool:
    if path.name == "capture_live.py":
        return True
    for candidate in (path.parts, Path(path).absolute().parts):
        for index in range(len(candidate) - 1):
            if candidate[index] == "data" and candidate[index + 1] == "raw":
                return True
    return False


def replay_file(path: Path, max_queue_size: int) -> dict:
    publisher = Publisher(max_queue_size=max_queue_size, accounting="replay")
    ingest_fixture(path, publisher)
    publisher.assert_invariants()
    snapshot = publisher.snapshot()
    return {
        "path": str(path),
        "event_ids": [event["event_id"] for event in snapshot["events"]],
        "counters": snapshot["counters"],
        "unexplained_loss": snapshot["unexplained_loss"],
        "reject_reasons": snapshot["reject_reasons"],
        "events": snapshot["events"],
        "accounting": snapshot["accounting"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Replay synthetic ingestion fixtures offline")
    parser.add_argument("fixtures", nargs="+", help="JSONL fixture paths")
    parser.add_argument("--max-queue-size", type=int, default=1000)
    args = parser.parse_args(argv)
    if args.max_queue_size < 0:
        return 2
    reports = []
    for fixture in args.fixtures:
        path = Path(fixture)
        if _refused(path):
            print(json.dumps({"error": "refused_path", "path": fixture}), file=sys.stderr)
            return 2
        if not path.is_file():
            print(json.dumps({"error": "missing_fixture", "path": fixture}), file=sys.stderr)
            return 2
        reports.append(replay_file(path, args.max_queue_size))
    json.dump(
        {
            "accounting": "replay",
            "input_class": "synthetic_fixture",
            "live_capture": False,
            "fixtures": reports,
        },
        sys.stdout,
        indent=2,
        sort_keys=True,
    )
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
