#!/usr/bin/env python3
"""Replay a contract engine through Redis, predict-inside-commit, and Postgres.

Ephemeral Redis and Postgres listen on loopback high ports and are removed
before the process exits. The Friday holdout is not read. The checkpoint stays
unready. Wide CICFlowMeter and histogram-entropy checkpoints are refused
before any score.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import time
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

import joblib
import numpy as np
import psycopg

from src.detection.contract import (
    contract_with_destination_port,
    contract_without_destination_port,
    cicflowmeter_research_schema,
    contract_variant,
    HISTOGRAM_ENTROPY_KIND,
)
from src.detection.engine import (
    CalibrationReference,
    EngineCheckpoint,
    FrozenThreshold,
    Provenance,
    SwappableEngine,
)
from src.detection.replay import rejection_record, run_contract_scored_replay
from src.detection.runtime import bind_contract_engine, probability_score_fn
from src.ml.cicids2017 import assert_no_machine_paths
from src.ml.development_folds import RAW_HEADER
from src.pipeline.orchestrator import ReleaseOrchestrator

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "release" / "contract_packets.jsonl"
MIGRATIONS = ROOT / "migrations"
REDIS_NAME = "sentinel-contract-redis"
POSTGRES_NAME = "sentinel-contract-postgres"
REDIS_PORT = 16381
POSTGRES_PORT = 15433
DATABASE_URL = f"postgresql://sentinel@127.0.0.1:{POSTGRES_PORT}/sentinel_durable"


def _json_ready(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): _json_ready(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_ready(item) for item in value]
    if isinstance(value, np.floating):
        number = float(value)
        return number if math_finite(number) else None
    if isinstance(value, np.integer):
        return int(value)
    return value


def math_finite(number: float) -> bool:
    return number == number and number not in {float("inf"), float("-inf")}


def write_json(path: Path, payload: Mapping[str, Any]) -> None:
    ready = _json_ready(payload)
    assert_no_machine_paths(ready)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(ready, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _refused_engine(schema: Any, label: str) -> SwappableEngine:
    def score(_features: Mapping[str, float]) -> float:
        raise AssertionError(f"{label} was scored")

    checkpoint = EngineCheckpoint(
        provenance=Provenance(
            name=label,
            version=schema.version,
            family=label,
            data_hash="research-reference",
            split_id="not-live",
        ),
        feature_schema=schema,
        threshold=FrozenThreshold(value=0.5, version="research-threshold"),
        calibration=CalibrationReference(reference_id="research", split_id="not-live"),
        fixture_validation_score=0.0,
    )
    return SwappableEngine(checkpoint, score)


def rejection_measurements() -> dict[str, Any]:
    live = contract_with_destination_port()
    wide = _refused_engine(cicflowmeter_research_schema(RAW_HEADER), "cicflowmeter_78")
    histogram = _refused_engine(
        contract_variant(
            include_port=True, entropy_kind=HISTOGRAM_ENTROPY_KIND
        ).to_feature_schema(),
        "histogram_shannon",
    )
    return {
        "cicflowmeter_78": rejection_record(wide, live),
        "histogram_shannon": rejection_record(histogram, live),
    }


def _contract_for(schema_id: str):
    for contract in (contract_with_destination_port(), contract_without_destination_port()):
        if contract.schema_id == schema_id:
            return contract
    raise RuntimeError("saved checkpoint schema is not a live contract")


def load_saved_engine(path: Path):
    payload = joblib.load(path)
    if payload.get("production_ready"):
        raise RuntimeError("refusing a production-ready checkpoint")
    contract = _contract_for(str(payload["schema_id"]))
    scaler = None
    if payload.get("scaler_mean") is not None:
        scaler = (payload["scaler_mean"], payload["scaler_std"])
    engine = bind_contract_engine(
        contract=contract,
        score_fn=probability_score_fn(payload["model"], contract, scaler),
        threshold=float(payload["threshold"]),
        threshold_version="friday_pre_holdout-1pct",
        family=str(payload["family"]),
        split_id=str(payload["split_id"]),
        data_hash=str(payload["schema_id"]),
        fixture_validation_score=0.0,
        name=f"contract_{payload['family']}",
    )
    return (
        engine,
        contract,
        {
            "source": "development_contract_fit",
            "family": payload["family"],
            "schema_id": payload["schema_id"],
            "threshold": float(payload["threshold"]),
            "split_id": payload["split_id"],
            "production_ready": False,
            "fixture_validation_score_is_a_holdout": False,
        },
    )


def fixture_engine():
    contract = contract_with_destination_port()

    def score(_features: Mapping[str, float]) -> float:
        return 0.2

    engine = bind_contract_engine(
        contract=contract,
        score_fn=score,
        threshold=0.5,
        threshold_version="fixture-constant",
        family="fixture_constant",
        split_id="synthetic_fixture",
        data_hash="fixture-constant",
        fixture_validation_score=0.0,
        name="fixture_constant",
    )
    return (
        engine,
        contract,
        {
            "source": "non_production_fixture_engine",
            "family": "fixture_constant",
            "schema_id": contract.schema_id,
            "threshold": 0.5,
            "production_ready": False,
        },
    )


def _docker(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", *args],
        check=check,
        capture_output=True,
        text=True,
    )


def start_services() -> None:
    _docker("rm", "-f", REDIS_NAME, POSTGRES_NAME, check=False)
    _docker(
        "run",
        "-d",
        "--name",
        REDIS_NAME,
        "-p",
        f"127.0.0.1:{REDIS_PORT}:6379",
        "redis:7-alpine",
    )
    _docker(
        "run",
        "-d",
        "--name",
        POSTGRES_NAME,
        "-p",
        f"127.0.0.1:{POSTGRES_PORT}:5432",
        "-e",
        "POSTGRES_USER=sentinel",
        "-e",
        "POSTGRES_DB=sentinel_durable",
        "-e",
        "POSTGRES_HOST_AUTH_METHOD=trust",
        "postgres:17-alpine",
    )


def wait_for_postgres() -> None:
    deadline = time.time() + 40
    last: Optional[BaseException] = None
    while time.time() < deadline:
        try:
            with psycopg.connect(DATABASE_URL, connect_timeout=2) as conn:
                conn.execute("SELECT 1")
            return
        except psycopg.Error as exc:
            last = exc
            time.sleep(0.4)
    raise RuntimeError(f"postgres did not become ready: {last}")


def stop_services() -> None:
    _docker("rm", "-f", REDIS_NAME, POSTGRES_NAME, check=False)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", default="")
    parser.add_argument(
        "--evidence", default="coordination/evidence/DETECT/REPLAY_MEASUREMENT.json"
    )
    args = parser.parse_args(argv)
    rejections = rejection_measurements()
    model_path = Path(args.model) if args.model else None
    if model_path is not None and model_path.is_file():
        engine, contract, description = load_saved_engine(model_path)
    else:
        engine, contract, description = fixture_engine()
    start_services()
    try:
        wait_for_postgres()
        orchestrator = ReleaseOrchestrator(
            redis_port=REDIS_PORT,
            database_url=DATABASE_URL,
            run_id="contract-replay",
            consumer_name="contract-replay",
            postgres_container=POSTGRES_NAME,
        )
        orchestrator.apply_schema(MIGRATIONS)
        orchestrator.store.truncate()
        client = orchestrator.buffer.redis_client
        if client is not None:
            client.flushdb()
        try:
            measured = run_contract_scored_replay(orchestrator, FIXTURE, engine, contract)
        finally:
            orchestrator.close()
    finally:
        stop_services()
    report = {
        "schema_version": "sentinel.contract.replay.v1",
        "production_ready": False,
        "detection_quality_result": False,
        "holdout_scored": False,
        "engine": description,
        "rejections_before_score": rejections,
        "replay": measured,
    }
    write_json(Path(args.evidence), report)
    print(
        json.dumps(
            {
                "events_in": measured["events_in"],
                "closed_flows": measured["closed_flows"],
                "alerts": measured["alerts"],
                "scores": measured["scores_out"],
                "schema_id": measured["schema_id"],
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
