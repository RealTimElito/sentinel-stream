# Scored-path scorecard

This scorecard states the release gates for the fixture replay path. It does not accept that path. It does not claim hosted-green. Raw local measurements and host hardware notes are not part of this publication.

Contract revision: `5b97c8fb06cd4a78e66408d7c036a0fd72935783-v1-contracts`. Frozen contracts were not edited.

Input class: `synthetic_fixture`, derived from `tests/fixtures/release/flow_replay.jsonl`. No dataset was downloaded. `capture_live.py` was not run. `make docker-up` was not run. Host ports 6379, 8000, 3000, and 8443 are not the ephemeral ports used for fixture checks.

The checkpoint used by the fixture path is a demo checkpoint. `production_ready` stays false while the readiness reason is `checkpoint_demo_only`. A numeric score from that checkpoint is not a detection-quality result.

`src/pipeline/scored_path.py` reads `event_json` from Redis, maps `event_timestamp` to `timestamp`, and calls `InferenceService.predict` inside the first `ResultStore.commit` of the batch, before that insert. A production-ready checkpoint is refused. `docs/release/EVIDENCE.md` and `docs/release/RUNBOOK.md` remain the ingest-to-alert fixture notes. No scorecard gate is passed here.

## Open gates

Each row stays open. Nothing in this scorecard passes it.

| Open gate | Status |
| --- | --- |
| scorecard recall | Open. No approved labeled holdout is published with this candidate. |
| precision | Open. Same reason. |
| false positives | Open. No approved benign holdout. The pilot false-alert budget is not agreed. |
| p95 latency | Open. Declared load is not agreed. Fixture timings are not a closed latency gate. |
| unexplained loss | Open. Declared capacity is not agreed. |
| availability | Open. No agreed observation window is published here. |
| agreed RPO/RTO | Open. RPO, RTO, and retention duration are not agreed. |
| hosted CI ubuntu-26.04 + Python 3.11 | Open. This candidate does not claim a hosted Actions result. |
| pilot authorization | Open. Not granted. |
| production promotion | Open. Not authorized. |

Local fixture commands use `python` on `PATH` with `PYTHONPATH=.` and `TORCH_DEVICE=cpu`. They are not a reproduction of `.github/workflows/ci.yml`.
