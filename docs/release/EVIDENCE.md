# W08 evidence notes

Candidate base SHA: `5beb0d51e8f0dcfbf49cb274d8230545eb53e2f7`

These notes travel with the branch. The coordinator record is `coordination/evidence/W08/RESULT.json` on the primary checkout. This file does not accept W08. A later `coordination/evidence/W08/FIX.json` on the primary checkout records the candidate SHA and the command exit codes. This file does not mark W08 accepted.

The slice used synthetic fixtures only. GitHub was not written. Live capture was not run. No secret was committed. No signing key was created. Artifacts were not signed.

## Provenance translation

`adapter_name` versus `adapter` is a pipeline translation, not a closed contract change. The adapter still builds provenance with `adapter_name`. The durable parser still requires `provenance.adapter` and still rejects unknown provenance fields, including `adapter_name`. `src/pipeline.translate.translate_adapter_event` copies the original adapter identity onto `adapter` before publish. `src/ingestion` and `src/processing` were not edited.

On `tests/fixtures/release/flow_replay.jsonl` the identity string is `flow_metadata` on both sides of that translation.

## Fixture path

One PostgreSQL row for that `event_id` was committed before Redis ACK. Killing the worker after the commit and before ACK left that one row. Restarting the consumer acknowledged the pending entry and did not insert another row for the same `event_id`. Backup and restore of the ephemeral database kept the row. That restore does not agree an RPO or an RTO.

`threshold_approval: test` with `allow_test_approval` can set `production_ready` for a fixture activation and rollback. That is not a release approval. The demo `InferenceService.predict` score is demo. It is not a detection-quality result.

A default readiness service stayed `production_ready: false` because `src.inference.readiness.FEATURE_VERSION` is still unset. The fixture activation passed `feature_processing_record()["feature_version"]` (`sentinel.features.v1`) explicitly. That does not close the quality gate.

The overload fixture moved the drop counter and the backpressure counter. It does not measure capacity or latency.

RPO, RTO, retention duration, declared load, and the pilot false-alert budget are not agreed. No number is recorded for them.

## Commands and exit codes

Project `w08-release-2`. Redis `127.0.0.1:16379`. PostgreSQL `127.0.0.1:15432`. Ports 6379, 8000, 3000, and 8443 were not published. Containers, volumes, and the compose network were removed after the tests.

| Command | Exit |
| --- | --- |
| `docker compose -p w08-release-2 -f /tmp/w08-release-2-compose.yml up -d` | 0 |
| `pytest tests/test_release_slice.py -q --tb=line` | 0 (6 passed) |
| `pytest tests/test_api.py tests/test_readiness.py tests/test_ingestion.py tests/test_durable.py tests/test_siem_export.py -q --tb=line` | 0 (61 passed) |
| `docker compose -p w08-release-2 -f /tmp/w08-release-2-compose.yml down -v` | 0 |

Interpreter: `python` on `PATH` in the active environment. `PYTHONPATH=.`. `TORCH_DEVICE=cpu`. These exit codes do not accept a scorecard gate.

## Open gates

Each gate is open and unmeasured.

- scorecard recall: open, unmeasured
- precision: open, unmeasured
- false positives: open, unmeasured
- p95 latency: open, unmeasured
- unexplained loss: open, unmeasured
- availability: open, unmeasured
- agreed RPO/RTO: open, unmeasured
- hosted CI ubuntu-26.04 + Python 3.11: open, unmeasured
- pilot authorization: open, unmeasured
- production promotion: open, unmeasured

See `docs/release/RUNBOOK.md` for the commands and the fixture observations.
