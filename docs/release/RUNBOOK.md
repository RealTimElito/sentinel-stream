# W08 local release-slice runbook

Candidate base SHA: `5beb0d51e8f0dcfbf49cb274d8230545eb53e2f7`

Branch: `w08-release-candidate`. The candidate commit is the HEAD of that branch that contains this runbook. It was not pushed. W08 is not accepted. W09 was not started. Pilot and production promotion were not done.

Contract revision: `5b97c8fb06cd4a78e66408d7c036a0fd72935783-v1-contracts`.

Input class: `synthetic_fixture`. No dataset was downloaded. `capture_live.py` was not run. `make docker-up` was not run. Artifacts were not signed. No signing key was created.

## Provenance boundary

The flow-metadata adapter still emits `provenance.adapter_name` from `build_provenance`. `parse_stream_fields` still requires `provenance.adapter` and still rejects the unknown field `adapter_name`. `src/ingestion` and `src/processing` were not edited. The contract was not changed and is not closed by this slice.

`src/pipeline/translate.py` copies the adapter identity string from `adapter_name` onto `adapter` and then omits `adapter_name`, because that is the field name the durable parser accepts. The identity string is the same value (`flow_metadata` on this fixture). It is not dropped.

## What this slice checked

1. The flow-metadata adapter normalized `tests/fixtures/release/flow_replay.jsonl` into one `sentinel.event.v1` event. That event still has `provenance.adapter_name` and no `provenance.adapter`. `parse_stream_fields` still rejects that unchanged body.
2. The pipeline translation produced a body `parse_stream_fields` accepts. The stored provenance field `adapter` is the original adapter identity.
3. W01 readiness declined missing, corrupt, incompatible, untrusted, feature-mismatched, and demo-only checkpoints. A default service, which still has no feature version of its own, stayed unready (`feature_version_unknown`) on a fixture checkpoint. `threshold_approval: test` became `production_ready` only with `allow_test_approval`. That boolean is a fixture activation. It is not a release threshold and it is not a detection-quality result. `InferenceService.rollback` restored the previous readiness value.
4. One demo score was taken from `InferenceService.predict` while `production_ready` was false and the reason was `checkpoint_demo_only`. That score is demo. It is not a detection-quality result.
5. The durable consumer committed one PostgreSQL row for that `event_id` before Redis ACK. A second delivery of the same `event_id` stayed one row.
6. A worker killed after that commit and before ACK left exactly one row and one pending stream entry. A restart of the same consumer acknowledged that entry and did not insert a second row.
7. A `pg_dump` of the ephemeral database, followed by emptying the durable tables and `pg_restore`, kept that row. This is a local fixture restore. It is not an agreed RPO or RTO.
8. `tests/fixtures/release/overload.jsonl` with queue size 1 raised the existing drop counter and the existing backpressure counter. That observation is not a measured capacity or latency gate.

The unexplained-loss scorecard gate stays open. Declared capacity is not agreed. Fixture reconciliation is not that gate.

## Commands

Compose project `w08-release-2`. File used: `/tmp/w08-release-2-compose.yml` (not committed; compose files in the repo were not edited).

```yaml
services:
  redis:
    image: redis:7-alpine
    container_name: w08-release-2-redis
    ports:
      - "127.0.0.1:16379:6379"
    volumes:
      - redisdata:/data
  postgres:
    image: postgres:17-alpine
    container_name: w08-release-2-postgres
    environment:
      POSTGRES_USER: sentinel
      POSTGRES_HOST_AUTH_METHOD: trust
      POSTGRES_DB: sentinel_durable
    ports:
      - "127.0.0.1:15432:5432"
    volumes:
      - pgdata:/var/lib/postgresql/data
volumes:
  redisdata:
  pgdata:
```

```bash
docker compose -p w08-release-2 -f /tmp/w08-release-2-compose.yml up -d
```

From the repository root:

```bash
TORCH_DEVICE=cpu PYTHONPATH=. \
  W08_REDIS_PORT=16379 \
  W08_DATABASE_URL=postgresql://sentinel@127.0.0.1:15432/sentinel_durable \
  W08_POSTGRES_CONTAINER=w08-release-2-postgres \
  python -m pytest tests/test_release_slice.py -q --tb=line
```

```bash
TORCH_DEVICE=cpu PYTHONPATH=. \
  W04_REDIS_PORT=16379 \
  W04_DATABASE_URL=postgresql://sentinel@127.0.0.1:15432/sentinel_durable \
  W08_REDIS_PORT=16379 \
  W08_DATABASE_URL=postgresql://sentinel@127.0.0.1:15432/sentinel_durable \
  W08_POSTGRES_CONTAINER=w08-release-2-postgres \
  python -m pytest \
  tests/test_api.py tests/test_readiness.py tests/test_ingestion.py \
  tests/test_durable.py tests/test_siem_export.py -q --tb=line
```

```bash
docker compose -p w08-release-2 -f /tmp/w08-release-2-compose.yml down -v
```

Host ports 6379, 8000, 3000, and 8443 were not published. Redis was `127.0.0.1:16379`. PostgreSQL was `127.0.0.1:15432`. Trust authentication was local to that ephemeral container. No password was committed.

Exit codes for this run are recorded in `docs/release/EVIDENCE.md` after the commands above. Those codes are not a gate acceptance.

## What was measured

These are fixture observations on one synthetic event and one three-record overload file. They are not an operating envelope.

| Observation | Result |
| --- | --- |
| Normalized `sentinel.event.v1` events from `flow_replay.jsonl` | 1 |
| Adapter provenance field | `adapter_name` = `flow_metadata` |
| Durable provenance after pipeline translation | `adapter` = `flow_metadata` (same identity) |
| Rows committed before ACK | 1 |
| Rows after a second delivery of the same `event_id` | 1 |
| Rows after kill between commit and ACK | 1, stream entry still pending |
| Rows after restart ACK | 1 |
| Rows after backup, empty tables, and restore | 1 |
| Overload source records / queue accepts / drops / backpressure | 3 / 1 / 2 / 2 |
| Overload capacity gate | not measured |
| Overload latency gate | not measured |
| Demo `anomaly_score` | a float in `[0, 1]`, score class `demo` |
| RPO | not agreed |
| RTO | not agreed |
| Retention duration | not agreed |
| Declared load | not agreed |
| Pilot false-alert budget | not agreed |

No recall, precision, false-positive rate, p95 latency, end-to-end latency, queue lag, or availability percentage was measured. No number is assigned to RPO, RTO, retention, declared load, or the pilot false-alert budget.

## Open gates

Each row stays open and unmeasured. Nothing in this runbook passes it.

| Open gate | Status |
| --- | --- |
| scorecard recall | open, unmeasured, categories not agreed |
| precision | open, unmeasured |
| false positives | open, unmeasured; pilot false-alert budget not agreed |
| p95 latency | open, unmeasured; declared load not agreed |
| unexplained loss | open, unmeasured; fixture reconciliation is not declared capacity |
| availability | open, unmeasured; observation window not agreed |
| agreed RPO/RTO | open; RPO and RTO are not agreed |
| hosted CI ubuntu-26.04 + Python 3.11 | open, unmeasured; hosted Actions was not run |
| pilot authorization | open, unmeasured; not granted |
| production promotion | open, unmeasured; not authorized |

Scorecard rows remain proposed and unmeasured. Rollback of a release candidate is not claimed. The readiness rollback above is the existing fixture API. Access-control acceptance is not claimed by this slice.
