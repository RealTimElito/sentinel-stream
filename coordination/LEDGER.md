# Sentinel-Stream coordination ledger

Updated: 2026-12-12T10:40:21+0100
Worker: Post-merge qualification. Read-only fetch confirmed `origin/main` is `374912c16d295fc98f76790643d4a17426151ac0`. Post-merge CI run [48958593139](https://github.com/RealTimElito/sentinel-stream/actions/runs/48958593139) succeeded on that SHA. Local `main` was not moved. See **Post-merge main**.
Previous header, kept as history: 2026-12-11T23:46:00+0100, W08 hosted CI pass recorded for public candidate `b25850ac623b02145dca4d7738222becc467477d` only (run 48890566412). This does not transfer to local integration `9cfdc25de76a55f38ffe072fb545e1d6ecea82f5`. Earlier header 2026-12-09T21:12:15+0100, W08 lint and production-worker fast-forward, local fixture accepted on `integration` at `9cfdc25de76a55f38ffe072fb545e1d6ecea82f5`. Earlier header 2026-12-09T20:21:50+0100, W08 scored-path fast-forward, local fixture accepted on `integration` at `fb450da34e28e1e644880a4805ab0dc7e2d61422`. Earlier header 2026-12-08T23:56:34+0100, W08 path continuation, fixture inference path recorded and not yet accepted. Earlier header 2026-12-06T20:36:49+0100, W08 integration, local ingest-to-alert fixture slice accepted. Earlier header 2026-12-06T20:05:41+0100, W06 integration, dashboard and SIEM-fixture scope accepted. Earlier header 2026-12-06T19:31:58+0100, W05 integration, analyst-API fixture scope accepted. Earlier header 2026-12-06T18:44:45+0100, W04 fix, durable-fixture scope accepted. Earlier header 2026-12-06T18:32:41+0100, W04 integration, durable-processing fixture scope not accepted. Earlier header 2026-12-06T18:13:45+0100, W07 local deploy/CI scope accepted. Earlier header 2026-12-06T18:08:38+0100, W03 passive-ingestion fixture scope accepted. Earlier header 2026-12-06T18:02:01+0100, W01 readiness and demo-compatibility accepted. Earlier header 2026-12-06T17:57:28+0100, W02 fixture qualification accepted. Earlier header 2026-12-06T17:26:15+0100, W00 contract close accepted. Earlier header 2026-12-06T17:06:51+0100, blocked, specification not opened, remains below.
Repository: https://github.com/RealTimElito/sentinel-stream
Workspace: `/home/tim/gigglebyte/sentinel-stream`

`/home/tim/gigglebyte` is a symlink to `/mnt/8TB1/tim/gigglebyte`. Both sentinel-stream paths are the same directory (device 2065, inode 141492926). One working tree: `/mnt/8TB1/tim/gigglebyte/sentinel-stream`.

The section **Baseline** below is the 2026-12-06T16:02:54+0100 inspection record. It was committed and pushed as `5b97c8fb06cd4a78e66408d7c036a0fd72935783` (coordination files only). That commit is history. It does not authorize further GitHub writes. The contract-close attempt is in **W00 contract-close attempt** at the end of this file. Product source was not edited.

## Current status (2026-12-12T10:40:21+0100)

Read-only `git fetch origin main` confirmed `origin/main` is `374912c16d295fc98f76790643d4a17426151ac0`. That commit's subject is `Merge pull request #1 from RealTimElito/ci/sentinel-merge-candidate`. Its parents are `5b97c8fb06cd4a78e66408d7c036a0fd72935783` and `ac27684b25706c5dde4b6623c4650aaf1945a81c`. Local `main` was not checked out, reset, or moved. The primary checkout stayed at `5b97c8fb06cd4a78e66408d7c036a0fd72935783`. This follow-up did not push, open a pull request, deploy, or start live capture.

Post-merge CI [48958593139](https://github.com/RealTimElito/sentinel-stream/actions/runs/48958593139) completed with conclusion success on `374912c16d295fc98f76790643d4a17426151ac0`. The recorded jobs are black, flake8, mypy, and pytest 109 passed. This ledger records that URL and SHA. It does not re-run Actions. The run capture is `coordination/evidence/W08/POST_MERGE.json`.

The 2026-12-11 hosted CI section below stays as history. Its statement that `origin/main` was `5b97c8fb06cd4a78e66408d7c036a0fd72935783` is the state at that time. Agreed RPO/RTO, pilot authorization, and production promotion stay open.

A search of `374912c16d295fc98f76790643d4a17426151ac0` found no approved labeled holdout. `docs/DATASET.md` says fixture output under `eval/` and files under `data/raw/`, including CIC-IDS2017 names, are not that holdout. `docs/release/SCORECARD.md` says no approved labeled holdout is published with this candidate. `src/ml/evaluation.py` says approved real held-out data is pending and refuses `data/raw`. The `time_holdout_start_timestamp` fields under `eval/` are a synthetic fixture split. `data/` is gitignored and no tracked dataset was read. Detection quality is insufficient evidence. No recall, precision, or false-positive rate was computed. No dataset was downloaded.

Local branch `qual/post-merge` was created from `374912c16d295fc98f76790643d4a17426151ac0` and has one local commit, `f9aaa95e32d5c21607b4ea5e9bfa5e8206f23022`. That commit was not pushed. It does not mark a fixture checkpoint as production and does not claim a trained production model. `FEATURE_VERSION` stays unset. The production worker detects a missing migration and refuses to score instead of writing an unmigrated store. It does not apply migrations. Detail is `coordination/evidence/QUAL_LOCAL/POST_MERGE_NEXT.json`.

## Post-merge main

Recorded 2026-12-12T10:40:21+0100 from a read-only fetch. Local `main` was not moved.

| Item | Value |
| --- | --- |
| origin/main | `374912c16d295fc98f76790643d4a17426151ac0` |
| Parents | `5b97c8fb06cd4a78e66408d7c036a0fd72935783`, `ac27684b25706c5dde4b6623c4650aaf1945a81c` |
| Primary checkout | `main` at `5b97c8fb06cd4a78e66408d7c036a0fd72935783` |
| Post-merge CI | [48958593139](https://github.com/RealTimElito/sentinel-stream/actions/runs/48958593139) success |
| Local qualification | `qual/post-merge` at `f9aaa95e32d5c21607b4ea5e9bfa5e8206f23022`, not pushed |
| Local main moved | no |
| Pushed by this record | no |
| Detection quality | insufficient evidence; no approved labeled holdout |

## Current status (2026-12-11T23:46:00+0100)

Hosted CI run [48890566412](https://github.com/RealTimElito/sentinel-stream/actions/runs/48890566412) passed for `b25850ac623b02145dca4d7738222becc467477d` only. That SHA is `ci/sentinel-hosted-deps`. The runner was ubuntu-26.04. The interpreter was CPython 3.11.18. Black passed. Flake8 passed. Pytest reported 103 passed and 1 skipped. The skip is `tests/test_durable.py::test_inference_api_is_unchanged`, reason `historical commits are not in this clone`. Scored-path, production-worker, and release-slice restore tests passed. mypy reported 72 errors in 12 files and stayed non-blocking because the workflow command ends with `|| true`. The Codecov tokenless upload logged an error and did not fail the job.

This pass does not transfer to local integration `9cfdc25de76a55f38ffe072fb545e1d6ecea82f5`. That SHA has a different history. Neither SHA is an ancestor of the other, and the trees differ. The accepted local integration evidence stays in force for `9cfdc25de76a55f38ffe072fb545e1d6ecea82f5`: black exit 0 and flake8 exit 0 on Python 3.12.12, mypy non-blocking at 80 errors in 14 files, pytest of `tests/` 104 passed, demo checkpoint rejected before predict, `production_ready` false. `w08-qualification` stayed `78a6fd5eea79c0ff02f03ad94c881bc09dfed44c`. Primary checkout stayed on `main` at `5b97c8fb06cd4a78e66408d7c036a0fd72935783`. `origin/main` stayed that SHA. Remote `ci/sentinel-hosted-once` stayed `37ccc4027000461007d3fd1c10eedc14dc239668`. This follow-up did not push, open a pull request, merge, dispatch, or re-run Actions. Live capture was not started.

Detection quality, availability, declared-load latency, RPO, RTO, retention, pilot authorization, and production promotion stay open. The hosted CI gate is passed only for `b25850ac623b02145dca4d7738222becc467477d`. Detail is in **W08 hosted CI pass**. The skip explanation is `coordination/evidence/W08/SKIP_INFERENCE_API.json`. The merge-review brief is `coordination/evidence/MERGE_REVIEW_BRIEF.md`.

## W08 hosted CI pass

Recorded 2026-12-11T23:46:00+0100 from the completed run. This follow-up did not start it.

| Item | Value |
| --- | --- |
| Passed SHA | `b25850ac623b02145dca4d7738222becc467477d` only |
| Run | [48890566412](https://github.com/RealTimElito/sentinel-stream/actions/runs/48890566412) |
| Runner / Python | ubuntu-26.04 / CPython 3.11.18 |
| Black / flake8 | passed / passed |
| Pytest | 103 passed, 1 skipped |
| Skip | `tests/test_durable.py::test_inference_api_is_unchanged` |
| mypy | 72 errors in 12 files, non-blocking |
| Codecov tokenless upload | logged an error, job still succeeded |
| Transfers to `9cfdc25` | no, different history |
| Local integration | unchanged at `9cfdc25de76a55f38ffe072fb545e1d6ecea82f5` |
| Evidence | `coordination/evidence/W08/HOSTED_CI_PASS.json` |

The 2026-12-09 lint fast-forward below remains the accepted local integration evidence. Its statement that a hosted run had not been started is the state at that time.

## Current status (2026-12-09T21:12:15+0100)

The lint and production-worker fixture is accepted on local branch `integration` at `9cfdc25de76a55f38ffe072fb545e1d6ecea82f5`. That tip is a fast-forward from `fb450da34e28e1e644880a4805ab0dc7e2d61422`. No merge commit. `git merge-base --is-ancestor` of the previous tip into the new tip succeeded. `w08-qualification` stayed `78a6fd5eea79c0ff02f03ad94c881bc09dfed44c`. `w08-lint-worker` stays on the same SHA and was not reset. Primary checkout stayed on `main` at `5b97c8fb06cd4a78e66408d7c036a0fd72935783`. Local `origin/main` is the same SHA. Nothing was pushed. No pull request was opened. GitHub Actions was not started. Live capture was not started. A pilot was not started. Production was not promoted.

On that SHA, with `/home/tim/gigglebyte/sentinel-stream/venv`, `PYTHONPATH=.`, and `TORCH_DEVICE=cpu`, black 26.12.0 exited 0 and flake8 7.5.0 exited 0. Both are enforced by `.github/workflows/ci.yml`. The interpreter was Python 3.12.12. Python 3.11 is absent and was not installed. mypy 2.4.1 exited 1 with 80 errors in 14 files. The workflow still has `mypy src/ --ignore-missing-imports || true`, so mypy is non-blocking and was not an acceptance failure. Pytest of `tests/test_scored_path.py`, `tests/test_release_slice.py`, `tests/test_durable.py`, and `tests/test_production_worker.py` exited 0 (34 passed, 1 warning). Pytest of `tests/` exited 0 (104 passed, 2 warnings). Ephemeral Redis and PostgreSQL used `127.0.0.1:16379` and `127.0.0.1:15432`, compose project `w08-lint-ff`, and were removed afterward. Host ports 6379, 8000, 3000, and 8443 were not published. `make docker-up` was not run.

The production profile rejects the demo checkpoint before predict. `test_demo_checkpoint_is_rejected_before_scoring` passed inside that suite. `production_ready` stays false. The readiness reason stays `checkpoint_demo_only`. The fixture checkpoint was not relabeled. The scored-path fixture still enters through `run_scored_replay`.

The workflow's `pytest tests/` includes `tests/test_scored_path.py` and `tests/test_production_worker.py`. A hosted run has not been started. If a hosted run is later authorized, it targets `9cfdc25de76a55f38ffe072fb545e1d6ecea82f5`. That SHA is local-only until a later authorized push. This is not hosted-green. Detection quality, availability, declared-load latency, RPO, RTO, retention, hosted CI, pilot, and production promotion stay open. Pilot authorization is not granted. Sensor and network stay unset. The pilot stays a separate unauthorized decision. W09 was not dispatched. Detail is in **W08 lint fast-forward**. Decision brief: `coordination/evidence/DECISION_BRIEF.md`.

## W08 lint fast-forward

Worker: local integration. Recorded 2026-12-09T21:12:15+0100.

| Item | Value |
| --- | --- |
| Integration before | `fb450da34e28e1e644880a4805ab0dc7e2d61422` |
| Integration after | `9cfdc25de76a55f38ffe072fb545e1d6ecea82f5` |
| Fast-forward | yes, no merge commit |
| Qualification | unchanged at `78a6fd5eea79c0ff02f03ad94c881bc09dfed44c` |
| Primary checkout | `main` at `5b97c8fb06cd4a78e66408d7c036a0fd72935783` |
| origin/main | `5b97c8fb06cd4a78e66408d7c036a0fd72935783` |
| Black / flake8 | 0 / 0 on Python 3.12.12 |
| mypy | 1, 80 errors in 14 files, non-blocking |
| Pytest exits | focused 0 (34 passed), `tests/` 0 (104 passed) |
| Production profile | demo checkpoint rejected before predict; `production_ready` false |
| Lint and worker fixture accepted | yes |
| Scorecard gates | none passed |
| Hosted run | not started; candidate `9cfdc25de76a55f38ffe072fb545e1d6ecea82f5` |
| Evidence | `coordination/evidence/W08/LINT_FAST_FORWARD.json` |
| Scorecard | `coordination/evidence/W08/SCORECARD.md` |
| Pushed | no |

The 2026-12-09 scored-path fast-forward below is the previous acceptance. It is kept as history. Its statement that integration was `fb450da34e28e1e644880a4805ab0dc7e2d61422` is the state before this fast-forward.

## Current status (2026-12-09T20:21:50+0100)

The scored-path fixture is accepted on local branch `integration` at `fb450da34e28e1e644880a4805ab0dc7e2d61422`. That tip is a fast-forward from `141253a481b09b12025499ff2ff98fef8489e2e2`. No merge commit. `git merge-base --is-ancestor` of the previous tip into the new tip succeeded. `w08-qualification` stayed `78a6fd5eea79c0ff02f03ad94c881bc09dfed44c`. `w08-path-fix` stayed on the same SHA and was not reset. Primary checkout stayed on `main` at `5b97c8fb06cd4a78e66408d7c036a0fd72935783`. Local `origin/main` is the same SHA. No fetch was applied. Nothing was pushed. No pull request was opened. GitHub Actions was not started. Live capture was not started. A pilot was not started. Production was not promoted.

`run_scored_replay` in `src/pipeline/scored_path.py` is the entry point. It replays the fixture onto Redis, calls `InferenceService.predict` before the PostgreSQL insert, and the durable consumer acknowledges after that commit. The checkpoint label is `fixture`. `production_ready` is false. The readiness reason is `checkpoint_demo_only`. `src/processing` and `src/inference` were not edited by this pass.

On the integrated SHA, pytest exit codes were `tests/test_scored_path.py` 0, `tests/test_release_slice.py` 0, `tests/test_durable.py` 0, and `tests/` 0 (100 passed, 2 warnings). Ephemeral Redis and PostgreSQL used `127.0.0.1:16379` and `127.0.0.1:15432`, compose project `w08-ff`, and were removed afterward. Host ports 6379, 8000, 3000, and 8443 were not published.

Publisher dedup drops one repeated source identity from the accepted count (4 source records, 3 accepted). It does not write Redis. The test and `scripts/qualify_path.py` then republish the first accepted event, so `XADD` is 4. Inference reads every Redis body, so `predict` still sees 4. Durable dedup later drops that republished identity from PostgreSQL rows (3 rows, 4 ACKs). The counts match the test. Product code was not changed. Timings already recorded on this SHA are local fixture measurements, not a closed latency gate.

Python 3.12.12 on the integrated SHA: black 26.12.0 exit 1, flake8 7.5.0 exit 1. Both findings are in pre-existing files, not in the path-fix files. They stay open enforced checks. No mass reformat was applied. mypy was not re-run and stays non-blocking because the workflow still has `|| true`. Python 3.11 is absent and was not installed. This is not hosted-green. If a hosted run is later authorized, it targets `fb450da34e28e1e644880a4805ab0dc7e2d61422`. That workflow's `pytest tests/` includes `tests/test_scored_path.py`. The hosted run has not been started. Declared load, RPO, RTO, retention, recall, precision, false-positive rate, and availability stay open. Pilot authorization is not granted. Sensor and network stay unset. W09 was not dispatched. Detail is in **W08 scored-path fast-forward**. Decision brief: `coordination/evidence/DECISION_BRIEF.md`.

## W08 scored-path fast-forward

Worker: local integration. Recorded 2026-12-09T20:21:50+0100.

| Item | Value |
| --- | --- |
| Integration before | `141253a481b09b12025499ff2ff98fef8489e2e2` |
| Integration after | `fb450da34e28e1e644880a4805ab0dc7e2d61422` |
| Fast-forward | yes, no merge commit |
| Qualification | unchanged at `78a6fd5eea79c0ff02f03ad94c881bc09dfed44c` |
| Primary checkout | `main` at `5b97c8fb06cd4a78e66408d7c036a0fd72935783` |
| origin/main | `5b97c8fb06cd4a78e66408d7c036a0fd72935783` |
| Pytest exits | scored path 0, release slice 0, durable 0, `tests/` 0 |
| Black / flake8 | 1 / 1, pre-existing files only |
| Fixture accepted | yes |
| Scorecard gates | none passed |
| Hosted run | not started |
| Evidence | `coordination/evidence/W08/FAST_FORWARD.json` |
| Scorecard | `coordination/evidence/W08/SCORECARD.md` |
| Pushed | no |

The 2026-12-08 path-continuation record below is the measurement that preceded this acceptance. It is kept as history. Its statement that integration was still the parent is the state before this fast-forward.

## Current status (2026-12-08T23:56:34+0100)

The fixture replay path can include model inference on local branch `w08-path-fix` at `fb450da34e28e1e644880a4805ab0dc7e2d61422`. That commit is not accepted and not reviewed. Its parent is `141253a481b09b12025499ff2ff98fef8489e2e2`. Local branch `integration` is still that parent. Local branch `w08-qualification` is still `78a6fd5eea79c0ff02f03ad94c881bc09dfed44c`. Primary checkout stayed on `main` at `5b97c8fb06cd4a78e66408d7c036a0fd72935783`. `origin/main` is the same SHA. `git ls-remote` matched it. No fetch was applied, so the local `origin/main` ref was not moved. Nothing was pushed. No pull request was opened. GitHub Actions was not started.

At `141253a481b09b12025499ff2ff98fef8489e2e2`, `DurableConsumer.handle` in `src/processing/consumer.py` does not call `InferenceService.predict`. `ReleaseOrchestrator.publish_events` writes `event_json` only. `InferenceService.process_redis_stream` reads packet fields that are not on that message, and it acknowledges without a PostgreSQL commit. `src/pipeline/scored_path.py` on the path-fix branch is the added connection. It calls `predict` inside the first durable insert of the Redis batch. The checkpoint stayed `checkpoint_demo_only` and is labeled a fixture. `src/processing`, `src/inference`, frozen contracts, `docs/release/EVIDENCE.md`, and `docs/release/RUNBOOK.md` were not edited.

One steady sample: source 4, accepted 3, publisher dedup 1, rejected 0, dropped 0, Redis 4, inference input 4, aggregated flows 2, model calls 1, PostgreSQL rows 3, durable dedup 1, ACK 4, pending 0. Steady trial: 30 samples after 1 warmup, inference p95 2.350 ms, full-path p95 19.288 ms, queue-lag p95 17.260 ms. Burst sample: source 10, accepted 9, Redis 10, aggregated flows 2, model calls 1, PostgreSQL rows 9, ACK 10. Burst trial: 10 samples after 1 warmup, inference p95 2.498 ms, full-path p95 32.749 ms, queue-lag p95 30.055 ms. Declared load is unagreed. The latency gate stays open. Restart left 0 rows of observed loss (0.009739 s to resume; 1 row and 4 pending entries at the interrupt; 3 rows and 0 pending after resume). `pg_restore` took 0.048107 s and lost 0 rows. RPO, RTO, and retention stay null. Agreement stays open.

Python 3.11 is absent (`command -v python3.11` exited 1; conda env `sentinel-stream` is 3.9.23). Python 3.12.12 on the path-fix tree: black exit 1, flake8 exit 1, mypy exit 1, pytest exit 0 (100 passed). black and flake8 are enforced by the workflow. mypy is `|| true` and is non-blocking. That 3.12 run is not the workflow and is not hosted-green. The hosted candidate remains `141253a481b09b12025499ff2ff98fef8489e2e2`. A run of that SHA does not cover this path or the `w08-qualification` harness. The path-fix SHA is not recommended for hosted CI. Pilot authorization is not granted. Sensor and network stay unset. Detection quality and availability stay open. W09 was not dispatched. Detail is in **W08 path continuation**. Decision brief: `coordination/evidence/DECISION_BRIEF.md`.

## W08 path continuation

Worker: local qualification continuation. Recorded 2026-12-08T23:56:34+0100.

| Item | Value |
| --- | --- |
| Integration | unchanged at `141253a481b09b12025499ff2ff98fef8489e2e2` |
| Qualification record | unchanged at `78a6fd5eea79c0ff02f03ad94c881bc09dfed44c` |
| Path-fix commit | `fb450da34e28e1e644880a4805ab0dc7e2d61422` on `w08-path-fix` |
| Path-fix parent | `141253a481b09b12025499ff2ff98fef8489e2e2` |
| Path-fix accepted | no |
| Primary checkout | `main` at `5b97c8fb06cd4a78e66408d7c036a0fd72935783` |
| origin/main | `5b97c8fb06cd4a78e66408d7c036a0fd72935783` |
| Scorecard | `docs/release/SCORECARD.md` on the path-fix commit, copied to `coordination/evidence/W08/SCORECARD.md` |
| Evidence | `coordination/evidence/W08/PATH.json` |
| Pushed | no |
| Actions started | no |
| Gates passed | none |

The 2026-12-08 qualification record and the 2026-12-06 fixture-slice acceptance below are unchanged.

## Current status (2026-12-08T20:43:07+0100)

W08 local qualification measurements are recorded. No scorecard gate is passed. Local branch `integration` is still `141253a481b09b12025499ff2ff98fef8489e2e2`. That SHA is still the accepted local ingest-to-alert fixture slice. It did not move. Local branch `w08-qualification` was created from it and has one commit, `78a6fd5eea79c0ff02f03ad94c881bc09dfed44c`, parent `141253a481b09b12025499ff2ff98fef8489e2e2`. That commit adds `scripts/qualify_local.py`, `docs/release/SCORECARD.md`, and `docs/release/measurements/`. It does not change `src/`. `docs/release/EVIDENCE.md` and `docs/release/RUNBOOK.md` were not rewritten. Integration was not moved. Primary checkout stayed on `main` at `5b97c8fb06cd4a78e66408d7c036a0fd72935783`. `origin/main` is the same SHA after a read-only fetch. Nothing was pushed. No pull request was opened. GitHub Actions was not started.

The fixture measurements used synthetic files already in the repo, `TORCH_DEVICE=cpu`, and ephemeral Redis and PostgreSQL on `127.0.0.1:16379` and `127.0.0.1:15432` (compose project `w08-qualification`). Those containers, volumes, and the network were removed. Host ports 6379, 8000, 3000, and 8443 were not published. `capture_live.py` was not run. `make docker-up` was not run. Hardware observed: AMD Ryzen 9 7900X, CPU only, torch 2.15.0+cpu, CUDA unavailable. That is not a production envelope. Declared load and declared capacity stay unagreed.

Inference p95 on one `flow_replay.jsonl` record, 40 samples, was 0.843 ms. Burst p95, 10 calls of 8 copies of that 5-tuple, was 1.060 ms. End-to-end series p95, 21 samples, was 3.719 ms, with series queue-lag p95 3.362 ms. Both are under 200 ms on this fixture and the latency gate stays open because declared load is unagreed. One `flow_replay.jsonl` pass reconciled source 1, adapter emit 1, Redis 1, and PostgreSQL 1, so unexplained loss on that fixture run is 0. The capacity gate stays open. The overload fixture was source 3, emit 1, Redis 1, PostgreSQL 1. The delta of 2 is at the publisher queue and matches the existing drop and backpressure counters. Unexplained loss is not zero for that run. Dropped records were not recovered. The accepted event committed. This is not a capacity envelope. Backup restore lost 0 rows. `pg_restore` took 0.037552 s. The plan and the W00 scorecard propose recovery within agreed RPO/RTO and give no numeric RPO, RTO, or retention. The observation does not meet that proposal. Agreement stays open.

Recall, precision, false-positive rate, and availability stay open. There is no approved labeled holdout in the repo, so those quality rows are insufficient evidence. The fixture window cannot support 99.9% availability. Local workflow commands on Python 3.12.12: black 26.12.0 exit 1, flake8 7.5.0 exit 1, mypy 2.4.1 exit 1, pytest 9.2.0 exit 0 (99 passed). Python 3.11 is not installed and was not installed. Hosted ubuntu-26.04 + Python 3.11 stays unverified. This is not hosted-green. Pilot authorization is missing. Production promotion is not authorized. W09 was not marked and was not dispatched. W01 through W08 acceptances are unchanged. Detail is in **W08 qualification**. Decision brief: `coordination/evidence/DECISION_BRIEF.md`.

## W08 qualification

Worker: local qualification. Recorded 2026-12-08T20:43:07+0100.

| Item | Value |
| --- | --- |
| Measured candidate | `141253a481b09b12025499ff2ff98fef8489e2e2` |
| Record commit | `78a6fd5eea79c0ff02f03ad94c881bc09dfed44c` on `w08-qualification` |
| Integration after this pass | unchanged at `141253a481b09b12025499ff2ff98fef8489e2e2` |
| Primary checkout | `main` at `5b97c8fb06cd4a78e66408d7c036a0fd72935783` |
| origin/main | `5b97c8fb06cd4a78e66408d7c036a0fd72935783` |
| Scorecard | `docs/release/SCORECARD.md` on the record commit |
| Measurement evidence | `docs/release/measurements/qualification.json` and `coordination/evidence/W08/QUALIFICATION.json` |
| Workflow evidence | `docs/release/measurements/local-workflow.json` and `coordination/evidence/W08/LOCAL_WORKFLOW.json` |
| Decision brief | `coordination/evidence/DECISION_BRIEF.md` |
| Pushed | no |
| Actions started | no |
| Gates passed | none |

W01 through W07 acceptances in the sections below are unchanged. The 2026-12-06 W08 fixture-slice acceptance is unchanged. Accepted fixture-slice evidence under `coordination/evidence/W08/` (`LEASE.json`, `RESULT.json`, `FIX.json`, `REVIEW.json`, `INTEGRATION.json`) was not rewritten.

## Current status (2026-12-06T20:36:49+0100)

W08 is **accepted** for the local ingest-to-alert fixture slice only. Local branch `integration` is `141253a481b09b12025499ff2ff98fef8489e2e2`, a fast-forward from `5beb0d51e8f0dcfbf49cb274d8230545eb53e2f7`. The parent of the integrated SHA is `5beb0d51e8f0dcfbf49cb274d8230545eb53e2f7`. Candidate `141253a481b09b12025499ff2ff98fef8489e2e2` on `w08-release-candidate` is that same SHA. The independent review in `coordination/evidence/W08/REVIEW.json` approved it. The reviewer did not integrate. The diff `5beb0d51e8f0dcfbf49cb274d8230545eb53e2f7..141253a481b09b12025499ff2ff98fef8489e2e2` stays inside `src/pipeline/`, `tests/test_release_slice.py`, `tests/fixtures/release/`, and `docs/release/`. `src/ingestion` and `src/processing` are unchanged. On the integrated SHA, pytest of `tests/test_release_slice.py` exited 0 (6 passed, 1 warning). Pytest of `tests/test_api.py`, `tests/test_readiness.py`, `tests/test_ingestion.py`, `tests/test_durable.py`, and `tests/test_siem_export.py` exited 0 (61 passed, 2 warnings). Scorecard rows stay open. Recall, precision, false positives, p95 latency, unexplained loss, and availability stay unmeasured. Agreed RPO/RTO stays unagreed. Retention duration stays unagreed. Hosted CI ubuntu-26.04 + Python 3.11 stays unverified and blocks hosted CI acceptance of run 47666542379. Pilot authorization is missing. Production promotion is not authorized. W09 is not eligible because pilot authorization is missing. W09 was not marked and was not dispatched. Nothing was pushed. Primary checkout stayed on `main`. `git rev-parse HEAD` and `git rev-parse origin/main` are both `5b97c8fb06cd4a78e66408d7c036a0fd72935783`. W01 remains **accepted** for readiness and demo-compatibility at `b198b5dabe3562adf5b460d04c63253343062d2a`. W02 remains **accepted** for fixture qualification at `8d2835dadc3a96109f0919303df5465343178d35`. W03 remains **accepted** for passive-ingestion fixture scope at `ab8183d92840021e2747c6ca369d786887661bb3`. W04 remains **accepted** for durable-fixture scope at `85783553da3d228d2cb98498974180b661368a1a`. W05 remains **accepted** for analyst-API fixture scope at `34058d97d0703f8f51a086f2d574129bc94990ab`. W06 remains **accepted** for dashboard and SIEM-fixture scope at `5beb0d51e8f0dcfbf49cb274d8230545eb53e2f7`. W07 remains **accepted** for local deploy/CI scope at `dd865b6564038cd08975e9a33361d5bc5300e445`. Detail is in **W08 integration**.

## Current status (2026-12-06T20:05:41+0100)

W06 is **accepted** for dashboard and SIEM-fixture scope only. Local branch `integration` is `5beb0d51e8f0dcfbf49cb274d8230545eb53e2f7`, a fast-forward from `34058d97d0703f8f51a086f2d574129bc94990ab`. The parent of the integrated SHA is `d4140a478c3dee91ecf240049758129307f61dcf`. Candidate `5beb0d51e8f0dcfbf49cb274d8230545eb53e2f7` on `w06-dashboard-siem` is that same SHA. The independent review in `coordination/evidence/W06/FIX_REVIEW.json` approved it. The diff `34058d97d0703f8f51a086f2d574129bc94990ab..5beb0d51e8f0dcfbf49cb274d8230545eb53e2f7` stays inside `dashboard/src/`, `src/export/`, `tests/fixtures/siem/`, `src/inference/api.py`, `tests/test_siem_export.py`, and `tests/test_analyst.py`. `dashboard/public/` is unchanged. `dashboard/package-lock.json` is not in the diff. `src/processing`, `src/ingestion`, `src/ml`, `src/analyst`, migrations, `dashboard/Dockerfile`, `dashboard/nginx.conf`, compose, deploy, `.github`, and requirements are unchanged. On the integrated SHA, pytest of `tests/test_siem_export.py`, `tests/test_analyst.py`, `tests/test_api.py`, and `tests/test_readiness.py` exited 0 (22 passed, 2 warnings). Pytest of `tests/test_ingestion.py`, `tests/test_dataset.py`, `tests/test_feature_engineering.py`, `tests/test_tgn.py`, and `tests/test_evaluation.py` exited 0 (48 passed, 1 warning). Pytest of `tests/test_durable.py` exited 0 (23 passed). Scorecard rows stay open. Severity-as-release-scale stays open (`not_a_release_scale`). Retention duration, RPO, and RTO stay unagreed. Hosted CI acceptance of run 47666542379 stays open. Hosted execution of Ubuntu 26.04 and Python 3.11 is still unverified. W08 is eligible for the coordinator because W02 through W07 are accepted for their local scopes. W08 was not marked and was not dispatched. Nothing was pushed. Primary checkout stayed on `main`. `git rev-parse HEAD` and `git rev-parse origin/main` are both `5b97c8fb06cd4a78e66408d7c036a0fd72935783`. W01 remains **accepted** for readiness and demo-compatibility at `b198b5dabe3562adf5b460d04c63253343062d2a`. W02 remains **accepted** for fixture qualification at `8d2835dadc3a96109f0919303df5465343178d35`. W03 remains **accepted** for passive-ingestion fixture scope at `ab8183d92840021e2747c6ca369d786887661bb3`. W04 remains **accepted** for durable-fixture scope at `85783553da3d228d2cb98498974180b661368a1a`. W05 remains **accepted** for analyst-API fixture scope at `34058d97d0703f8f51a086f2d574129bc94990ab`. W07 remains **accepted** for local deploy/CI scope at `dd865b6564038cd08975e9a33361d5bc5300e445`. Detail is in **W06 integration**.

## Current status (2026-12-06T19:31:58+0100)

W05 is **accepted** for analyst-API fixture scope only. Local branch `integration` is `34058d97d0703f8f51a086f2d574129bc94990ab`, a fast-forward from `85783553da3d228d2cb98498974180b661368a1a`. The parent of the integrated SHA is `dafc53a90d7c55a5a952784860c1824d84b2fcbd`. Candidate `34058d97d0703f8f51a086f2d574129bc94990ab` on `w05-analyst-api` is that same SHA. The independent review in `coordination/evidence/W05/FIX_REVIEW.json` approved it. The diff `85783553da3d228d2cb98498974180b661368a1a..34058d97d0703f8f51a086f2d574129bc94990ab` stays inside the W05 lease plus `tests/test_analyst.py` and `tests/test_durable.py`. `migrations/0001_durable_results.sql`, `src/processing`, `src/ingestion`, `src/ml`, compose, requirements, and dashboard are unchanged. On the integrated SHA, pytest of `tests/test_analyst.py`, `tests/test_api.py`, and `tests/test_readiness.py` exited 0 (17 passed, 2 warnings). Pytest of `tests/test_durable.py` exited 0 (23 passed). Pytest of `tests/test_ingestion.py`, `tests/test_dataset.py`, `tests/test_feature_engineering.py`, `tests/test_tgn.py`, and `tests/test_evaluation.py` exited 0 (48 passed, 1 warning). Scorecard rows stay open. Severity-as-release-scale stays open (`not_a_release_scale`). Retention duration, RPO, and RTO stay unagreed. Hosted CI acceptance of run 47666542379 stays open. W06 is eligible for the coordinator to dispatch. W06 was not marked and was not dispatched. Nothing was pushed. Primary checkout stayed on `main`. `git rev-parse HEAD` and `git rev-parse origin/main` are both `5b97c8fb06cd4a78e66408d7c036a0fd72935783`. W01 remains **accepted** for readiness and demo-compatibility at `b198b5dabe3562adf5b460d04c63253343062d2a`. W02 remains **accepted** for fixture qualification at `8d2835dadc3a96109f0919303df5465343178d35`. W03 remains **accepted** for passive-ingestion fixture scope at `ab8183d92840021e2747c6ca369d786887661bb3`. W04 remains **accepted** for durable-fixture scope at `85783553da3d228d2cb98498974180b661368a1a`. W07 remains **accepted** for local deploy/CI scope at `dd865b6564038cd08975e9a33361d5bc5300e445`. Detail is in **W05 integration**.

## Current status (2026-12-06T18:44:45+0100)

W04 is **accepted** for durable-fixture scope only. Local branch `integration` is `85783553da3d228d2cb98498974180b661368a1a`. Its parent is `3f6d035e3e45235e95a17064b62b3ffce6e34edb`, whose parents are `dd865b6564038cd08975e9a33361d5bc5300e445` and `09e9b1101e177db116094bde1992aea5e7f5b7c9`. Candidate `09e9b1101e177db116094bde1992aea5e7f5b7c9` on `w04-durable` remains contained in the branch. The fix commit changes only `tests/test_durable.py`. `test_inference_api_is_unchanged` diffs `src/inference/api.py` for `5b97c8fb06cd4a78e66408d7c036a0fd72935783..09e9b1101e177db116094bde1992aea5e7f5b7c9`. That range is the W04 candidate against the product base. The candidate does not change `src/inference/api.py`. The accepted W01 readiness edit stays on the integrated tree and is outside this check. On the new integrated SHA, pytest of `tests/test_durable.py` exited 0 (23 passed). The companion pytest exited 0 (58 passed, 2 warnings). Retention duration, RPO, RTO, and the capacity-loss gate stay open. W05 is eligible because the plan starts it after W01 and W04, and both are accepted for their local scopes. W05 was not marked and was not dispatched. No W05 packet was written. Nothing was pushed. Primary checkout stayed on `main`. `git rev-parse HEAD` and `git rev-parse origin/main` are both `5b97c8fb06cd4a78e66408d7c036a0fd72935783`. W01 remains **accepted** for readiness and demo-compatibility at `b198b5dabe3562adf5b460d04c63253343062d2a`. W02 remains **accepted** for fixture qualification at `8d2835dadc3a96109f0919303df5465343178d35`. W03 remains **accepted** for passive-ingestion fixture scope at `ab8183d92840021e2747c6ca369d786887661bb3`. W07 remains **accepted** for local deploy/CI scope at `dd865b6564038cd08975e9a33361d5bc5300e445`. Hosted CI acceptance of run 47666542379 stays open. Detail is in **W04 fix**.

## Current status (2026-12-06T18:32:41+0100)

W04 is **not accepted**. Local branch `integration` is `3f6d035e3e45235e95a17064b62b3ffce6e34edb`. That commit's parents are `dd865b6564038cd08975e9a33361d5bc5300e445` and `09e9b1101e177db116094bde1992aea5e7f5b7c9`. Candidate `09e9b1101e177db116094bde1992aea5e7f5b7c9` on `w04-durable` is contained in the merge. The merge was clean and changed only the 16 W04-owned paths. `src/inference/api.py` and `src/ingestion/publish.py` were not changed by the merge. Review verdict: approve (`coordination/evidence/W04/REVIEW.json`). On the integrated SHA, pytest of `tests/test_durable.py` exited 1 (1 failed, 22 passed). The failure is `test_inference_api_is_unchanged`, which diffs `src/inference/api.py` against base `5b97c8fb06cd4a78e66408d7c036a0fd72935783`. That diff is the already-accepted W01 readiness change on the integration parent. The companion pytest exited 0 (58 passed). Acceptance requires both pytest commands to exit 0, so the durable-processing fixture scope is not accepted. Retention duration, RPO, RTO, and the capacity-loss gate stay open. W05 was not marked and was not dispatched. This pass does not make W05 eligible. Nothing was pushed. Primary checkout stayed on `main`. `git rev-parse HEAD` and `git rev-parse origin/main` are both `5b97c8fb06cd4a78e66408d7c036a0fd72935783`. W01 remains **accepted** for readiness and demo-compatibility at `b198b5dabe3562adf5b460d04c63253343062d2a`. W02 remains **accepted** for fixture qualification at `8d2835dadc3a96109f0919303df5465343178d35`. W03 remains **accepted** for passive-ingestion fixture scope at `ab8183d92840021e2747c6ca369d786887661bb3`. W07 remains **accepted** for local deploy/CI scope at `dd865b6564038cd08975e9a33361d5bc5300e445`. Hosted CI acceptance of run 47666542379 stays open. Detail is in **W04 integration**.

## Current status (2026-12-06T18:13:45+0100)

W07 is **accepted** for local deploy/CI scope only. Local branch `integration` is `dd865b6564038cd08975e9a33361d5bc5300e445`. That commit's parents are `ab8183d92840021e2747c6ca369d786887661bb3` and `ff6155883c87d3ef0773354104acccaf0b75b410`. Candidate `ff6155883c87d3ef0773354104acccaf0b75b410` on `w07-deploy-ci` is contained in the merge. Review verdict: approve (`coordination/evidence/W07/REVIEW.json`). On the integrated SHA, `bash deploy/check_local.sh` exited 0 and the affected product pytest exited 0 (58 passed). `REDIS_PASSWORD` not passed to `redis-server` is an info note, not a blocker. Hosted execution of ubuntu-26.04 + Python 3.11 is still unverified and blocks hosted CI acceptance of run 47666542379. That hosted gate stays open. The pair is not hosted-green. Scorecard rows stay open and unmeasured. W04 was not marked. W05 was not marked. Nothing was pushed. Primary checkout stayed on `main`. `git rev-parse HEAD` and `git rev-parse origin/main` are both `5b97c8fb06cd4a78e66408d7c036a0fd72935783`. W01 remains **accepted** for readiness and demo-compatibility at `b198b5dabe3562adf5b460d04c63253343062d2a`. W02 remains **accepted** for fixture qualification at `8d2835dadc3a96109f0919303df5465343178d35`. W03 remains **accepted** for passive-ingestion fixture scope at `ab8183d92840021e2747c6ca369d786887661bb3`. Detail is in **W07 integration**.

## Current status (2026-12-06T18:08:38+0100)

W03 is **accepted** for passive-ingestion fixture scope only. Local branch `integration` is `ab8183d92840021e2747c6ca369d786887661bb3`. That commit's parents are `b198b5dabe3562adf5b460d04c63253343062d2a` and `c0eade6310b7b0ef5353d9f99be35d294de3e2d9`. Candidate `c0eade6310b7b0ef5353d9f99be35d294de3e2d9` on `w03-ingestion` is contained in the merge. Review verdict: approve (`coordination/evidence/W03/REVIEW.json`). On the integrated SHA, pytest of `tests/test_ingestion.py` exited 0 (23 passed). Offline `scripts/replay_fixtures.py` exited 0. The companion pytest of W01 and W02 tests exited 0 (35 passed). Scorecard rows stay open and unmeasured. W04 was not marked. Nothing was pushed. Primary checkout stayed on `main`. `git rev-parse HEAD` and `git rev-parse origin/main` are both `5b97c8fb06cd4a78e66408d7c036a0fd72935783`. W01 remains **accepted** for readiness and demo-compatibility at `b198b5dabe3562adf5b460d04c63253343062d2a`. W02 remains **accepted** for fixture qualification at `8d2835dadc3a96109f0919303df5465343178d35`. Detail is in **W03 integration**.

## Current status (2026-12-06T18:02:01+0100)

W01 is **accepted** for readiness and demo-compatibility only. Local branch `integration` is `b198b5dabe3562adf5b460d04c63253343062d2a`, verified with `git rev-parse integration`. That commit's parents are `8d2835dadc3a96109f0919303df5465343178d35` and `a514547196acb055a2ba81a0c8f52180bae1ca90`. Candidate `a514547196acb055a2ba81a0c8f52180bae1ca90` on `w01-model-readiness` is contained in the merge. Review verdict: approve (`coordination/evidence/W01/REVIEW.json`). On the integrated SHA, pytest of `tests/test_api.py` and `tests/test_readiness.py` exited 0 (10 passed). The W02 pytest companion rerun exited 0 (25 passed). Scorecard rows stay open and unmeasured. Nothing was pushed. Primary checkout stayed on `main`. `git rev-parse HEAD` and `git rev-parse origin/main` are both `5b97c8fb06cd4a78e66408d7c036a0fd72935783`. W02 remains **accepted** for fixture qualification at `8d2835dadc3a96109f0919303df5465343178d35`. Detail is in **W01 integration**.

## Current status (2026-12-06T17:57:28+0100)

W02 is **accepted** for fixture qualification only. Local branch `integration` is `8d2835dadc3a96109f0919303df5465343178d35`, a fast-forward from `5b97c8fb06cd4a78e66408d7c036a0fd72935783`. The fixture pytest rerun exited 0 (25 passed). Review verdict: approve. Recall, precision, and false-positive scorecard rows stay open and unmeasured. The release quality gate is not claimed. Nothing was pushed. W01, W03, W04, and W07 were not merged. Detail is in **W02 integration**.

## Current status (2026-12-06T17:26:15+0100)

W00 contract freeze is **accepted**. Specification `coordination/Sentinel_Stream_Agent_Development_Plan.md` SHA-256 `db246eb9d4fa029a830667c3d3d55fa6e5edf43dd6851f6a37fa35305ec49538`. Contract revision `5b97c8fb06cd4a78e66408d7c036a0fd72935783-v1-contracts`. Packet base `5b97c8fb06cd4a78e66408d7c036a0fd72935783`. Dispatch now: W01, W02, W03. W04 and W07 are eligible and waiting for a slot. Hosted CI run 47666542379 remains an acceptance blocker for hosted checks only. Remaining authorized budget: local execution only; no external spend authorized.

The sections from **Baseline** through **W00 contract-close attempt, second search** are the preserved record of the earlier passes.


## Current refs (2026-12-06T16:27:50+0100)

| Field | Value |
| --- | --- |
| Branch | `main` (tracks `origin/main`) |
| Local HEAD | `5b97c8fb06cd4a78e66408d7c036a0fd72935783` |
| `origin/main` after `git fetch` | `5b97c8fb06cd4a78e66408d7c036a0fd72935783` |
| Product SHA | `30533d27aeaeb1d0095987e5a3ad36ab4df3cd81` |
| Integration base | `5b97c8fb06cd4a78e66408d7c036a0fd72935783` |
| Drift vs product SHA | 1 commit ahead (`5b97c8f`). `git diff` of product paths is empty. |
| Drift vs last reviewed GitHub main `5b97c8f` | 0 / 0. Local HEAD, `origin/main`, and `origin` HEAD match. |
| Other worktrees | none |
| Other local or remote branches | none |
| Working tree before this update | clean |

Product paths at `5b97c8f` match `30533d27`. The only commit since the product SHA is the coordination ledger and the beta interface inventory.

## Baseline

At inspection time (2026-12-06T16:02:54+0100) this ledger was not committed. Product source was not edited. The current-refs section records the later coordination commit.

| Field | Value |
| --- | --- |
| Branch | `main` (tracks `origin/main`) |
| HEAD SHA | `30533d27aeaeb1d0095987e5a3ad36ab4df3cd81` |
| HEAD subject | Use CPU torch and lean deps in CI to avoid runner disk limits. |
| HEAD commit time | 2026-09-11 22:02:31 +0200 |
| Plan reference SHA | `30533d27aeaeb1d0095987e5a3ad36ab4df3cd81` |
| Ahead / behind plan SHA | 0 / 0 |
| Ahead / behind `origin/main` | 0 / 0 (`git ls-remote origin HEAD` matches) |
| Working tree at inspection start | clean |
| Working tree after W00 | untracked `coordination/` only |
| Other worktrees | none |
| Other local or remote branches | none |
| Open GitHub PRs | none |
| Open GitHub issues | none |
| Latest CI | success on this SHA: https://github.com/RealTimElito/sentinel-stream/actions/runs/34642070016 (jobs `test` and `lint` both success) |

`gh` was already authenticated as GitHub user `RealTimElito`. Queries were read-only. No login, token, issue, PR, or workflow write was performed.

Repository instruction files present: `README.md`, `QUICKSTART.md`, `PROJECT_SUMMARY.md`, `Makefile`, `pyproject.toml`, `.github/workflows/ci.yml`, `docs/ARCHITECTURE.md`, `docs/DEPLOYMENT.md`, `docs/DATASET.md`.
Absent: `AGENTS.md`, `CONTRIBUTING`, `coordination/` (created by this baseline), `k8s/` (mentioned by `docs/DEPLOYMENT.md` as not yet created).

History on `main` is four commits: `34bb42f` Initial commit, `7127b3b` Update README.md, `e78d6d6` Fix core ML/API path and ship a working v0.1 beta release, `30533d2` CI CPU-torch change. No commits exist after the plan reference SHA.

## Plan document

Path: `/home/tim/.cursor/projects/home-tim-gigglebyte-sentinel-stream/uploads/06953e44-fa04-4306-9e6b-daba6ff8692b/Open-World Anomaly Detection for Acoustic Safety.pdf`

| Field | Value |
| --- | --- |
| Pages | 2 |
| SHA-256 | `14154ead0ba57bd590f48ee99c1cb6d6c489264aa5dfa36e90af658b5fee6565` |
| Author metadata | Mattias Lindahl |
| Created | 2026-10-03 15:53:14 CEST |
| Embedded files | none |

The file was read in full. It is a SafeReaction master's thesis opportunity for spring 2027 about open-world acoustic anomaly detection. It does not define work-item IDs, a dependency graph, shared contracts, acceptance tests, authorization limits, a concurrency cap, or numeric detection, reliability, or availability gates.

No other engineering plan with that filename was found under the workspace, `/home/tim/Downloads`, `/home/tim/Desktop`, `/tmp`, or Cursor uploads.

Work items extracted from the plan: none. W00 below is the inspection task assigned to this worker, not an item printed in the PDF. No later item is eligible, leased, or accepted.

### Stale assumptions and corrected facts

The plan reference SHA and current HEAD are the same commit, so there is no commit, file, or contract drift since that SHA.

| Assumption | Corrected fact |
| --- | --- |
| The attached PDF is the Sentinel-Stream v1.0 development plan, with work items after W00. | It is a two-page thesis call. It names no W-items, contracts, tests, tool limits, or numeric gates. |
| The repo may have moved on since `30533d27aeaeb1d0095987e5a3ad36ab4df3cd81`. | Local `main`, `origin/main`, and `origin` HEAD are that SHA. `git diff` against it is empty. |
| This repository implements acoustic open-world anomaly detection. | At this SHA it is network-flow anomaly detection: packet metadata, Redis Streams, a Temporal Graph Network, FastAPI, and a React dashboard. Declared version is 0.1.0 beta. |
| Durable processing is Redis to PostgreSQL. | Compose has Redis 7 with AOF only. No Postgres service, schema, client, or migration exists. |
| Detection, reliability, or availability targets are already met. | The PDF states no numeric targets. This baseline did not measure any. The synthetic `/demo/predict` score below is a fixture response, not a quality result. |
| A single-server Compose release candidate is defined by the plan. | The PDF does not define a release candidate. The repo Compose file is a dev stack, not a qualified release. |
| Kubernetes deployment exists. | `docs/DEPLOYMENT.md` points at `k8s/` "to be created". That directory is absent. |

Internal inconsistencies already present at this SHA (not drift since the plan commit):

- `src/inference/api.py` constructs `TemporalGraphNetwork` with hardcoded dimensions and does not read `configs/tgn_config.yaml`.
- `configs/inference_config.yaml` sets `redis.enabled: true`. README says `/predict` works without Redis. Tests disable Redis.
- `docs/ARCHITECTURE.md` describes SHAP. `src/ml/explainability.py` uses score-magnitude occlusion. `PROJECT_SUMMARY.md` already says the same.
- Dashboard image build argument `REACT_APP_API_URL=http://localhost:8000` calls the API directly. `dashboard/nginx.conf` proxies only `/api/` to `inference-api:8000`, which the React client does not call.
- `Dockerfile.api` installs `requirements.txt` (default PyPI torch, CUDA build observed: torch 2.8.0, image layer about 4.42 GB). CI installs the CPU wheel from `download.pytorch.org` plus `requirements-ci.txt`.
- `models/tgn_model.pt` and `data/raw/*ISCX.csv` (about 1.1 GB, CIC-IDS2017 filenames) are on disk and gitignored. They were not downloaded by W00. The model SHA-256 is `4eed611e56fdb90a77cccfa7e4332ea668c922332cfcfedcf8fdaa9c2f1e377f`.

## Checks

Local Python 3.9 is not installed. CI-equivalent packages were installed in gitignored `venv/` using the available Python 3.12.12. Versions resolved: torch `2.15.0+cpu`, torch-geometric `2.8.1`, pytest `9.2.0`, black `26.12.0`, flake8 `7.5.0`, mypy `2.4.1`. No system packages were installed. No model or dataset was downloaded.

| Command | Exit | Result |
| --- | --- | --- |
| `git status`, `git rev-parse HEAD`, `git ls-remote origin HEAD`, `git worktree list`, `git branch -a` | 0 | Clean `main` at the plan SHA. One worktree. No other branches. |
| `gh pr list` / `gh issue list` / `gh run list` (read-only) | 0 | No PRs. No issues. Latest CI success on this SHA. |
| `venv/bin/pytest tests/ -v --cov=src --cov-report=term-missing --cov-report=xml:/tmp/sentinel-w00-coverage.xml` with `PYTHONPATH=.` and `TORCH_DEVICE=cpu` | 0 | 11 passed, 2 warnings, 52% line coverage. This matches `make test` plus CI coverage. XML was written outside the repo. |
| `venv/bin/black --check src/ scripts/ tests/` | 1 | Pre-existing tool drift: black 26.12.0 would reformat `tests/test_api.py` string parentheses only. GitHub lint on this SHA succeeded, so this is not a source change since `30533d27`. |
| `venv/bin/flake8 src/ scripts/ tests/ --max-line-length=100 --ignore=E203,W503` | 1 | Pre-existing tool drift: four E226 hits (`scripts/prepare_dataset.py` 448 and 481, `src/ml/training.py` 82 and 130). GitHub lint on this SHA succeeded. |
| `venv/bin/mypy src/ --ignore-missing-imports` | 1 | 27 errors in 5 files, plus `pyproject.toml` `python_version` 3.9 rejected by mypy 2.4.1. CI runs this step as `mypy ... \|\| true`, so CI treats it as non-blocking. Not a source change. |
| `npm install` then `npm run build` in `dashboard/` | 0 | Production build compiled. Main bundle `build/static/js/main.1fd41d39.js` (149.04 kB gzip). No `package-lock.json` was in the repo; the generated lockfile was removed after the build so it would not stay untracked. `node_modules/` and `dashboard/build/` are gitignored. |
| `make docker-up` (`docker compose up -d`) | skipped | That command publishes host ports 6379, 8000, and 3000. Host port 8000 is reserved for the OFC backend and was left unused. |
| Isolated substitute: `docker compose -p sentinel-w00-smoke -f docker-compose.yml -f /tmp/sentinel-w00-compose.override.yml up -d --build` | 0 | Override `!reset` dropped host port publishing. No host listener on 6379, 8000, or 3000. Redis `PONG`. In-container `GET /health` returned `{"status":"healthy","model_loaded":true,"model_trained":true,"redis_connected":true}`. In-container `POST /demo/predict` returned HTTP 200 with `anomaly_score` 0.999652624130249 and `is_anomaly` true on the built-in synthetic batch. Dashboard `GET /` on container port 3000 returned the Sentinel-Stream HTML shell. Stack removed with `docker compose ... down -v --rmi local` (exit 0). Live capture was not started. |

The `/demo/predict` score is the response of the local gitignored checkpoint on three hardcoded flows. It is not evidence that a detection, false-alarm, latency, or availability target is met.

## Frozen contract revision

Revision id: `30533d27aeaeb1d0095987e5a3ad36ab4df3cd81-repo-interface-inventory`

Snapshot: `coordination/contracts/30533d27aeaeb1d0095987e5a3ad36ab4df3cd81-repo-interface-inventory/`
Hashes: `MANIFEST.sha256` in that directory.

The plan named no contracts. This revision is an immutable copy of the repository interfaces at the baseline SHA so a later plan can bind to them. It does not authorize edits. Product files were not changed to "freeze" anything.

Single-owner paths (no owner assigned; do not give two workers these files):

- `src/inference/api.py`
- `src/ingestion/capture.py`
- `src/ingestion/redis_buffer.py`
- `src/ml/tgn_model.py`
- `src/ml/graph_construction.py`
- `src/ml/explainability.py`
- `src/utils/feature_engineering.py`
- `configs/inference_config.yaml`
- `configs/tgn_config.yaml`
- `docker-compose.yml`
- `Dockerfile.api`
- `dashboard/src/App.js`
- `dashboard/nginx.conf`
- `dashboard/Dockerfile`
- `dashboard/package.json`
- `.github/workflows/ci.yml`
- `pyproject.toml`
- `requirements.txt`
- `requirements-ci.txt`
- `Makefile`

Interface summary at this revision:

- REST: `GET /`, `GET /health`, `POST /predict` body `FlowData[]`, `POST /demo/predict`, WebSocket `/ws` with `{flows: [...]}`.
- `FlowData`: `src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol`, `timestamp`, `packet_size`, optional `tcp_flags`.
- `PredictionResponse`: `anomaly_score`, `is_anomaly`, optional `explanation`, optional `topology` (`nodes`, `links`).
- Redis stream default `network_flows`, group `inference_workers`. Fields: `timestamp`, `src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol`, `packet_size`, optional `tcp_flags`.
- Model file default `./models/tgn_model.pt` (`MODEL_PATH`). Threshold default 0.5. Device default `cpu`.
- Compose services: `redis`, `inference-api`, `dashboard`. No Postgres.

## Budget, concurrency, next gate

The only amount stated in the plan is the thesis award, not an engineering budget:

> SafeReaction will therefore reward particularly well-executed thesis projects with SEK 30,000–50,000, based on the quality of the work, the technical contribution and its potential value for SafeReaction’s continued development.

The plan states no implementation budget and no remaining balance. None is inferred here.

The plan states no concurrency cap. The W00 assignment says at most three non-overlapping implementation workers may be recommended when dependencies and budget allow. Eligible implementation items: 0. Recommended concurrent workers: 0.

Next gate: obtain a Sentinel-Stream development plan that actually lists work-item IDs, dependencies, shared contracts, acceptance tests, authorization limits, and measured detection, reliability, and availability targets. Do not dispatch implementation workers from the thesis PDF or from the repository layout.

## Work items

### W00 — Baseline inspection

- Objective: inspect `main` against `30533d27aeaeb1d0095987e5a3ad36ab4df3cd81`, run existing checks the environment supports, freeze a contract snapshot, and write this ledger. Do not implement features.
- Dependencies: none.
- Worker: W00 baseline worker (this run).
- Lease: none. Inspection finished 2026-12-06T16:02:54+0100.
- Base SHA: `30533d27aeaeb1d0095987e5a3ad36ab4df3cd81`
- Candidate SHA: none. Nothing was committed.
- Write scope used: `coordination/` only.
- Budget: none stated by the plan.
- State: **accepted** for the baseline-inspection scope only. Evidence is this file, `ledger.json`, and the contract snapshot.
- Review findings: empty. No independent review has been recorded.
- Blockers: the attached PDF does not contain an implementable work breakdown. That blocks every later item. It does not reopen W00.

### Later items

None extracted. None are eligible, leased, in review, accepted, skipped, or handed over.

## Eligible packets

None. Do not launch implementation workers until a real plan assigns non-overlapping write scopes.

## Authorization in force for any later worker

These limits come from the W00 assignment, not from the PDF:

- Repository writes that land on `main` are not authorized. No commit, push, or PR from this baseline.
- GitHub writes are not authorized.
- Live capture, pilot, and production are not authorized.
- Fixtures and already-present local files only. Do not download models or datasets.
- No secrets in commits.
- Do not reset, delete, or overwrite another worker's branch. None exist today.

## W00 contract-close attempt

Recorded: 2026-12-06T16:27:50+0100
Worker: W00 contract-close
Nothing was committed or pushed. Product source was not edited. The beta inventory snapshot was left in place.

### Plan search

The assignment says the work specification is an attached Markdown development plan for Sentinel Stream v1.0. The SafeReaction PDF `Open-World Anomaly Detection for Acoustic Safety.pdf` is unrelated and was not used as scope.

No Markdown plan was found. Locations checked:

- This working tree, including `docs/`, `coordination/`, and filenames matching `*plan*.md`, `*sentinel*stream*.md`, and `*development*.md`.
- `/tmp` (recent `*plan*.md`, `*development*.md`, and `*sentinel*` files). The files there are the earlier W00 smoke override, coverage XML, and unrelated week-004 notes.
- `~/Downloads`, `~/Desktop`, and `~/Documents`. Downloads has no Markdown plan.
- Cursor uploads for this project: only `uploads/06953e44-fa04-4306-9e6b-daba6ff8692b/Open-World Anomaly Detection for Acoustic Safety.pdf`.
- `~/.cursor/plans/` and other Cursor upload directories. No Sentinel Stream v1.0 plan.
- Filename search under `/home/tim`, `/tmp`, and `/mnt/8TB1/tim` for `*sentinel*stream*.md` and `*development*plan*.md`, excluding `node_modules`, `.git`, and the Flutter tree. No hits.
- Phrase search for contract language (`capacity profile`, `model manifest`, `W03 ingestion`, `v1 event contract`) in the working tree, `/tmp`, Downloads, Desktop, Documents, and this project's Cursor files. Hits are only the coordinator and worker transcripts, which name the plan as attached and do not contain its body or a path.
- `origin/main` at `5b97c8f`. The tree adds coordination files only. It does not add a development plan.

Work-item IDs, dependencies, write scopes, acceptance tests, contracts, authorization, metric targets, budgets, and open decisions were not extracted. They are not invented here. The coordinator assignment names W00, W01, W02, W03, W04, and W07 as items the plan should contain. Those names are not a plan.

### Contract freeze

Not done. No directory `coordination/contracts/<sha>-v1-contracts/` was created. No v1 event contract, alert contract, stream identity, acknowledgement semantics, model manifest, readiness requirements, fixture rules, privacy rules, capacity profile, or evidence format was frozen.

Left unchanged:

- Revision `30533d27aeaeb1d0095987e5a3ad36ab4df3cd81-repo-interface-inventory`
- Path `coordination/contracts/30533d27aeaeb1d0095987e5a3ad36ab4df3cd81-repo-interface-inventory/`
- `MANIFEST.sha256` in that directory

That revision remains a beta interface inventory. It is not a v1 contract freeze.

### Checks

Product source and the local toolchain are unchanged since the 16:02 inspection, so those checks were not rerun.

| Check | Disposition |
| --- | --- |
| pytest 11 passed, 52% coverage, Python 3.12.12 venv | Reused. Product source unchanged. |
| Dashboard `npm run build` success (`main.1fd41d39.js`) | Reused. Dashboard source unchanged. |
| Isolated compose smoke (project `sentinel-w00-smoke`, no host ports, then torn down) | Reused. Compose source unchanged. `/demo/predict` remains smoke evidence, not detection quality. |
| Local black, flake8, mypy tool-drift failures | Reused. Not a source change. GitHub lint on `30533d27` succeeded. |
| GitHub CI run [34642070016](https://github.com/RealTimElito/sentinel-stream/actions/runs/34642070016) green on `30533d27` | Reused as the product-SHA result. |
| `git fetch`, `git status`, `git rev-parse`, `git worktree list`, `git branch -a`, `git diff` against `30533d27` excluding `coordination/` | Run this pass. Read-only. Product diff empty. |
| `gh run list` / `gh run view 47666542379` | Read-only. Not a rerun and not a workflow dispatch. |

Fresh CI fact, not a local rerun: push of `5b97c8f` started run [47666542379](https://github.com/RealTimElito/sentinel-stream/actions/runs/47666542379). Both `lint` and `test` failed in `actions/setup-python@v5` because Python 3.9 is not available for Ubuntu 26.04. Lint and test steps were skipped. This is runner-image drift since the 2026-09-11 green run. Product source did not change. This worker did not re-trigger CI.

`make docker-up` stays skipped. It would publish host port 8000, which is reserved for the OFC backend.

### Work item state

#### W00 baseline inspection (unchanged acceptance)

- State: **accepted** for baseline inspection only.
- Base SHA: `30533d27aeaeb1d0095987e5a3ad36ab4df3cd81`
- Evidence: this ledger as of 16:02, `ledger.json` as of that record, and the interface inventory.
- The later coordination commit does not extend that acceptance to v1 contracts.

#### W00 contract freeze (this pass)

- Objective: freeze the v1 contracts the Markdown plan actually specifies, under `coordination/contracts/<integration-base>-v1-contracts/`, with `MANIFEST.sha256`.
- Dependencies: the Sentinel Stream v1.0 Markdown plan.
- Worker: unassigned. This pass inspected and stopped.
- Lease: none.
- Base SHA: `5b97c8fb06cd4a78e66408d7c036a0fd72935783` (integration base). Product SHA inspected: `30533d27aeaeb1d0095987e5a3ad36ab4df3cd81`.
- Candidate SHA: none.
- Write scope used: `coordination/LEDGER.md` and `coordination/ledger.json` only.
- Budget: none quoted. The Markdown plan was not found, so no remaining engineering budget is recorded from it. The SEK 30,000–50,000 sentence in the baseline section is from the unrelated thesis PDF and is not this programme's budget.
- State: **blocked**. Not accepted.
- Evidence: this section and the matching `ledger.json` update. No contract revision was produced.
- Review findings: empty.
- Blocker: the Sentinel Stream v1.0 Markdown plan is not in the working tree, the searched local paths, Cursor uploads, or `origin/main`.

### Unresolved decisions

No metric target or open decision was read from a v1 plan. None are defaulted.

Missing plan blocks every implementation item, including the IDs named in the assignment (W01 model readiness, W02 evaluation and training, W03 ingestion adapters, W04 durable processing, W07 deployment and CI) and any other ID the plan might contain. It does not reopen the accepted baseline inspection.

The red CI run on `5b97c8f` is a separate environment fact. It blocks any later acceptance that requires the current GitHub CI workflow to be green. It does not define a work-item write scope.

### Eligible packets

None. No packet was written. Recommended concurrent implementation workers: 0. The assignment allows up to 3 only when the plan's cap allows, and that cap was not found.

### Next gate

Obtain the Sentinel Stream v1.0 Markdown plan on a path this worker can read. Then freeze only the contracts that plan specifies. Do not dispatch W01, W02, W03, W04, or W07 from the assignment names alone.

## W00 contract-close attempt, second search

Recorded: 2026-12-06T17:06:51+0100
Worker: W00 contract-close
Nothing was committed or pushed. Product source was not edited. The 16:27 ledger text above was kept. The beta inventory snapshot was left in place.

### Plan search

The assignment names the work specification exactly `Sentinel_Stream_Agent_Development_Plan.md`. The SafeReaction PDF was not opened and was not used as scope.

The file was not opened. No readable path and no SHA-256 exist for it. No heading from W00 through W09 was seen. No release scorecard heading was seen.

Locations checked this pass:

- `/home/tim/gigglebyte/sentinel-stream` and `/mnt/8TB1/tim/gigglebyte/sentinel-stream`. Same directory (device 2065, inode 141492926). No file of that name.
- `/tmp`, `~/Downloads`, `~/Desktop`, `~/Documents`, `~/.cursor`, and `~/.cursor/plans`.
- Cursor project uploads, attachments, and agent-tools under `/home/tim/.cursor/projects/home-tim-gigglebyte-sentinel-stream/`. Uploads still contain only `Open-World Anomaly Detection for Acoustic Safety.pdf`.
- Recently modified `*.md` files in those trees and under `~/.cursor-server`. None is this plan. None contains a release scorecard.
- Filename search for `Sentinel_Stream_Agent_Development_Plan.md` under `/home/tim`, `/tmp`, and `/mnt/8TB1/tim`. No hit.
- Parent transcript `b3014ba2-e7de-4bfb-a668-78b9d5dd9600` says the file is attached. The transcript stores neither the file bytes nor a path.
- `origin/main` at `5b97c8fb06cd4a78e66408d7c036a0fd72935783`. It does not add the plan.

Work items W00–W09, dependencies, write scopes, acceptance tests, contracts, authorization, metric targets, budgets, and open decisions were not extracted. They are not invented here.

### Refs rechecked

`git fetch origin` and `git ls-remote origin HEAD` at 2026-12-06T17:06:02+0100.

| Field | Value |
| --- | --- |
| Local HEAD | `5b97c8fb06cd4a78e66408d7c036a0fd72935783` |
| `origin/main` | `5b97c8fb06cd4a78e66408d7c036a0fd72935783` |
| Product SHA | `30533d27aeaeb1d0095987e5a3ad36ab4df3cd81` |
| Integration base | `5b97c8fb06cd4a78e66408d7c036a0fd72935783` |
| Product path diff vs `30533d27`, excluding `coordination/` | empty |
| Working tree | uncommitted `coordination/LEDGER.md` and `coordination/ledger.json` from the 16:27 attempt, preserved and extended |

### Contract freeze

Not done. `coordination/contracts/5b97c8fb06cd4a78e66408d7c036a0fd72935783-v1-contracts/` was not created. W00 contract-freeze is **not accepted**. Baseline inspection remains **accepted**.

Left unchanged: revision `30533d27aeaeb1d0095987e5a3ad36ab4df3cd81-repo-interface-inventory`.

### Checks

Product source is unchanged, so the accepted baseline checks were not rerun.

| Check | Disposition |
| --- | --- |
| pytest 11 passed | Reused. |
| Dashboard build OK | Reused. |
| Isolated compose smoke OK | Reused. Smoke evidence, not detection quality. |
| Local black/flake8/mypy tool-drift | Reused. |
| CI run 34642070016 green on `30533d27` | Reused. |
| `git fetch` / `git ls-remote` | Run this pass. Read-only. |
| `gh run view 47666542379 --log-failed` | Read-only reconfirmation. Not re-triggered. |

### CI acceptance blocker

Run [47666542379](https://github.com/RealTimElito/sentinel-stream/actions/runs/47666542379) on `5b97c8fb06cd4a78e66408d7c036a0fd72935783` failed in `actions/setup-python@v5`. Both `lint` and `test` report: `The version '3.9' with architecture 'x64' was not found for Ubuntu 26.04.` Lint and test steps were skipped. This blocks CI acceptance that requires the current GitHub workflow to be green. It does not stop independent work that can be validated locally.

A reproducible runner/Python pairing was **not** written into a W07 packet. W07's scope is not known until the plan is opened. This pass does not authorize GitHub writes.

### Packets

None. Eligible packets: none. Blocked: W00 contract freeze, and every implementation item the missing plan would define (assignment names W01, W02, W03, W04, W07 included). Exact blocker: `Sentinel_Stream_Agent_Development_Plan.md` was not opened, so it could not be shown to contain W00–W09 and a release scorecard.

### Authorization and budget

Not present in a plan this worker could open. No quote. No remaining budget is stated. The SEK 30,000–50,000 sentence earlier in this file is from the unrelated thesis PDF and is not this programme's budget.

### Next gate

Place `Sentinel_Stream_Agent_Development_Plan.md` on a readable path that contains W00–W09 and the release scorecard. Then freeze only the contracts that file specifies. Do not dispatch implementation workers until that file is opened.

## W00 contract close

Recorded: 2026-12-06T17:26:15+0100
Worker: W00 close
Nothing was committed or pushed. Product source was not edited. The beta interface inventory was not edited. The 16:02 baseline, the 16:27 contract-close attempt, and the 17:06 second search above are unchanged history.

### Specification

| Field | Value |
| --- | --- |
| Path | `coordination/Sentinel_Stream_Agent_Development_Plan.md` |
| SHA-256 | `db246eb9d4fa029a830667c3d3d55fa6e5edf43dd6851f6a37fa35305ec49538` |
| Readable | yes |
| Contains W00 through W09 | yes |
| Contains a Release scorecard section | yes |
| Thesis PDF used | no |

The file was written because that path did not exist. No earlier copy was overwritten.

### Refs rechecked

`git fetch origin` and `git ls-remote origin refs/heads/main` at 2026-12-06T17:26:15+0100.

| Field | Value |
| --- | --- |
| Local HEAD | `5b97c8fb06cd4a78e66408d7c036a0fd72935783` |
| `origin/main` | `5b97c8fb06cd4a78e66408d7c036a0fd72935783` |
| Product SHA | `30533d27aeaeb1d0095987e5a3ad36ab4df3cd81` |
| Last reported integration base | `5b97c8fb06cd4a78e66408d7c036a0fd72935783` |
| Integration base used for packets | `5b97c8fb06cd4a78e66408d7c036a0fd72935783` |
| Drift vs `origin/main` | 0 / 0 |
| Drift vs product SHA | 1 commit, `5b97c8fb06cd4a78e66408d7c036a0fd72935783`, coordination files only. Product path diff is empty. |
| Working tree | uncommitted coordination files from the earlier attempts, preserved and extended |

The extra commit is coordination-only, so the packet base is the verified local HEAD. Product source did not move. pytest, the dashboard build, and the compose smoke were not rerun.

### Contract revision

Revision id: `5b97c8fb06cd4a78e66408d7c036a0fd72935783-v1-contracts`

Directory: `coordination/contracts/5b97c8fb06cd4a78e66408d7c036a0fd72935783-v1-contracts/`

Manifest SHA-256 (hash of `MANIFEST.sha256` itself): `2f119a42dfa747109bd516cbe8a195ea06e490c3839587b8e0670a795551bc88`

Left untouched: revision `30533d27aeaeb1d0095987e5a3ad36ab4df3cd81-repo-interface-inventory`.

W00 contract freeze: **accepted**. The contracts and the W01, W02, W03, W04, and W07 packets are in this ledger and in that directory. They are readable and versioned. Reviewer findings are empty because no independent reviewer has been assigned. Acceptance is of the freeze, not of an implementation candidate. Candidate SHA: none. No commit was made.

Baseline inspection acceptance is unchanged.

### Unknowns

Proposed scorecard targets stay open. No measured capacity number was added.

| Unknown | Owner | Blocks | Does not block |
| --- | --- | --- | --- |
| Agreed threat categories, and the method for recall, precision, counts, and uncertainty | W02 | W02 quality-gate acceptance; W08 and W09 quality gates | W02 fixture qualification |
| Recall >= 95% and precision >= 90% on held-out data | W02 | W02 quality-gate acceptance; W08 and W09 quality gates | Fixture reports that stay unqualified |
| False positives <= 1% on realistic benign traffic | W02 | W02 quality-gate acceptance; W09 | Fixture-only pipeline tests |
| False alerts per 1,000 hosts per day and the pilot budget | W09 | W09. Pilot budget is not agreed | Local fixture qualification of W02 |
| Reference hardware | W08 | W08 operating envelope | Local fixture tests |
| Input mix, offered rate, and burst | W08 | W08 declared capacity and latency gate | Local fixture tests |
| Queue limits as declared capacity | W08 | W08 declared capacity | W04 fixture accounting proofs |
| Inference p95 < 200 ms at declared load; e2e latency and queue lag reported separately | W08 | W08 latency gate. Declared load is unmeasured | W01 local readiness tests |
| Zero unexplained processing loss within declared capacity | W04 for reconciliation; W08 for declared capacity | W04 and W08 loss gate | W04 commit-before-ACK fixture proof |
| 99.9% availability, the SLI, and the observation duration | W08 for the SLI; W09 for the window | W08 and W09 | Local recovery tests |
| RPO and RTO | W08 | W08 acceptance of recovery objectives | W04 local commit-before-ACK proof |
| Release-candidate rollback and access-control checks | W08 for release rollback; W05 for access control; W01 for fixture readiness rollback only | W08 acceptance of those release claims | W01 fixture readiness rollback; W01-W04 work that does not add auth |
| Retention duration | W04 | W08 and W09 retention claims | Local fixture tests |
| Severity scale | W05 | W09 interpretation of severity | Alert schema fixture tests |
| feature_version value | W02 | A release manifest with production_ready true | W01 decline, demo, activation, and rollback tests |
| Approved passive replay corpus | not designated | Held-out quality numbers and W09 | Synthetic fixture qualification |
| Supported hosted runner and Python pair | W07 | Hosted CI acceptance of run 47666542379 | Local validation already recorded at the product SHA |
| Pilot authorization | not granted | W09 | Local implementation on fixtures |
| Production promotion authorization | not granted | W09 promotion | Local preparation that does not promote |

### CI acceptance blocker

Run https://github.com/RealTimElito/sentinel-stream/actions/runs/47666542379 on `5b97c8fb06cd4a78e66408d7c036a0fd72935783` is a hosted CI acceptance blocker. `actions/setup-python@v5` could not find Python 3.9 on Ubuntu 26.04, so lint and test were skipped. A reproducible runner/Python pairing is in W07's scope. This does not block local validation. GitHub writes and hosted re-runs stay unauthorized. The blocker was not re-triggered.

### Packets

First wave, paths disjoint, eligible to dispatch now: W01, W02, W03.

W04 and W07 are eligible and wait for a free slot. They are not blocked by a missing spend figure. No decision is required before local dispatch of the first wave.

Shared file `src/inference/api.py` has one owner: W01. W04 does not edit it in this lease.

Reserved and unassigned, forbidden to these five packets: `src/ml/tgn_model.py`, `src/ml/explainability.py`, `dashboard/src/**`, `dashboard/package.json`, `docs/ARCHITECTURE.md`, `docs/DEPLOYMENT.md`, `data/**`, `models/**`, and the beta inventory. W05 and W06 are not packeted in this close. W06 is the later owner of the React dashboard. W05 is the later owner of analyst auth and RBAC, and it does not take `src/inference/api.py` until a coordinated lease.

### W01

- Objective: Own checkpoint bootstrap and production readiness. Add a trusted manifest with digest, provenance, model and feature versions, thresholds, and an evaluation reference. Use the constrained sentinel.checkpoint.v1 format. Production stays unready and declines scoring when the checkpoint is missing, corrupt, incompatible, or demo-only. Verify activation, rollback, and demo compatibility.
- Dependencies: W00 contract freeze accepted.
- State: **eligible**.
- Dispatch now: yes. First-wave slot.
- Worker: unassigned.
- Lease: none.
- Base SHA: `5b97c8fb06cd4a78e66408d7c036a0fd72935783`.
- Candidate SHA: none.
- Contract revision: `5b97c8fb06cd4a78e66408d7c036a0fd72935783-v1-contracts`.
- Budget: No numeric budget is authorized. Remaining authorized budget: local execution only; no external spend authorized.
- Provider/model: local generalPurpose, same model as coordinator, unless the user names one.
- Limits: Isolated synthetic fixtures and approved passive replay only. No live capture, no pilot, no production promotion, no GitHub writes, no secrets in git, preserve local demo compatibility, stop if a write would touch a path owned by another leased item.

Allowed paths:

- src/inference/api.py
- src/inference/__init__.py
- src/inference/readiness.py
- src/inference/checkpoint.py
- scripts/create_demo_model.py
- configs/inference_config.yaml
- tests/test_api.py
- tests/test_readiness.py
- tests/fixtures/readiness/

Forbidden paths:

- any path not listed in allowed_paths
- src/ingestion/**
- src/ml/**
- src/utils/**
- src/processing/**
- src/ml/tgn_model.py
- docker-compose.yml
- Dockerfile.api
- dashboard/**
- .github/**
- requirements.txt
- requirements-ci.txt
- requirements-durable.txt
- pyproject.toml
- environment.yml
- Makefile
- configs/tgn_config.yaml
- models/**
- data/**
- coordination/contracts/30533d27aeaeb1d0095987e5a3ad36ab4df3cd81-repo-interface-inventory/**

Operations allowed:

- Edit only allowed_paths.
- Add synthetic fixture checkpoints under tests/fixtures/readiness/.
- Run local tests that do not bind host port 8000, do not capture live, and do not push.
- Read the rest of the repository.

Acceptance tests:

- Missing checkpoint: production_ready is false, production scoring declines, and GET /health can still show the process as live.
- Corrupt checkpoint: production_ready is false and production scoring declines.
- Incompatible model_config or feature_version: production_ready is false and production scoring declines.
- demo_only checkpoint: POST /demo/predict returns PredictionResponse, and production scoring declines.
- Activation with a fixture manifest whose threshold_approval is test sets production_ready true only inside that test. The evidence says this is not release approval.
- Rollback restores the previous readiness value.
- GET /health liveness stays distinct from production_ready.
- The built-in synthetic POST /demo/predict path still returns a score.
- process_redis_stream acknowledgement is unchanged.
- No release-scorecard row is reported as measured.

Evidence requirements: A sentinel.evidence.v1 record with work_id, owner, lease, base_sha, candidate_sha, file_ownership, commands, exit_codes, test_reports, reviewer_findings, integrated_sha, and gate_decision. State input_class. State that GitHub was not written and capture was not live. Reviewer findings stay empty until an independent read-only review of the exact candidate exists. Unmeasured scorecard rows stay open.

Stop conditions:

- Stop if a write would touch a path owned by another leased item.
- Stop before live capture, pilot, production promotion, GitHub writes, or putting secrets in git.
- Preserve local demo compatibility, including POST /demo/predict.
- Do not bind host port 8000.
- Do not commit or push.
- src/inference/api.py is owned only by this packet. Do not change process_redis_stream acknowledgement. If decline cannot be implemented without that change, stop and report.
- Do not treat config threshold 0.5, or a threshold_approval of test, as a release-approved threshold.
- Do not edit src/ml/graph_construction.py or src/utils/feature_engineering.py.
- Do not replace or commit models/tgn_model.pt.

### W02

- Objective: Version dataset lineage, seeds, dependencies, and feature processing. Split by time and by capture or environment before fitting. Prevent feature and temporal-state leakage. Compare TGN against a simple baseline, calibrate on validation data, and freeze thresholds before held-out evaluation. Produce a reproducible report and a candidate artifact. Qualify the pipeline on synthetic fixtures while approved real data is pending.
- Dependencies: W00 contract freeze accepted.
- State: **eligible**.
- Dispatch now: yes. First-wave slot.
- Worker: unassigned.
- Lease: none.
- Base SHA: `5b97c8fb06cd4a78e66408d7c036a0fd72935783`.
- Candidate SHA: none.
- Contract revision: `5b97c8fb06cd4a78e66408d7c036a0fd72935783-v1-contracts`.
- Budget: No numeric budget is authorized. Remaining authorized budget: local execution only; no external spend authorized.
- Provider/model: local generalPurpose, same model as coordinator, unless the user names one.
- Limits: Isolated synthetic fixtures and approved passive replay only. No live capture, no pilot, no production promotion, no GitHub writes, no secrets in git, preserve local demo compatibility, stop if a write would touch a path owned by another leased item.

Allowed paths:

- src/ml/training.py
- src/ml/graph_construction.py
- src/ml/__init__.py
- src/ml/baseline.py
- src/ml/evaluation.py
- src/utils/feature_engineering.py
- src/utils/__init__.py
- scripts/train_model.py
- scripts/prepare_dataset.py
- scripts/download_dataset.py
- configs/tgn_config.yaml
- tests/test_dataset.py
- tests/test_feature_engineering.py
- tests/test_tgn.py
- tests/test_evaluation.py
- tests/fixtures/evaluation/
- docs/DATASET.md
- eval/

Forbidden paths:

- any path not listed in allowed_paths
- src/inference/**
- src/inference/api.py
- src/ml/tgn_model.py
- src/ml/explainability.py
- src/ingestion/**
- src/processing/**
- scripts/create_demo_model.py
- docker-compose.yml
- Dockerfile.api
- dashboard/**
- .github/**
- requirements.txt
- requirements-ci.txt
- requirements-durable.txt
- pyproject.toml
- environment.yml
- Makefile
- configs/inference_config.yaml
- data/**
- models/**
- coordination/contracts/30533d27aeaeb1d0095987e5a3ad36ab4df3cd81-repo-interface-inventory/**

Operations allowed:

- Edit only allowed_paths.
- Run fixture training and evaluation locally.
- Record dependency versions inside eval/. Do not edit requirement files.
- Read the rest of the repository.

Acceptance tests:

- The lineage record includes dataset identity, the time split, the capture or environment split, the seed, dependency versions, and feature_version.
- A fixture that leaks a future feature or a feature from another capture environment fails the leakage check and is not used to fit.
- Held-out rows are not used to fit or to calibrate.
- Thresholds cited by a held-out report are frozen before that report is computed.
- The report compares TGN with a simple baseline on the same fixture split.
- Calibration is fit on validation data only.
- Any candidate artifact is sentinel.checkpoint.v1, or the report names the missing field. Fixture artifacts stay demo_only and use threshold_approval test.
- The report states that the recall, precision, and false-positive scorecard rows are open and unmeasured.
- scripts/download_dataset.py is not executed, and data/raw is not treated as approved held-out data.

Evidence requirements: A sentinel.evidence.v1 record with work_id, owner, lease, base_sha, candidate_sha, file_ownership, commands, exit_codes, test_reports, reviewer_findings, integrated_sha, and gate_decision. State input_class. State that GitHub was not written and capture was not live. Reviewer findings stay empty until an independent read-only review of the exact candidate exists. Unmeasured scorecard rows stay open.

Stop conditions:

- Stop if a write would touch a path owned by another leased item.
- Stop before live capture, pilot, production promotion, GitHub writes, or putting secrets in git.
- Preserve local demo compatibility, including POST /demo/predict.
- Do not bind host port 8000.
- Do not commit or push.
- Preserve the callable signatures already used by scripts/create_demo_model.py and src/inference/api.py: TemporalGraphDataset, TGNTrainer, collate_temporal_batch, extract_flow_features, NetworkGraphBuilder, and aggregate_flows_by_time_window. If a required change would break those callers, stop. Those callers are not in this packet.
- Do not edit src/ml/tgn_model.py. If the baseline comparison cannot be done without editing it, stop and report.
- Do not claim the 95 percent recall, 90 percent precision, or 1 percent false-positive gates.
- Do not download datasets.

### W03

- Objective: Extend the existing capture path with versioned adapters for Zeek connections, Suricata EVE, offline PCAP replay, and flow metadata. Carry sensor identity and provenance on sentinel.event.v1 records. Verify deterministic replay, malformed-input handling, sensor isolation, and counters for rejects, drops, and backpressure.
- Dependencies: W00 contract freeze accepted.
- State: **eligible**.
- Dispatch now: yes. First-wave slot.
- Worker: unassigned.
- Lease: none.
- Base SHA: `5b97c8fb06cd4a78e66408d7c036a0fd72935783`.
- Candidate SHA: none.
- Contract revision: `5b97c8fb06cd4a78e66408d7c036a0fd72935783-v1-contracts`.
- Budget: No numeric budget is authorized. Remaining authorized budget: local execution only; no external spend authorized.
- Provider/model: local generalPurpose, same model as coordinator, unless the user names one.
- Limits: Isolated synthetic fixtures and approved passive replay only. No live capture, no pilot, no production promotion, no GitHub writes, no secrets in git, preserve local demo compatibility, stop if a write would touch a path owned by another leased item.

Allowed paths:

- src/ingestion/capture.py
- src/ingestion/__init__.py
- src/ingestion/adapters/
- src/ingestion/publish.py
- src/ingestion/provenance.py
- scripts/capture_live.py
- scripts/replay_fixtures.py
- tests/test_ingestion.py
- tests/fixtures/ingestion/

Forbidden paths:

- any path not listed in allowed_paths
- src/ingestion/redis_buffer.py
- src/inference/**
- src/ml/**
- src/utils/**
- src/processing/**
- scripts/create_demo_model.py
- docker-compose.yml
- Dockerfile.api
- dashboard/**
- .github/**
- requirements.txt
- requirements-ci.txt
- pyproject.toml
- Makefile
- data/**
- models/**
- coordination/contracts/30533d27aeaeb1d0095987e5a3ad36ab4df3cd81-repo-interface-inventory/**

Operations allowed:

- Edit only allowed_paths.
- Parse synthetic Zeek, Suricata, PCAP, and flow-metadata fixtures offline.
- Publish v1 events from src/ingestion/publish.py without editing redis_buffer.py.
- Read the rest of the repository.

Acceptance tests:

- Each of zeek_conn, suricata_eve, pcap_replay, and flow_metadata emits sentinel.event.v1 with sensor_id, source_id, provenance, and evidence_ref.
- Replaying the same fixture twice yields the same event_id set and the same counts.
- Malformed records increment the reject counter and are not emitted as accepted events.
- Two sensor_id values keep separate counters.
- A fixture that crosses a bounded queue increments the drop or backpressure counter.
- Payload bytes from a synthetic PCAP fixture are absent from the event.
- No live capture process is started. scripts/capture_live.py is not executed.

Evidence requirements: A sentinel.evidence.v1 record with work_id, owner, lease, base_sha, candidate_sha, file_ownership, commands, exit_codes, test_reports, reviewer_findings, integrated_sha, and gate_decision. State input_class. State that GitHub was not written and capture was not live. Reviewer findings stay empty until an independent read-only review of the exact candidate exists. Unmeasured scorecard rows stay open.

Stop conditions:

- Stop if a write would touch a path owned by another leased item.
- Stop before live capture, pilot, production promotion, GitHub writes, or putting secrets in git.
- Preserve local demo compatibility, including POST /demo/predict.
- Do not bind host port 8000.
- Do not commit or push.
- Do not execute scripts/capture_live.py and do not open a network interface.
- Stop if publishing or PacketMetadata changes would require an edit to src/ingestion/redis_buffer.py or src/inference/api.py. New PacketMetadata fields must stay optional with defaults.
- Do not treat an unapproved PCAP or data/raw file as approved passive replay.

### W04

- Objective: Add a dedicated Redis consumer, PostgreSQL migrations, and idempotent result persistence. Commit before ACK. Reclaim stale pending records, bound retries, quarantine malformed records, and define retention and replay behavior. Prove that a worker killed after the database commit and before ACK recovers with one durable result. Verify duplicates, partial batches, out-of-order input, and broker or database failure.
- Dependencies: W00 contract freeze accepted.
- State: **eligible**.
- Dispatch now: no. Paths are disjoint from W01, W02, and W03. The concurrency cap is 3 and the preferred first wave is those three, so this packet waits for a free slot. It does not edit src/inference/api.py. Later coordination with W01 is a separate lease. Not blocked by authority or budget.
- Worker: unassigned.
- Lease: none.
- Base SHA: `5b97c8fb06cd4a78e66408d7c036a0fd72935783`.
- Candidate SHA: none.
- Contract revision: `5b97c8fb06cd4a78e66408d7c036a0fd72935783-v1-contracts`.
- Budget: No numeric budget is authorized. Remaining authorized budget: local execution only; no external spend authorized.
- Provider/model: local generalPurpose, same model as coordinator, unless the user names one.
- Limits: Isolated synthetic fixtures and approved passive replay only. No live capture, no pilot, no production promotion, no GitHub writes, no secrets in git, preserve local demo compatibility, stop if a write would touch a path owned by another leased item.

Allowed paths:

- src/ingestion/redis_buffer.py
- src/processing/
- migrations/
- requirements-durable.txt
- tests/test_durable.py
- tests/fixtures/durable/

Forbidden paths:

- any path not listed in allowed_paths
- src/inference/api.py
- src/inference/**
- src/ingestion/capture.py
- src/ingestion/__init__.py
- src/ingestion/adapters/**
- src/ingestion/publish.py
- src/ingestion/provenance.py
- src/ml/**
- src/utils/**
- docker-compose.yml
- Dockerfile.api
- dashboard/**
- .github/**
- requirements.txt
- requirements-ci.txt
- pyproject.toml
- environment.yml
- Makefile
- data/**
- models/**
- coordination/contracts/30533d27aeaeb1d0095987e5a3ad36ab4df3cd81-repo-interface-inventory/**

Operations allowed:

- Edit only allowed_paths.
- Run PostgreSQL and Redis only on ephemeral test ports. Do not edit Compose files.
- Pin a PostgreSQL client in requirements-durable.txt. Do not add it to W07 requirement files in this lease.
- Read the rest of the repository.

Acceptance tests:

- A dedicated consumer, outside src/inference/api.py, reads the stream.
- Migrations apply on a throwaway PostgreSQL database.
- A repeated event_id produces one durable result.
- ACK happens only after the durable commit.
- Killing the worker after commit and before ACK recovers to one durable result.
- Fixtures cover duplicates, partial batches, out-of-order event_timestamp, Redis failure, and PostgreSQL failure.
- Stale pending records are reclaimed. The stale bound is recorded as an implementation bound, not a service level.
- Retries are finite. The bound is recorded. Overflow is quarantine or an explicit loss count.
- Malformed records are quarantined and counted.
- Retention and replay behavior is defined. The retention duration is recorded as unagreed.
- src/inference/api.py is unchanged by this packet.
- The declared-capacity loss gate stays open.

Evidence requirements: A sentinel.evidence.v1 record with work_id, owner, lease, base_sha, candidate_sha, file_ownership, commands, exit_codes, test_reports, reviewer_findings, integrated_sha, and gate_decision. State input_class. State that GitHub was not written and capture was not live. Reviewer findings stay empty until an independent read-only review of the exact candidate exists. Unmeasured scorecard rows stay open.

Stop conditions:

- Stop if a write would touch a path owned by another leased item.
- Stop before live capture, pilot, production promotion, GitHub writes, or putting secrets in git.
- Preserve local demo compatibility, including POST /demo/predict.
- Do not bind host port 8000.
- Do not commit or push.
- Do not edit src/inference/api.py. If the durable path cannot be proven without that edit, stop and report it for a later coordinated lease with W01.
- Do not edit docker-compose.yml, Dockerfiles, or W07 requirement files. Put the database client pin in requirements-durable.txt.
- Do not publish host port 8000 or the host Redis port 6379.
- Do not claim zero unexplained loss inside a declared capacity. Declared capacity is unknown.
- Do not invent an agreed retention duration, RPO, or RTO.

### W07

- Objective: Own Compose, container builds, and GitHub Actions. Establish a supported runner and Python pairing and keep CPU CI. Add a production Compose profile with private data services, TLS ingress, secrets injection, non-root services where applicable, bounded capture privileges, and persistent stores. Add image, dependency, and release checks. Prepare the workflow locally. Do not push and do not re-trigger Actions. Hosted verification waits for remote-execution authorization. Integrated wiring after W04 and W05 is a later lease, not this packet.
- Dependencies: W00 contract freeze accepted.
- State: **eligible**.
- Dispatch now: no. Local file preparation is eligible and is not in the first three slots. Hosted verification is not authorized. Integrated wiring waits for W04 and W05 and a later lease. Not blocked by a missing spend budget.
- Worker: unassigned.
- Lease: none.
- Base SHA: `5b97c8fb06cd4a78e66408d7c036a0fd72935783`.
- Candidate SHA: none.
- Contract revision: `5b97c8fb06cd4a78e66408d7c036a0fd72935783-v1-contracts`.
- Budget: No numeric budget is authorized. Remaining authorized budget: local execution only; no external spend authorized.
- Provider/model: local generalPurpose, same model as coordinator, unless the user names one.
- Limits: Isolated synthetic fixtures and approved passive replay only. No live capture, no pilot, no production promotion, no GitHub writes, no secrets in git, preserve local demo compatibility, stop if a write would touch a path owned by another leased item.

Allowed paths:

- docker-compose.yml
- Dockerfile.api
- dashboard/Dockerfile
- dashboard/nginx.conf
- .github/workflows/ci.yml
- requirements.txt
- requirements-ci.txt
- pyproject.toml
- environment.yml
- Makefile
- scripts/setup.sh
- scripts/install_system_deps.sh
- scripts/secure_transmission.sh
- deploy/

Forbidden paths:

- any path not listed in allowed_paths
- src/**
- dashboard/src/**
- dashboard/package.json
- configs/**
- tests/**
- scripts/create_demo_model.py
- scripts/train_model.py
- scripts/prepare_dataset.py
- scripts/download_dataset.py
- scripts/capture_live.py
- scripts/replay_fixtures.py
- requirements-durable.txt
- docs/DATASET.md
- eval/**
- migrations/**
- data/**
- models/**
- coordination/contracts/30533d27aeaeb1d0095987e5a3ad36ab4df3cd81-repo-interface-inventory/**

Operations allowed:

- Edit only allowed_paths.
- Name a runner image and Python version in the workflow file without pushing it.
- Keep the CPU PyTorch install path.
- Document the production profile in compose and deploy/.
- Read the rest of the repository.

Acceptance tests:

- The workflow names an explicit runner image and Python version as a pair. The evidence records that actions/setup-python@v5 could not find Python 3.9 on Ubuntu 26.04 in run 47666542379, so lint and test were skipped.
- The pair is not claimed to be hosted-green. Actions is not re-triggered.
- CPU CI remains: the workflow still installs torch from the CPU index.
- A production Compose profile keeps data services off host-published interfaces and records TLS ingress, secrets injection, non-root services where applicable, bounded capture privileges, and persistent stores.
- Image, dependency, and release check commands exist and are shown locally without a push.
- This lease does not wire W04 or W05 source into the image. If that wiring needs their files, stop.

Evidence requirements: A sentinel.evidence.v1 record with work_id, owner, lease, base_sha, candidate_sha, file_ownership, commands, exit_codes, test_reports, reviewer_findings, integrated_sha, and gate_decision. State input_class. State that GitHub was not written and capture was not live. Reviewer findings stay empty until an independent read-only review of the exact candidate exists. Unmeasured scorecard rows stay open.

Stop conditions:

- Stop if a write would touch a path owned by another leased item.
- Stop before live capture, pilot, production promotion, GitHub writes, or putting secrets in git.
- Preserve local demo compatibility, including POST /demo/predict.
- Do not bind host port 8000.
- Do not commit or push.
- Do not push, open a pull request, or re-trigger GitHub Actions. Hosted verification stays unauthorized.
- Do not claim hosted CI is green.
- Do not edit src/inference/api.py or any path owned by W01, W02, W03, or W04.
- Do not run make docker-up. It publishes host port 8000.
- Do not commit secrets or real certificates.
- Integrated wiring after W04 and W05 is outside this lease.

### Authorization and budget

This close authorizes local W00 completion and local implementation on isolated synthetic fixtures.

It does not authorize GitHub writes, hosted CI re-runs, pilot access, or production promotion.

No numeric spend budget is stated. Local agent work does not require one. Remaining authorized budget: local execution only; no external spend authorized.

Exact decision required before dispatch of W01, W02, and W03: none.

### Checks this pass

| Check | Disposition |
| --- | --- |
| pytest 11 passed, dashboard build, isolated compose smoke | Reused. Product source unchanged. |
| `git fetch origin`, `git ls-remote origin refs/heads/main` | Run. HEAD and `origin/main` match. |
| Product diff vs `30533d27aeaeb1d0095987e5a3ad36ab4df3cd81` excluding `coordination/` | Empty. |
| Hosted run 47666542379 | Recorded. Not re-triggered. |
| `make docker-up` | Still skipped. It would publish host port 8000. |

### Files changed

- `coordination/Sentinel_Stream_Agent_Development_Plan.md`
- `coordination/contracts/5b97c8fb06cd4a78e66408d7c036a0fd72935783-v1-contracts/` including `MANIFEST.sha256`
- `coordination/LEDGER.md`
- `coordination/ledger.json`

No product source file was changed. Nothing was committed or pushed.

## W02 integration

Recorded: 2026-12-06T17:57:28+0100
Worker: W02 integration
Nothing was committed on the primary checkout. Nothing was pushed. No pull request was opened. No force-push. W01, W03, W04, and W07 were not merged. Worktrees `w01`, `w02`, `w03`, and `w07` were left in place. No `w04` worktree was removed. Review worktrees were not removed. The primary checkout stayed on `main`.

### Path check

Candidate `8d2835dadc3a96109f0919303df5465343178d35` on `w02-evaluation` is a descendant of `5b97c8fb06cd4a78e66408d7c036a0fd72935783`. Its parent is that base. `git diff --name-only` between those SHAs lists 19 paths, all inside the W02 allowlist (`src/ml` except `tgn_model.py`, `src/utils`, `scripts/train_model.py`, `scripts/prepare_dataset.py`, `configs/tgn_config.yaml`, `tests/test_dataset.py`, `tests/test_evaluation.py`, `tests/fixtures/evaluation/`, `docs/DATASET.md`, `eval/`). `scripts/download_dataset.py` is unchanged. `src/ml/tgn_model.py` is unchanged. No forbidden path changed.

### Integration ref

| Field | Value |
| --- | --- |
| Branch | `integration` (new local branch; no upstream) |
| Worktree | `/home/tim/gigglebyte/sentinel-stream-wt/integration` |
| Integrated SHA | `8d2835dadc3a96109f0919303df5465343178d35` |
| Contains candidate | yes. The integrated SHA is the candidate. |
| Fast-forward | yes. The branch did not exist and was created at the candidate. No merge commit. |
| Primary checkout | stayed on `main` at `5b97c8fb06cd4a78e66408d7c036a0fd72935783` |
| Other branches | not checked out, not merged, not reset |
| Pushed | no |

### Review

Verdict: approve. Record: `coordination/evidence/W02/REVIEW.json`. Blocking findings: none. The missing `*.pt` weight file was not a fixture-qualification defect.

### Checks

Run in the integration worktree at the integrated SHA, using `/home/tim/gigglebyte/sentinel-stream/venv`. Ports 8000, 6379, and 3000 were not bound. Compose was not started. No dataset was downloaded.

| Command | Exit | Result |
| --- | --- | --- |
| `TORCH_DEVICE=cpu PYTHONPATH=. /home/tim/gigglebyte/sentinel-stream/venv/bin/python -m pytest tests/test_dataset.py tests/test_feature_engineering.py tests/test_tgn.py tests/test_evaluation.py -q --tb=line` | 0 | 25 passed, 1 warning in 1.73s |

### Work item state

#### W02

- State: **accepted** for fixture qualification only.
- Candidate SHA: `8d2835dadc3a96109f0919303df5465343178d35`
- Integrated SHA: `8d2835dadc3a96109f0919303df5465343178d35`
- Quality gate: **open**. Recall >= 95%, precision >= 90%, and false positives <= 1% stay open and unmeasured.
- Release quality gate: not claimed.
- Evidence: `coordination/evidence/W02/INTEGRATION.json`

### Scorecard rows still open

- Recall >= 95% on held-out data: open, unmeasured.
- Precision >= 90% on held-out data: open, unmeasured.
- False positives <= 1% on realistic benign traffic: open, unmeasured.

## W01 integration

Recorded: 2026-12-06T18:02:01+0100
Worker: W01 integration
Nothing was committed on the primary checkout. Nothing was pushed. No pull request was opened. No force-push. W03, W04, and W07 were not merged. W02 was not re-marked. Worktrees were left in place. The primary checkout stayed on `main`.

Evidence matched to git: `coordination/evidence/W01/INTEGRATION.json`.

### Path check

Candidate `a514547196acb055a2ba81a0c8f52180bae1ca90` on `w01-model-readiness` was merged onto integration. `git diff --name-only` between `5b97c8fb06cd4a78e66408d7c036a0fd72935783` and the candidate lists the W01 owned paths recorded in the evidence (`configs/inference_config.yaml`, `src/inference/__init__.py`, `src/inference/api.py`, `src/inference/checkpoint.py`, `src/inference/readiness.py`, `tests/fixtures/readiness/`, `tests/test_api.py`, `tests/test_readiness.py`). `scripts/create_demo_model.py` is absent from that diff. `process_redis_stream` is unchanged. No forbidden path changed. Overlap with W02 paths: none.

### Integration ref

| Field | Value |
| --- | --- |
| Branch | `integration` (existing local branch; no upstream) |
| Worktree | `/home/tim/gigglebyte/sentinel-stream-wt/integration` |
| Integrated SHA | `b198b5dabe3562adf5b460d04c63253343062d2a` |
| Verified | `git rev-parse integration` equals that SHA. No drift. |
| Contains candidate | yes |
| Parents | `8d2835dadc3a96109f0919303df5465343178d35`, `a514547196acb055a2ba81a0c8f52180bae1ca90` |
| Fast-forward | no. Merge commit, strategy `ort`, merge clean. |
| W02 tip already on integration | `8d2835dadc3a96109f0919303df5465343178d35`. W02 acceptance is unchanged. |
| Primary checkout | stayed on `main` at `5b97c8fb06cd4a78e66408d7c036a0fd72935783` |
| `origin/main` | `5b97c8fb06cd4a78e66408d7c036a0fd72935783` (`git rev-parse origin/main`; this pass did not fetch) |
| Other branches | not checked out, not merged, not reset |
| Pushed | no |

### Review

Verdict: approve. Record: `coordination/evidence/W01/REVIEW.json`. Blocking findings: none. Info finding W01-INFO-1: Redis is missing from the project venv. Judged an environment gap, not a product defect. `process_redis_stream` was unchanged. The candidate was not sent back.

### Checks

Recorded on the integrated SHA in the integration worktree. Ports 8000, 6379, and 3000 were not bound. Compose was not started. Nothing was pip-installed.

| Command | Exit | Result |
| --- | --- | --- |
| `PYTHONPATH=. TORCH_DEVICE=cpu /home/tim/gigglebyte/sentinel-stream/venv/bin/python -m pytest tests/test_api.py tests/test_readiness.py -q --tb=line` | 0 | 10 passed, 2 warnings in 2.08s |
| `PYTHONPATH=. TORCH_DEVICE=cpu /home/tim/gigglebyte/sentinel-stream/venv/bin/python -m pytest tests/test_dataset.py tests/test_feature_engineering.py tests/test_tgn.py tests/test_evaluation.py -q --tb=line` | 0 | 25 passed, 1 warning in 1.72s. Companion rerun of W02 files. This pass did not mark W02. |

### Work item state

#### W01

- State: **accepted** for readiness and demo-compatibility only.
- Candidate SHA: `a514547196acb055a2ba81a0c8f52180bae1ca90`
- Integrated SHA: `b198b5dabe3562adf5b460d04c63253343062d2a`
- Scorecard rows: **open** and unmeasured. Recall, precision, latency, and availability are unmeasured. No row was closed.
- Release quality gate: not claimed.
- Evidence: `coordination/evidence/W01/INTEGRATION.json`

#### W02 (unchanged acceptance)

- State: **accepted** for fixture qualification only.
- Integrated SHA: `8d2835dadc3a96109f0919303df5465343178d35`
- That SHA is a parent of the current integration HEAD and an ancestor of `b198b5dabe3562adf5b460d04c63253343062d2a`.
- Quality gate: **open**. Recall, precision, and false-positive rows stay open and unmeasured.

### Scorecard rows still open

- Recall: open, unmeasured.
- Precision: open, unmeasured.
- Latency: open, unmeasured.
- Availability: open, unmeasured.
- W02 rows (recall >= 95%, precision >= 90%, false positives <= 1%): still open, unmeasured.

## W03 integration

Recorded: 2026-12-06T18:08:38+0100
Worker: W03 integration
Nothing was committed on the primary checkout. Nothing was pushed. No pull request was opened. No force-push. W04 and W07 were not merged. W01 and W02 were not re-marked. Worktrees were left in place. The primary checkout stayed on `main`.

Evidence matched to git: `coordination/evidence/W03/INTEGRATION.json`.

### Path check

Candidate `c0eade6310b7b0ef5353d9f99be35d294de3e2d9` on `w03-ingestion` was merged onto integration. `git diff --name-only` between `5b97c8fb06cd4a78e66408d7c036a0fd72935783` and the candidate lists 24 W03-owned paths: `scripts/capture_live.py`, `scripts/replay_fixtures.py`, `src/ingestion` except `redis_buffer.py`, `tests/test_ingestion.py`, and `tests/fixtures/ingestion/`. `src/ingestion/redis_buffer.py` is unchanged. `src/inference`, `src/ml`, Compose, and requirements are unchanged. No forbidden path changed. Overlap with W01 or W02 paths: none.

### Integration ref

| Field | Value |
| --- | --- |
| Branch | `integration` (existing local branch; no upstream) |
| Worktree | `/home/tim/gigglebyte/sentinel-stream-wt/integration` |
| Integrated SHA | `ab8183d92840021e2747c6ca369d786887661bb3` |
| Verified | `git rev-parse integration` equals that SHA. |
| Contains candidate | yes |
| Parents | `b198b5dabe3562adf5b460d04c63253343062d2a`, `c0eade6310b7b0ef5353d9f99be35d294de3e2d9` |
| Fast-forward | no. Merge commit, strategy `ort`, merge clean. |
| Tip before this merge | `b198b5dabe3562adf5b460d04c63253343062d2a` (W01 merge; parents `8d2835dadc3a96109f0919303df5465343178d35` and `a514547196acb055a2ba81a0c8f52180bae1ca90`) |
| W01 acceptance | unchanged at `b198b5dabe3562adf5b460d04c63253343062d2a` |
| W02 acceptance | unchanged at `8d2835dadc3a96109f0919303df5465343178d35` |
| W04 | not marked |
| Primary checkout | stayed on `main` at `5b97c8fb06cd4a78e66408d7c036a0fd72935783` |
| `origin/main` | `5b97c8fb06cd4a78e66408d7c036a0fd72935783` (`git rev-parse origin/main`; this pass did not fetch) |
| Other worker branches | not checked out, not reset |
| Pushed | no |

### Review

Verdict: approve. Record: `coordination/evidence/W03/REVIEW.json`. Blocking findings: none. The Redis v1-field boundary is acceptable and belongs to W04. `feature_version` unassigned is not a W03 defect. The ICMP ports-0 note is non-blocking. The candidate was not sent back.

### Checks

Recorded on the integrated SHA in the integration worktree. Ports 8000, 6379, and 3000 were not bound. Compose was not started. `scripts/capture_live.py` was not executed.

| Command | Exit | Result |
| --- | --- | --- |
| `PYTHONPATH=. TORCH_DEVICE=cpu /home/tim/gigglebyte/sentinel-stream/venv/bin/python -m pytest tests/test_ingestion.py -q --tb=line -p no:cacheprovider` | 0 | 23 passed in 0.17s |
| `PYTHONPATH=. TORCH_DEVICE=cpu /home/tim/gigglebyte/sentinel-stream/venv/bin/python scripts/replay_fixtures.py` on the nine synthetic fixtures | 0 | offline replay, `live_capture` false |
| `PYTHONPATH=. TORCH_DEVICE=cpu /home/tim/gigglebyte/sentinel-stream/venv/bin/python -m pytest tests/test_api.py tests/test_readiness.py tests/test_dataset.py tests/test_feature_engineering.py tests/test_tgn.py tests/test_evaluation.py -q --tb=line -p no:cacheprovider` | 0 | 35 passed, 2 warnings in 2.14s. Companion rerun of W01 and W02 files. This pass did not re-mark W01 or W02. |

### Work item state

#### W03

- State: **accepted** for passive-ingestion fixture scope only.
- Candidate SHA: `c0eade6310b7b0ef5353d9f99be35d294de3e2d9`
- Integrated SHA: `ab8183d92840021e2747c6ca369d786887661bb3`
- Scorecard rows: **open** and unmeasured. No row was closed.
- W04: not marked.
- Release quality gate: not claimed.
- Evidence: `coordination/evidence/W03/INTEGRATION.json`

#### W01 (unchanged acceptance)

- State: **accepted** for readiness and demo-compatibility only.
- Integrated SHA: `b198b5dabe3562adf5b460d04c63253343062d2a`
- That SHA is a parent of the current integration HEAD.

#### W02 (unchanged acceptance)

- State: **accepted** for fixture qualification only.
- Integrated SHA: `8d2835dadc3a96109f0919303df5465343178d35`
- That SHA remains an ancestor of the current integration HEAD.
- Quality gate: **open**. Recall, precision, and false-positive rows stay open and unmeasured.

### Scorecard rows still open

- Recall: open, unmeasured.
- Precision: open, unmeasured.
- Latency: open, unmeasured.
- Availability: open, unmeasured.
- W02 rows (recall >= 95%, precision >= 90%, false positives <= 1%): still open, unmeasured.

## W07 integration

Recorded: 2026-12-06T18:13:45+0100
Worker: W07 integration
Nothing was committed on the primary checkout. Nothing was pushed. No pull request was opened. No force-push. GitHub Actions was not re-triggered. W04 was not merged and was not marked. W05 was not marked. W01, W02, and W03 were not re-marked. Worktrees were left in place. The `w04-durable` worktree was not edited. The primary checkout stayed on `main`.

Evidence matched to git: `coordination/evidence/W07/INTEGRATION.json`.

### Path check

Candidate `ff6155883c87d3ef0773354104acccaf0b75b410` on `w07-deploy-ci` was merged onto integration. `git diff --name-status` between `5b97c8fb06cd4a78e66408d7c036a0fd72935783` and the candidate lists 15 W07-owned paths: `.github/workflows/ci.yml`, `Dockerfile.api`, `Makefile`, `deploy/`, `docker-compose.yml`, `environment.yml`, `pyproject.toml`, `requirements-ci.txt`, and `requirements.txt`. `dashboard/Dockerfile`, `dashboard/nginx.conf`, `scripts/setup.sh`, `scripts/install_system_deps.sh`, and `scripts/secure_transmission.sh` are allowed and unchanged. `src/**`, `dashboard/src/**`, `configs/**`, `tests/**`, and `requirements-durable.txt` are unchanged.

### Integration ref

| Field | Value |
| --- | --- |
| Branch | `integration` (existing local branch; no upstream) |
| Worktree | `/home/tim/gigglebyte/sentinel-stream-wt/integration` |
| Integrated SHA | `dd865b6564038cd08975e9a33361d5bc5300e445` |
| Verified | `git rev-parse integration` equals that SHA. |
| Contains candidate | yes |
| Parents | `ab8183d92840021e2747c6ca369d786887661bb3`, `ff6155883c87d3ef0773354104acccaf0b75b410` |
| Fast-forward | no. Merge commit, strategy `ort`, merge clean. |
| Tip before this merge | `ab8183d92840021e2747c6ca369d786887661bb3` (W03 merge; parents `b198b5dabe3562adf5b460d04c63253343062d2a` and `c0eade6310b7b0ef5353d9f99be35d294de3e2d9`) |
| W01 acceptance | unchanged at `b198b5dabe3562adf5b460d04c63253343062d2a` |
| W02 acceptance | unchanged at `8d2835dadc3a96109f0919303df5465343178d35` |
| W03 acceptance | unchanged at `ab8183d92840021e2747c6ca369d786887661bb3` |
| W04 | not marked |
| W05 | not marked |
| Primary checkout | stayed on `main` at `5b97c8fb06cd4a78e66408d7c036a0fd72935783` |
| `origin/main` | `5b97c8fb06cd4a78e66408d7c036a0fd72935783` (`git rev-parse origin/main`; this pass did not fetch) |
| Other worker branches | not checked out, not reset |
| Pushed | no |

### Review

Verdict: approve. Record: `coordination/evidence/W07/REVIEW.json`. Blocking findings: none. `REDIS_PASSWORD` is injected into the production profile and is not passed to `redis-server`. That is an info note, not a blocker. The candidate was not sent back.

### Checks

Recorded on the integrated SHA in the integration worktree. `make docker-up` was not run. Ports 6379, 8000, 3000, and 8443 were not bound. Port 8000 stayed free. Compose services were not started. `scripts/capture_live.py` was not executed. No containers remained for project `sentinel-w07-localcheck`.

| Command | Exit | Result |
| --- | --- | --- |
| `bash deploy/check_local.sh` | 0 | `LOCAL_CHECK=pass image=ok`. Dependency, release, and image checks passed. Demo compose printed an obsolete version-key warning and still exited 0. |
| `PYTHONPATH=. TORCH_DEVICE=cpu /home/tim/gigglebyte/sentinel-stream/venv/bin/python -m pytest tests/test_api.py tests/test_readiness.py tests/test_ingestion.py tests/test_dataset.py tests/test_feature_engineering.py tests/test_tgn.py tests/test_evaluation.py -q --tb=line -p no:cacheprovider` | 0 | 58 passed, 2 warnings in 2.29s |

### Hosted gate still open

Hosted execution of ubuntu-26.04 + Python 3.11 is still unverified. That blocks hosted CI acceptance of run [47666542379](https://github.com/RealTimElito/sentinel-stream/actions/runs/47666542379). The local workflow names that pair. This pass did not run it on GitHub Actions and does not claim hosted-green. The hosted acceptance gate stays open.

### Work item state

#### W07

- State: **accepted** for local deploy/CI scope only.
- Candidate SHA: `ff6155883c87d3ef0773354104acccaf0b75b410`
- Integrated SHA: `dd865b6564038cd08975e9a33361d5bc5300e445`
- Hosted CI acceptance: **open**. ubuntu-26.04 + Python 3.11 hosted execution is unverified and blocks hosted CI acceptance of run 47666542379.
- Scorecard rows: **open** and unmeasured. No row was closed.
- W04: not marked.
- W05: not marked.
- Release quality gate: not claimed.
- Evidence: `coordination/evidence/W07/INTEGRATION.json`

#### W01 (unchanged acceptance)

- State: **accepted** for readiness and demo-compatibility only.
- Integrated SHA: `b198b5dabe3562adf5b460d04c63253343062d2a`
- That SHA remains an ancestor of the current integration HEAD.

#### W02 (unchanged acceptance)

- State: **accepted** for fixture qualification only.
- Integrated SHA: `8d2835dadc3a96109f0919303df5465343178d35`
- That SHA remains an ancestor of the current integration HEAD.
- Quality gate: **open**. Recall, precision, and false-positive rows stay open and unmeasured.

#### W03 (unchanged acceptance)

- State: **accepted** for passive-ingestion fixture scope only.
- Integrated SHA: `ab8183d92840021e2747c6ca369d786887661bb3`
- That SHA is a parent of the current integration HEAD.

### Scorecard rows still open

- Recall: open, unmeasured.
- Precision: open, unmeasured.
- Latency: open, unmeasured.
- Availability: open, unmeasured.
- W02 rows (recall >= 95%, precision >= 90%, false positives <= 1%): still open, unmeasured.
- Hosted CI acceptance of run 47666542379: open. Hosted execution of ubuntu-26.04 + Python 3.11 is unverified.

## W04 integration

Recorded: 2026-12-06T18:32:41+0100
Worker: W04 integration
Nothing was committed on the primary checkout. Nothing was pushed. No pull request was opened. No force-push. GitHub Actions was not re-triggered. W05 was not marked and was not dispatched. W01, W02, W03, and W07 were not re-marked. Worktrees were left in place. `publish.py` was not edited. The primary checkout stayed on `main`.

Evidence matched to git: `coordination/evidence/W04/INTEGRATION.json`.

### Path check

Candidate `09e9b1101e177db116094bde1992aea5e7f5b7c9` on `w04-durable` was merged onto integration. `git diff --name-status` between `5b97c8fb06cd4a78e66408d7c036a0fd72935783` and the candidate lists 16 W04-owned paths: `migrations/0001_durable_results.sql`, `requirements-durable.txt`, `src/ingestion/redis_buffer.py`, `src/processing/`, `tests/fixtures/durable/`, and `tests/test_durable.py`. `src/inference/api.py` is unchanged against that base. `src/ingestion/publish.py` is unchanged against that base. The merge diff against first parent `dd865b6564038cd08975e9a33361d5bc5300e445` is those same 16 paths. `api.py` and `publish.py` match that parent. No `redis_buffer.py` conflict with W03.

### Integration ref

| Field | Value |
| --- | --- |
| Branch | `integration` (existing local branch; no upstream) |
| Worktree | `/home/tim/gigglebyte/sentinel-stream-wt/integration` |
| Integrated SHA | `3f6d035e3e45235e95a17064b62b3ffce6e34edb` |
| Verified | `git rev-parse integration` equals that SHA. |
| Contains candidate | yes |
| Parents | `dd865b6564038cd08975e9a33361d5bc5300e445`, `09e9b1101e177db116094bde1992aea5e7f5b7c9` |
| Fast-forward | no. Merge commit, strategy `ort`, merge clean. |
| Tip before this merge | `dd865b6564038cd08975e9a33361d5bc5300e445` (W07 merge; parents `ab8183d92840021e2747c6ca369d786887661bb3` and `ff6155883c87d3ef0773354104acccaf0b75b410`) |
| W01 acceptance | unchanged at `b198b5dabe3562adf5b460d04c63253343062d2a` |
| W02 acceptance | unchanged at `8d2835dadc3a96109f0919303df5465343178d35` |
| W03 acceptance | unchanged at `ab8183d92840021e2747c6ca369d786887661bb3` |
| W07 acceptance | unchanged at `dd865b6564038cd08975e9a33361d5bc5300e445`. Hosted CI acceptance stays open. |
| W05 | not marked, not dispatched, not made eligible by this pass |
| Primary checkout | stayed on `main` at `5b97c8fb06cd4a78e66408d7c036a0fd72935783` |
| `origin/main` | `5b97c8fb06cd4a78e66408d7c036a0fd72935783` (`git rev-parse origin/main`; this pass did not fetch and did not push) |
| Other worker branches | not checked out, not reset |
| Pushed | no |

### Review

Verdict: approve. Record: `coordination/evidence/W04/REVIEW.json`. Blocking review findings: none. `add_packet` still stores beta packet fields. The consumer persists v1 events from its fixture path. That was accepted for this lease. Retention, RPO, RTO, and the capacity-loss gate stay open in the review. The candidate was not sent back.

### Checks

Recorded on the integrated SHA in the integration worktree, using `/home/tim/gigglebyte/sentinel-stream/venv`. `make docker-up` was not run. `scripts/capture_live.py` was not executed. Isolated Compose project `w04-integration-durable` published only `127.0.0.1:16379` and `127.0.0.1:15432`. Host ports 6379, 8000, 3000, and 8443 were not published. `psycopg` 3.2.9 was already installed. Nothing was pip-installed. Containers, volumes, and the project network were removed afterward.

| Command | Exit | Result |
| --- | --- | --- |
| `TORCH_DEVICE=cpu PYTHONPATH=. W04_REDIS_PORT=16379 W04_DATABASE_URL=postgresql://sentinel@127.0.0.1:15432/sentinel_durable /home/tim/gigglebyte/sentinel-stream/venv/bin/pytest tests/test_durable.py -q --tb=line -p no:cacheprovider` | 1 | 1 failed, 22 passed in 2.61s. Failed: `tests/test_durable.py::test_inference_api_is_unchanged`. |
| `TORCH_DEVICE=cpu PYTHONPATH=. /home/tim/gigglebyte/sentinel-stream/venv/bin/pytest tests/test_api.py tests/test_readiness.py tests/test_ingestion.py tests/test_dataset.py tests/test_feature_engineering.py tests/test_tgn.py tests/test_evaluation.py -q --tb=line -p no:cacheprovider` | 0 | 58 passed, 2 warnings in 2.85s. Companion rerun of already-accepted suites. This pass did not re-mark W01, W02, W03, or W07. |

`test_inference_api_is_unchanged` runs `git diff --exit-code 5b97c8fb06cd4a78e66408d7c036a0fd72935783 -- src/inference/api.py` in the integration worktree. That command exits 1 because parent `dd865b6564038cd08975e9a33361d5bc5300e445` already contains the accepted W01 edit of `src/inference/api.py`. The W04 merge did not modify that file. The review's 23 passed run was on the `w04-durable` worktree, where `api.py` still matched the base.

### Work item state

#### W04

- State: **not accepted**.
- Candidate SHA: `09e9b1101e177db116094bde1992aea5e7f5b7c9`
- Integrated SHA: `3f6d035e3e45235e95a17064b62b3ffce6e34edb`
- Durable pytest exit code: 1
- Companion pytest exit code: 0
- Retention duration: **unagreed**.
- RPO: **unagreed**.
- RTO: **unagreed**.
- Capacity-loss gate: **open**. Declared capacity stays unknown.
- Scorecard rows: **open** and unmeasured. No row was closed.
- W05: not marked. Not dispatched. This pass does not make W05 eligible.
- Release quality gate: not claimed.
- Evidence: `coordination/evidence/W04/INTEGRATION.json`

#### W01 (unchanged acceptance)

- State: **accepted** for readiness and demo-compatibility only.
- Integrated SHA: `b198b5dabe3562adf5b460d04c63253343062d2a`
- That SHA remains an ancestor of the current integration HEAD.

#### W02 (unchanged acceptance)

- State: **accepted** for fixture qualification only.
- Integrated SHA: `8d2835dadc3a96109f0919303df5465343178d35`
- That SHA remains an ancestor of the current integration HEAD.
- Quality gate: **open**. Recall, precision, and false-positive rows stay open and unmeasured.

#### W03 (unchanged acceptance)

- State: **accepted** for passive-ingestion fixture scope only.
- Integrated SHA: `ab8183d92840021e2747c6ca369d786887661bb3`
- That SHA remains an ancestor of the current integration HEAD.

#### W07 (unchanged acceptance)

- State: **accepted** for local deploy/CI scope only.
- Integrated SHA: `dd865b6564038cd08975e9a33361d5bc5300e445`
- That SHA is a parent of the current integration HEAD.
- Hosted CI acceptance: **open**. ubuntu-26.04 + Python 3.11 hosted execution is unverified and blocks hosted CI acceptance of run 47666542379.

### Scorecard rows still open

- Recall: open, unmeasured.
- Precision: open, unmeasured.
- Latency: open, unmeasured.
- Availability: open, unmeasured.
- W02 rows (recall >= 95%, precision >= 90%, false positives <= 1%): still open, unmeasured.
- Retention duration: unagreed.
- RPO: unagreed.
- RTO: unagreed.
- Capacity-loss gate: open. Declared capacity is unknown.
- Hosted CI acceptance of run 47666542379: open. Hosted execution of ubuntu-26.04 + Python 3.11 is unverified.

## W04 fix

Recorded: 2026-12-06T18:44:45+0100
Worker: W04 fix
The accepting commit is on local branch `integration` in `/home/tim/gigglebyte/sentinel-stream-wt/integration`. Nothing was committed on the primary checkout. Nothing was pushed. No pull request was opened. No force-push. GitHub Actions was not re-triggered. W05 was not dispatched. W01, W02, W03, and W07 were not re-marked. Worktrees were left in place. `src/inference/api.py`, `src/ingestion/publish.py`, processing code, migrations, and requirements were not edited. The primary checkout stayed on `main`.

Evidence matched to git: `coordination/evidence/W04/FIX.json`.

### Guard

`test_inference_api_is_unchanged` runs `git diff --exit-code 5b97c8fb06cd4a78e66408d7c036a0fd72935783..09e9b1101e177db116094bde1992aea5e7f5b7c9 -- src/inference/api.py`. The check follows W04 candidate `09e9b1101e177db116094bde1992aea5e7f5b7c9` against product base `5b97c8fb06cd4a78e66408d7c036a0fd72935783`. A change to `src/inference/api.py` in that candidate still fails the test. The accepted W01 readiness edit on the integrated tree is outside the range. The test is collected and executed. It does not pin a copy of the W01 file.

### Integration ref

| Field | Value |
| --- | --- |
| Branch | `integration` (existing local branch; no upstream) |
| Worktree | `/home/tim/gigglebyte/sentinel-stream-wt/integration` |
| Integrated SHA | `85783553da3d228d2cb98498974180b661368a1a` |
| Parent | `3f6d035e3e45235e95a17064b62b3ffce6e34edb` |
| Contains prior merge | yes |
| Contains candidate | yes |
| Paths in the fix commit | `tests/test_durable.py` |
| W01 acceptance | unchanged at `b198b5dabe3562adf5b460d04c63253343062d2a` |
| W02 acceptance | unchanged at `8d2835dadc3a96109f0919303df5465343178d35` |
| W03 acceptance | unchanged at `ab8183d92840021e2747c6ca369d786887661bb3` |
| W07 acceptance | unchanged at `dd865b6564038cd08975e9a33361d5bc5300e445`. Hosted CI acceptance stays open. |
| W05 | eligible. Not marked. Not dispatched. No packet was written. |
| Primary checkout | stayed on `main` at `5b97c8fb06cd4a78e66408d7c036a0fd72935783` |
| `origin/main` | `5b97c8fb06cd4a78e66408d7c036a0fd72935783` (this pass did not fetch and did not push) |
| Pushed | no |

### Checks

Recorded on `85783553da3d228d2cb98498974180b661368a1a` in the integration worktree, using `/home/tim/gigglebyte/sentinel-stream/venv`. `make docker-up` was not run. `scripts/capture_live.py` was not executed. Isolated Compose project `w04-fix-durable` published only `127.0.0.1:16379` and `127.0.0.1:15432`. Host ports 6379, 8000, 3000, and 8443 were not published. Containers, volumes, and the project network were removed afterward.

| Command | Exit | Result |
| --- | --- | --- |
| `TORCH_DEVICE=cpu PYTHONPATH=. W04_REDIS_PORT=16379 W04_DATABASE_URL=postgresql://sentinel@127.0.0.1:15432/sentinel_durable /home/tim/gigglebyte/sentinel-stream/venv/bin/pytest tests/test_durable.py -q --tb=line` | 0 | 23 passed in 2.47s. |
| `TORCH_DEVICE=cpu PYTHONPATH=. /home/tim/gigglebyte/sentinel-stream/venv/bin/pytest tests/test_api.py tests/test_readiness.py tests/test_ingestion.py tests/test_dataset.py tests/test_feature_engineering.py tests/test_tgn.py tests/test_evaluation.py -q --tb=line` | 0 | 58 passed, 2 warnings in 2.46s. Companion rerun of already-accepted suites. This pass did not re-mark W01, W02, W03, or W07. |

### Work item state

#### W04

- State: **accepted** for durable-fixture scope only.
- Candidate SHA: `09e9b1101e177db116094bde1992aea5e7f5b7c9`
- Integrated SHA: `85783553da3d228d2cb98498974180b661368a1a`
- Parent SHA: `3f6d035e3e45235e95a17064b62b3ffce6e34edb`
- Durable pytest exit code: 0
- Companion pytest exit code: 0
- Retention duration: **unagreed**.
- RPO: **unagreed**.
- RTO: **unagreed**.
- Capacity-loss gate: **open**. Declared capacity stays unknown.
- Scorecard rows: **open** and unmeasured. No row was closed.
- W05: eligible. Not marked. Not dispatched. No packet was written.
- Release quality gate: not claimed.
- Evidence: `coordination/evidence/W04/FIX.json`

#### W01 (unchanged acceptance)

- State: **accepted** for readiness and demo-compatibility only.
- Integrated SHA: `b198b5dabe3562adf5b460d04c63253343062d2a`
- That SHA remains an ancestor of the current integration HEAD.

#### W02 (unchanged acceptance)

- State: **accepted** for fixture qualification only.
- Integrated SHA: `8d2835dadc3a96109f0919303df5465343178d35`
- That SHA remains an ancestor of the current integration HEAD.
- Quality gate: **open**. Recall, precision, and false-positive rows stay open and unmeasured.

#### W03 (unchanged acceptance)

- State: **accepted** for passive-ingestion fixture scope only.
- Integrated SHA: `ab8183d92840021e2747c6ca369d786887661bb3`
- That SHA remains an ancestor of the current integration HEAD.

#### W07 (unchanged acceptance)

- State: **accepted** for local deploy/CI scope only.
- Integrated SHA: `dd865b6564038cd08975e9a33361d5bc5300e445`
- That SHA remains an ancestor of the current integration HEAD.
- Hosted CI acceptance: **open**. ubuntu-26.04 + Python 3.11 hosted execution is unverified and blocks hosted CI acceptance of run 47666542379.

### Scorecard rows still open

- Recall: open, unmeasured.
- Precision: open, unmeasured.
- Latency: open, unmeasured.
- Availability: open, unmeasured.
- W02 rows (recall >= 95%, precision >= 90%, false positives <= 1%): still open, unmeasured.
- Retention duration: unagreed.
- RPO: unagreed.
- RTO: unagreed.
- Capacity-loss gate: open. Declared capacity is unknown.
- Hosted CI acceptance of run 47666542379: open. Hosted execution of ubuntu-26.04 + Python 3.11 is unverified.


## W05 integration

Recorded: 2026-12-06T19:31:58+0100
Worker: W05 integration
The accepting commit is on local branch `integration` in `/home/tim/gigglebyte/sentinel-stream-wt/integration`. Nothing was committed on the primary checkout. Nothing was pushed. No pull request was opened. No force-push. GitHub Actions was not re-triggered. W06 was not dispatched. W01, W02, W03, W04, and W07 were not re-marked. Worktrees were left in place. The `w05-analyst-api` branch was not reset. The primary checkout stayed on `main`.

Evidence: `coordination/evidence/W05/INTEGRATION.json`. Review: `coordination/evidence/W05/FIX_REVIEW.json`.

### Fast-forward

Integration HEAD was `85783553da3d228d2cb98498974180b661368a1a`. `w05-analyst-api` at `34058d97d0703f8f51a086f2d574129bc94990ab` is a fast-forward descendant. Parent of that commit is `dafc53a90d7c55a5a952784860c1824d84b2fcbd`, whose parent is the previous integration tip. `git merge --ff-only` moved local branch `integration` to `34058d97d0703f8f51a086f2d574129bc94990ab`. The worktree was not locked. No merge commit was created.

### Path check

`git diff --name-only 85783553da3d228d2cb98498974180b661368a1a..34058d97d0703f8f51a086f2d574129bc94990ab` stays inside the W05 lease plus the two reviewed test files `tests/test_analyst.py` and `tests/test_durable.py`. `migrations/0001_durable_results.sql`, `src/processing`, `src/ingestion`, `src/ml`, compose, requirements, and dashboard are unchanged.

### Integration ref

| Field | Value |
| --- | --- |
| Branch | `integration` (existing local branch; no upstream) |
| Worktree | `/home/tim/gigglebyte/sentinel-stream-wt/integration` |
| Integrated SHA | `34058d97d0703f8f51a086f2d574129bc94990ab` |
| How | fast-forward |
| Parent | `dafc53a90d7c55a5a952784860c1824d84b2fcbd` |
| Previous integration tip | `85783553da3d228d2cb98498974180b661368a1a` |
| Contains candidate | yes |
| W01 acceptance | unchanged at `b198b5dabe3562adf5b460d04c63253343062d2a` |
| W02 acceptance | unchanged at `8d2835dadc3a96109f0919303df5465343178d35` |
| W03 acceptance | unchanged at `ab8183d92840021e2747c6ca369d786887661bb3` |
| W04 acceptance | unchanged at `85783553da3d228d2cb98498974180b661368a1a`. Retention, RPO, RTO, and the capacity-loss gate stay open. |
| W07 acceptance | unchanged at `dd865b6564038cd08975e9a33361d5bc5300e445`. Hosted CI acceptance stays open. |
| W06 | eligible for the coordinator to dispatch. Not marked. Not dispatched. |
| Primary checkout | stayed on `main` at `5b97c8fb06cd4a78e66408d7c036a0fd72935783` |
| `origin/main` | `5b97c8fb06cd4a78e66408d7c036a0fd72935783` (this pass did not fetch and did not push) |
| Pushed | no |

### Checks

Recorded on `34058d97d0703f8f51a086f2d574129bc94990ab` in the integration worktree, using `/home/tim/gigglebyte/sentinel-stream/venv`. `PYTHONPATH=.` and `TORCH_DEVICE=cpu`. `make docker-up` was not run. `scripts/capture_live.py` was not executed. Isolated Compose project `w05-integration` published only `127.0.0.1:16379` and `127.0.0.1:15432`. Host ports 6379, 8000, 3000, and 8443 were not published. Containers, volumes, and the project network were removed afterward.

| Command | Exit | Result |
| --- | --- | --- |
| `pytest tests/test_analyst.py tests/test_api.py tests/test_readiness.py -q --tb=line` | 0 | 17 passed, 2 warnings in 2.53s. |
| `W04_REDIS_PORT=16379 W04_DATABASE_URL=postgresql://sentinel@127.0.0.1:15432/sentinel_durable pytest tests/test_durable.py -q --tb=line` | 0 | 23 passed in 2.58s. |
| `pytest tests/test_ingestion.py tests/test_dataset.py tests/test_feature_engineering.py tests/test_tgn.py tests/test_evaluation.py -q --tb=line` | 0 | 48 passed, 1 warning in 1.96s. |

### Work item state

#### W05

- State: **accepted** for analyst-API fixture scope only.
- Candidate SHA: `34058d97d0703f8f51a086f2d574129bc94990ab`
- Integrated SHA: `34058d97d0703f8f51a086f2d574129bc94990ab`
- Parent SHA: `dafc53a90d7c55a5a952784860c1824d84b2fcbd`
- Analyst/API/readiness pytest exit code: 0
- Durable pytest exit code: 0
- Ingestion and model companion pytest exit code: 0
- Severity-as-release-scale: **open**. Scale status remains `not_a_release_scale`.
- Retention duration: **unagreed**.
- RPO: **unagreed**.
- RTO: **unagreed**.
- Scorecard rows: **open** and unmeasured. No row was closed.
- Hosted CI acceptance: **open**.
- W06: eligible for the coordinator to dispatch. Not marked. Not dispatched.
- Release quality gate: not claimed.
- Evidence: `coordination/evidence/W05/INTEGRATION.json`

#### W01 (unchanged acceptance)

- State: **accepted** for readiness and demo-compatibility only.
- Integrated SHA: `b198b5dabe3562adf5b460d04c63253343062d2a`
- That SHA remains an ancestor of the current integration HEAD.

#### W02 (unchanged acceptance)

- State: **accepted** for fixture qualification only.
- Integrated SHA: `8d2835dadc3a96109f0919303df5465343178d35`
- That SHA remains an ancestor of the current integration HEAD.
- Quality gate: **open**. Recall, precision, and false-positive rows stay open and unmeasured.

#### W03 (unchanged acceptance)

- State: **accepted** for passive-ingestion fixture scope only.
- Integrated SHA: `ab8183d92840021e2747c6ca369d786887661bb3`
- That SHA remains an ancestor of the current integration HEAD.

#### W04 (unchanged acceptance)

- State: **accepted** for durable-fixture scope only.
- Integrated SHA: `85783553da3d228d2cb98498974180b661368a1a`
- That SHA remains an ancestor of the current integration HEAD.
- Retention duration, RPO, RTO, and the capacity-loss gate stay open.

#### W07 (unchanged acceptance)

- State: **accepted** for local deploy/CI scope only.
- Integrated SHA: `dd865b6564038cd08975e9a33361d5bc5300e445`
- That SHA remains an ancestor of the current integration HEAD.
- Hosted CI acceptance: **open**. ubuntu-26.04 + Python 3.11 hosted execution is unverified and blocks hosted CI acceptance of run 47666542379.

### Scorecard rows still open

- Recall: open, unmeasured.
- Precision: open, unmeasured.
- Latency: open, unmeasured.
- Availability: open, unmeasured.
- W02 rows (recall >= 95%, precision >= 90%, false positives <= 1%): still open, unmeasured.
- Severity-as-release-scale: open. Scale status remains `not_a_release_scale`.
- Retention duration: unagreed.
- RPO: unagreed.
- RTO: unagreed.
- Capacity-loss gate: open. Declared capacity is unknown.
- Hosted CI acceptance of run 47666542379: open. Hosted execution of ubuntu-26.04 + Python 3.11 is unverified.

## W06 integration

Recorded: 2026-12-06T20:05:41+0100
Worker: W06 integration
The accepting commit is on local branch `integration` in `/home/tim/gigglebyte/sentinel-stream-wt/integration`. Nothing was committed on the primary checkout. Nothing was pushed. No pull request was opened. No force-push. GitHub Actions was not re-triggered. W08 was not dispatched. W01, W02, W03, W04, W05, and W07 were not re-marked. Worktrees were left in place. The `w06-dashboard-siem` branch was not reset. The primary checkout stayed on `main`.

Evidence: `coordination/evidence/W06/INTEGRATION.json`. Review: `coordination/evidence/W06/FIX_REVIEW.json`.

### Fast-forward

Integration HEAD was `34058d97d0703f8f51a086f2d574129bc94990ab`. `w06-dashboard-siem` at `5beb0d51e8f0dcfbf49cb274d8230545eb53e2f7` is a fast-forward descendant. Parent of that commit is `d4140a478c3dee91ecf240049758129307f61dcf`. `git merge --ff-only` moved local branch `integration` to `5beb0d51e8f0dcfbf49cb274d8230545eb53e2f7`. The worktree was not locked. No merge commit was created.

### Path check

`git diff --name-only 34058d97d0703f8f51a086f2d574129bc94990ab..5beb0d51e8f0dcfbf49cb274d8230545eb53e2f7` stays inside `dashboard/src/`, `src/export/`, `tests/fixtures/siem/`, `src/inference/api.py`, `tests/test_siem_export.py`, and `tests/test_analyst.py`. `dashboard/public/` is unchanged. `dashboard/package-lock.json` is not in the diff. The parent-to-candidate diff is only `tests/test_analyst.py`. `src/processing`, `src/ingestion`, `src/ml`, `src/analyst`, migrations, `dashboard/Dockerfile`, `dashboard/nginx.conf`, compose, deploy, `.github`, and requirements are unchanged.

### Integration ref

| Field | Value |
| --- | --- |
| Branch | `integration` (existing local branch; no upstream) |
| Worktree | `/home/tim/gigglebyte/sentinel-stream-wt/integration` |
| Integrated SHA | `5beb0d51e8f0dcfbf49cb274d8230545eb53e2f7` |
| How | fast-forward |
| Parent | `d4140a478c3dee91ecf240049758129307f61dcf` |
| Previous integration tip | `34058d97d0703f8f51a086f2d574129bc94990ab` |
| Contains candidate | yes |
| W01 acceptance | unchanged at `b198b5dabe3562adf5b460d04c63253343062d2a` |
| W02 acceptance | unchanged at `8d2835dadc3a96109f0919303df5465343178d35` |
| W03 acceptance | unchanged at `ab8183d92840021e2747c6ca369d786887661bb3` |
| W04 acceptance | unchanged at `85783553da3d228d2cb98498974180b661368a1a`. Retention, RPO, RTO, and the capacity-loss gate stay open. |
| W05 acceptance | unchanged at `34058d97d0703f8f51a086f2d574129bc94990ab` |
| W07 acceptance | unchanged at `dd865b6564038cd08975e9a33361d5bc5300e445`. Hosted CI acceptance stays open. |
| W08 | eligible for the coordinator. Not marked. Not dispatched. |
| Primary checkout | stayed on `main` at `5b97c8fb06cd4a78e66408d7c036a0fd72935783` |
| `origin/main` | `5b97c8fb06cd4a78e66408d7c036a0fd72935783` (this pass did not fetch and did not push) |
| Pushed | no |

### Checks

Recorded on `5beb0d51e8f0dcfbf49cb274d8230545eb53e2f7` in the integration worktree, using `/home/tim/gigglebyte/sentinel-stream/venv`. `PYTHONPATH=.` and `TORCH_DEVICE=cpu`. `make docker-up` was not run. `scripts/capture_live.py` was not executed. A dashboard server was not started. Isolated Compose project `w06-integration` published only `127.0.0.1:16379` and `127.0.0.1:15432`. Host ports 6379, 8000, 3000, and 8443 were not published. Containers, volumes, and the project network were removed afterward. `npm run build` exited 0 and did not change tracked files. `dashboard/package-lock.json` was not committed.

| Command | Exit | Result |
| --- | --- | --- |
| `pytest tests/test_siem_export.py tests/test_analyst.py tests/test_api.py tests/test_readiness.py -q --tb=line` | 0 | 22 passed, 2 warnings in 2.67s. |
| `pytest tests/test_ingestion.py tests/test_dataset.py tests/test_feature_engineering.py tests/test_tgn.py tests/test_evaluation.py -q --tb=line` | 0 | 48 passed, 1 warning in 2.05s. |
| `W04_REDIS_PORT=16379 W04_DATABASE_URL=postgresql://sentinel@127.0.0.1:15432/sentinel_durable pytest tests/test_durable.py -q --tb=line` | 0 | 23 passed in 2.78s. |
| `CI=true npm run build` | 0 | Compiled successfully. Tracked files unchanged. |

### Work item state

#### W06

- State: **accepted** for dashboard and SIEM-fixture scope only.
- Candidate SHA: `5beb0d51e8f0dcfbf49cb274d8230545eb53e2f7`
- Integrated SHA: `5beb0d51e8f0dcfbf49cb274d8230545eb53e2f7`
- Parent SHA: `d4140a478c3dee91ecf240049758129307f61dcf`
- SIEM/analyst/API/readiness pytest exit code: 0
- Ingestion and model companion pytest exit code: 0
- Durable pytest exit code: 0
- Severity-as-release-scale: **open**. Scale status remains `not_a_release_scale`.
- Retention duration: **unagreed**.
- RPO: **unagreed**.
- RTO: **unagreed**.
- Scorecard rows: **open** and unmeasured. No row was closed.
- Hosted CI acceptance: **open**. Ubuntu 26.04 and Python 3.11 hosted execution is still unverified.
- W08: eligible for the coordinator. Not marked. Not dispatched.
- Release quality gate: not claimed.
- Evidence: `coordination/evidence/W06/INTEGRATION.json`

#### W01 (unchanged acceptance)

- State: **accepted** for readiness and demo-compatibility only.
- Integrated SHA: `b198b5dabe3562adf5b460d04c63253343062d2a`
- That SHA remains an ancestor of the current integration HEAD.

#### W02 (unchanged acceptance)

- State: **accepted** for fixture qualification only.
- Integrated SHA: `8d2835dadc3a96109f0919303df5465343178d35`
- That SHA remains an ancestor of the current integration HEAD.
- Quality gate: **open**. Recall, precision, and false-positive rows stay open and unmeasured.

#### W03 (unchanged acceptance)

- State: **accepted** for passive-ingestion fixture scope only.
- Integrated SHA: `ab8183d92840021e2747c6ca369d786887661bb3`
- That SHA remains an ancestor of the current integration HEAD.

#### W04 (unchanged acceptance)

- State: **accepted** for durable-fixture scope only.
- Integrated SHA: `85783553da3d228d2cb98498974180b661368a1a`
- That SHA remains an ancestor of the current integration HEAD.
- Retention duration, RPO, RTO, and the capacity-loss gate stay open.

#### W05 (unchanged acceptance)

- State: **accepted** for analyst-API fixture scope only.
- Integrated SHA: `34058d97d0703f8f51a086f2d574129bc94990ab`
- That SHA remains an ancestor of the current integration HEAD.
- Severity-as-release-scale stays open.

#### W07 (unchanged acceptance)

- State: **accepted** for local deploy/CI scope only.
- Integrated SHA: `dd865b6564038cd08975e9a33361d5bc5300e445`
- That SHA remains an ancestor of the current integration HEAD.
- Hosted CI acceptance: **open**. ubuntu-26.04 + Python 3.11 hosted execution is unverified and blocks hosted CI acceptance of run 47666542379.

### Scorecard rows still open

- Recall: open, unmeasured.
- Precision: open, unmeasured.
- Latency: open, unmeasured.
- Availability: open, unmeasured.
- W02 rows (recall >= 95%, precision >= 90%, false positives <= 1%): still open, unmeasured.
- Severity-as-release-scale: open. Scale status remains `not_a_release_scale`.
- Retention duration: unagreed.
- RPO: unagreed.
- RTO: unagreed.
- Capacity-loss gate: open. Declared capacity is unknown.
- Hosted CI acceptance of run 47666542379: open. Hosted execution of ubuntu-26.04 + Python 3.11 is unverified.

## W08 integration

Recorded: 2026-12-06T20:36:49+0100
Worker: W08 integration
The accepting commit is on local branch `integration` in `/home/tim/gigglebyte/sentinel-stream-wt/integration`. Nothing was committed on the primary checkout. Nothing was pushed. No pull request was opened. No force-push. GitHub Actions was not re-triggered. W09 was not dispatched. W01 through W07 were not re-marked. Worktrees were left in place. The `w08-release-candidate` branch was not reset. The primary checkout stayed on `main`.

Evidence: `coordination/evidence/W08/INTEGRATION.json`. Review: `coordination/evidence/W08/REVIEW.json`. The reviewer approved `141253a481b09b12025499ff2ff98fef8489e2e2` and did not integrate.

### Fast-forward

Integration HEAD was `5beb0d51e8f0dcfbf49cb274d8230545eb53e2f7`. `w08-release-candidate` at `141253a481b09b12025499ff2ff98fef8489e2e2` is a fast-forward descendant. Parent of that commit is `5beb0d51e8f0dcfbf49cb274d8230545eb53e2f7`. `git merge --ff-only` moved local branch `integration` to `141253a481b09b12025499ff2ff98fef8489e2e2`. The worktree was not locked. No merge commit was created.

### Path check

`git diff --name-only 5beb0d51e8f0dcfbf49cb274d8230545eb53e2f7..141253a481b09b12025499ff2ff98fef8489e2e2` stays inside `src/pipeline/`, `tests/test_release_slice.py`, `tests/fixtures/release/`, and `docs/release/`. `src/ingestion` and `src/processing` are unchanged.

### Integration ref

| Field | Value |
| --- | --- |
| Branch | `integration` (existing local branch; no upstream) |
| Worktree | `/home/tim/gigglebyte/sentinel-stream-wt/integration` |
| Integrated SHA | `141253a481b09b12025499ff2ff98fef8489e2e2` |
| How | fast-forward |
| Parent | `5beb0d51e8f0dcfbf49cb274d8230545eb53e2f7` |
| Previous integration tip | `5beb0d51e8f0dcfbf49cb274d8230545eb53e2f7` |
| Contains candidate | yes |
| W01 acceptance | unchanged at `b198b5dabe3562adf5b460d04c63253343062d2a` |
| W02 acceptance | unchanged at `8d2835dadc3a96109f0919303df5465343178d35` |
| W03 acceptance | unchanged at `ab8183d92840021e2747c6ca369d786887661bb3` |
| W04 acceptance | unchanged at `85783553da3d228d2cb98498974180b661368a1a`. Retention, RPO, RTO, and the capacity-loss gate stay open. |
| W05 acceptance | unchanged at `34058d97d0703f8f51a086f2d574129bc94990ab` |
| W06 acceptance | unchanged at `5beb0d51e8f0dcfbf49cb274d8230545eb53e2f7` |
| W07 acceptance | unchanged at `dd865b6564038cd08975e9a33361d5bc5300e445`. Hosted CI acceptance stays open. |
| W09 | not eligible because pilot authorization is missing. Not marked. Not dispatched. |
| Primary checkout | stayed on `main` at `5b97c8fb06cd4a78e66408d7c036a0fd72935783` |
| `origin/main` | `5b97c8fb06cd4a78e66408d7c036a0fd72935783` (this pass did not fetch and did not push) |
| Pushed | no |

### Checks

Recorded on `141253a481b09b12025499ff2ff98fef8489e2e2` in the integration worktree, using `/home/tim/gigglebyte/sentinel-stream/venv`. `PYTHONPATH=.` and `TORCH_DEVICE=cpu`. `make docker-up` was not run. `scripts/capture_live.py` was not executed. Isolated Compose project `w08-integration` published only `127.0.0.1:16379` and `127.0.0.1:15432`. Host ports 6379, 8000, 3000, and 8443 were not published. Containers, volumes, and the project network were removed afterward.

| Command | Exit | Result |
| --- | --- | --- |
| `pytest tests/test_release_slice.py -q --tb=line` | 0 | 6 passed, 1 warning in 2.56s. |
| `pytest tests/test_api.py tests/test_readiness.py tests/test_ingestion.py tests/test_durable.py tests/test_siem_export.py -q --tb=line` | 0 | 61 passed, 2 warnings in 5.14s. |

### Work item state

#### W08

- State: **accepted** for the local ingest-to-alert fixture slice only.
- Candidate SHA: `141253a481b09b12025499ff2ff98fef8489e2e2`
- Integrated SHA: `141253a481b09b12025499ff2ff98fef8489e2e2`
- Parent SHA: `5beb0d51e8f0dcfbf49cb274d8230545eb53e2f7`
- Release-slice pytest exit code: 0
- Regression pytest exit code: 0
- Scorecard rows: **open** and unmeasured. No row was closed.
- Recall, precision, false positives, p95 latency, unexplained loss, availability: **open**, unmeasured.
- Agreed RPO/RTO: **unagreed**.
- Retention duration: **unagreed**.
- Hosted CI ubuntu-26.04 + Python 3.11: **open**. Hosted execution is unverified and blocks hosted CI acceptance of run 47666542379.
- Pilot authorization: **missing**.
- Production promotion: **not authorized**.
- W09: not eligible because pilot authorization is missing. Not marked. Not dispatched.
- Release quality gate: not claimed.
- Evidence: `coordination/evidence/W08/INTEGRATION.json`

#### W01 (unchanged acceptance)

- State: **accepted** for readiness and demo-compatibility only.
- Integrated SHA: `b198b5dabe3562adf5b460d04c63253343062d2a`
- That SHA remains an ancestor of the current integration HEAD.

#### W02 (unchanged acceptance)

- State: **accepted** for fixture qualification only.
- Integrated SHA: `8d2835dadc3a96109f0919303df5465343178d35`
- That SHA remains an ancestor of the current integration HEAD.
- Quality gate: **open**. Recall, precision, and false-positive rows stay open and unmeasured.

#### W03 (unchanged acceptance)

- State: **accepted** for passive-ingestion fixture scope only.
- Integrated SHA: `ab8183d92840021e2747c6ca369d786887661bb3`
- That SHA remains an ancestor of the current integration HEAD.

#### W04 (unchanged acceptance)

- State: **accepted** for durable-fixture scope only.
- Integrated SHA: `85783553da3d228d2cb98498974180b661368a1a`
- That SHA remains an ancestor of the current integration HEAD.
- Retention duration, RPO, RTO, and the capacity-loss gate stay open.

#### W05 (unchanged acceptance)

- State: **accepted** for analyst-API fixture scope only.
- Integrated SHA: `34058d97d0703f8f51a086f2d574129bc94990ab`
- That SHA remains an ancestor of the current integration HEAD.
- Severity-as-release-scale stays open.

#### W06 (unchanged acceptance)

- State: **accepted** for dashboard and SIEM-fixture scope only.
- Integrated SHA: `5beb0d51e8f0dcfbf49cb274d8230545eb53e2f7`
- That SHA remains an ancestor of the current integration HEAD.

#### W07 (unchanged acceptance)

- State: **accepted** for local deploy/CI scope only.
- Integrated SHA: `dd865b6564038cd08975e9a33361d5bc5300e445`
- That SHA remains an ancestor of the current integration HEAD.
- Hosted CI acceptance: **open**. ubuntu-26.04 + Python 3.11 hosted execution is unverified and blocks hosted CI acceptance of run 47666542379.

### Scorecard rows still open

- Recall: open, unmeasured.
- Precision: open, unmeasured.
- False positives: open, unmeasured.
- p95 latency: open, unmeasured.
- Unexplained loss: open, unmeasured.
- Availability: open, unmeasured.
- W02 rows (recall >= 95%, precision >= 90%, false positives <= 1%): still open, unmeasured.
- Severity-as-release-scale: open. Scale status remains `not_a_release_scale`.
- Retention duration: unagreed.
- RPO: unagreed.
- RTO: unagreed.
- Capacity-loss gate: open. Declared capacity is unknown.
- Hosted CI acceptance of run 47666542379: open. Hosted execution of ubuntu-26.04 + Python 3.11 is unverified.
- Pilot authorization: missing.
- Production promotion: not authorized.

### Development-fold campaign (2026-12-12, uncommitted note)

- Draft PR: https://github.com/RealTimElito/sentinel-stream/pull/8 at `0eafd7669800dedc9628eecb635ddb90621607ac`. Not merged.
- Hosted CI https://github.com/RealTimElito/sentinel-stream/actions/runs/49027889268 passed (lint and tests) after a black-only fix. The earlier run https://github.com/RealTimElito/sentinel-stream/actions/runs/49027671397 failed on black.
- Friday holdout was not scored. Validation file SHA-256 remains `0d4ce12f8de1bfca4dd403c3b7c0f8386f5dd39ecd1121a546d3de6fba194a0d`.
- Development population prevalence measured at 0.14047 on 1,911,322 rows. No model is reproducible by the live feature extractor. Scorecard gates remain open.
- Drafts 2–7 were left open. TGN was not retrained.
