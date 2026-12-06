# Sentinel-Stream coordination ledger

Updated: 2026-12-06T16:02:54+0100
Worker: W00 baseline (inspection only)
Repository: https://github.com/RealTimElito/sentinel-stream
Workspace: `/home/tim/gigglebyte/sentinel-stream` (worktree `/mnt/8TB1/tim/gigglebyte/sentinel-stream`)

This ledger was not committed. Product source was not edited.

## Baseline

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
