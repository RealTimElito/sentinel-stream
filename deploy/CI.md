# CI and production profile

## Runner and Python

The GitHub Actions pair is **ubuntu-26.04** and **Python 3.11**, in both the `test` and `lint` jobs. `actions/setup-python` stays at `@v5`. The CPU torch install is unchanged:

```bash
pip install torch --index-url https://download.pytorch.org/whl/cpu
pip install torch-geometric
pip install -r requirements-ci.txt
```

Hosted run [47666542379](https://github.com/RealTimElito/sentinel-stream/actions/runs/47666542379) on `5b97c8fb06cd4a78e66408d7c036a0fd72935783` failed because `actions/setup-python@v5` could not find Python 3.9 on Ubuntu 26.04. Lint and test were skipped. `ubuntu-latest` had moved to that image. The `actions/python-versions` manifest, read locally on 2026-12-06, has stable linux/x64 Ubuntu 26.04 builds for Python 3.11.15 through 3.11.18 and no Python 3.9 build for 26.04. Python 3.9 on that manifest stops at Ubuntu 24.04. Python 3.11 is the minimum declared in `pyproject.toml`.

Hosted run [48890566412](https://github.com/RealTimElito/sentinel-stream/actions/runs/48890566412) on `b25850ac623b02145dca4d7738222becc467477d` selected ubuntu-26.04 and CPython 3.11.18. black and flake8 passed. Tests passed with one historical skip. That run does not cover a later commit. mypy stayed non-blocking on that run. The Codecov tokenless upload logged `Token required - not valid tokenless upload`. The test job still writes `coverage.xml` and uploads that file as a workflow artifact until a Codecov token exists.

The local conda file `environment.yml` uses Python 3.11. The demo image still defaults to root. The production profile sets uid 10001, which the image creates.

## Local checks

```bash
bash deploy/check_local.sh
```

`make check` runs the same script. It checks dependency files, the workflow pair, and `docker compose config` for the demo file and `deploy/docker-compose.prod.yml`. It uses compose project name `sentinel-w07-localcheck`. It does not run `make docker-up` or `docker compose up`, and it does not publish host ports 6379, 8000, or 3000. If Docker is unavailable, the image step is skipped and the script still exits 0 when the file checks pass.

## Production profile

`deploy/docker-compose.prod.yml` is separate from the demo compose file. Demo service names `redis`, `inference-api`, and `dashboard` stay in `docker-compose.yml`.

The production file:

- keeps Redis, PostgreSQL, the API, and the dashboard on an internal network with no host ports
- publishes only the TLS ingress (default `127.0.0.1:8443`) on a separate non-internal edge network, because an internal network does not deliver published ports
- injects `REDIS_PASSWORD`, `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB`, and `SENTINEL_API_TOKEN` from the environment
- reads TLS material from `deploy/tls/` (`tls.crt`, `tls.key`), which is gitignored
- runs Redis as uid 999, the inference API as uid 10001, and ingress as uid 101
- leaves the dashboard on the demo image, which still starts as root, and leaves the Postgres entrypoint starting as root before it drops to `postgres`
- injects `REDIS_PASSWORD` without passing it to `redis-server`, because the current clients have no AUTH argument
- gives the capture service `NET_RAW` only, with every other capability dropped, `no-new-privileges`, and a read-only root filesystem
- stores Redis, Postgres, and model files on named volumes

`deploy/prod.env.example` lists those names with empty secret values. Do not commit filled env files or certificates.

The API token is still not read by application code. The capture service is behind the `capture` profile, is not given host networking, and is not started by the local check.

## Production-profile worker

`inference-api` in `deploy/docker-compose.prod.yml` starts:

```bash
python -m uvicorn src.inference.api:app --host 0.0.0.0 --port 8000
```

`SENTINEL_PROFILE=production` is set on that service. Container port 8000 is not published on the host. Lifespan runs `InferenceService.process_redis_stream`, which calls `src.pipeline.worker.run_production_profile_worker`.

That worker uses the scored-path order: `InferenceService.predict`, then the PostgreSQL commit, then the Redis acknowledgement. A checkpoint whose readiness reason is `checkpoint_demo_only`, a manifest with `demo_only` true, or any checkpoint that is not production-ready is rejected before `predict`. `production_ready` is left unchanged and stays false for the fixture checkpoint. The fixture checkpoint is not relabeled as production.

The fixture profile is `run_scored_replay` in `src/pipeline/scored_path.py`. That is the only path that scores the demo checkpoint. The production command does not call it.

PostgreSQL is opened only after that gate allows a checkpoint. The fixture checkpoint never reaches the commit.

## Lint pins

The lint job installs `black==26.12.0` and `flake8==7.5.0`. Those are the versions verified locally. `command -v python3.11` was absent on that machine, so the pins were executed with Python 3.12.12, not the workflow interpreter. `mypy` stays unpinned in the workflow install and is enforced. `pyproject.toml` sets `python_version` to 3.11, which that command reads from the repository root.
