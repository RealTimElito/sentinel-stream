#!/usr/bin/env bash
# Dependency, release, and image checks.
# Does not start compose services and does not publish host ports.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
project="sentinel-w07-localcheck"

python3 - <<'PY'
import re
import sys
from pathlib import Path

root = Path(".").resolve()
errors = []

def read(rel):
    path = root / rel
    if not path.is_file():
        errors.append(f"missing {rel}")
        return ""
    return path.read_text()

workflow = read(".github/workflows/ci.yml")
demo = read("docker-compose.yml")
prod = read("deploy/docker-compose.prod.yml")
ci_reqs = read("requirements-ci.txt")
reqs = read("requirements.txt")
env_example = read("deploy/prod.env.example")
nginx = read("deploy/nginx-tls.conf")
ci_doc = read("deploy/CI.md")

if workflow.count("runs-on: ubuntu-26.04") < 2:
    errors.append("workflow must pin ubuntu-26.04 on the test and lint jobs")
if workflow.count("python-version: '3.11'") < 2:
    errors.append("workflow must pin Python 3.11 on the test and lint jobs")
if re.search(r"(?m)^\s*runs-on:\s*ubuntu-latest\s*$", workflow):
    errors.append("workflow still runs on ubuntu-latest")
if "python-version: '3.9'" in workflow or 'python-version: "3.9"' in workflow:
    errors.append("workflow still requests Python 3.9")
for needle in (
    "47666542379",
    "48890566412",
    "b25850ac623b02145dca4d7738222becc467477d",
    "https://download.pytorch.org/whl/cpu",
    "pip install -r requirements-ci.txt",
    "pip install torch-geometric",
):
    if needle not in workflow:
        errors.append(f"workflow missing {needle}")
if "not hosted-green" in workflow:
    errors.append("workflow still calls the runner pair unverified")
if not re.search(r"(?m)^  test:\s*$", workflow):
    errors.append("test job missing")
if not re.search(r"(?m)^  lint:\s*$", workflow):
    errors.append("lint job missing")
if "47666542379" not in ci_doc or "48890566412" not in ci_doc:
    errors.append("deploy/CI.md must record runs 47666542379 and 48890566412")
if "b25850ac623b02145dca4d7738222becc467477d" not in ci_doc:
    errors.append("deploy/CI.md must record hosted run 48890566412 on b25850ac")
if "not hosted-green" in ci_doc:
    errors.append("deploy/CI.md still calls the runner pair unverified")

cpu_block = (
    "pip install torch --index-url https://download.pytorch.org/whl/cpu\n"
    "        pip install torch-geometric\n"
    "        pip install -r requirements-ci.txt"
)
if cpu_block not in workflow:
    errors.append("CPU torch install path changed")

req_line = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9_.-]*(\[[A-Za-z0-9_,.-]+\])?\s*"
    r"([<>=!~]=?[A-Za-z0-9*._+-]+(\s*,\s*[<>=!~]=?[A-Za-z0-9*._+-]+)*)?$"
)
for label, text in (("requirements-ci.txt", ci_reqs), ("requirements.txt", reqs)):
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if not req_line.match(line):
            errors.append(f"unparsed requirement in {label}: {line}")
if "torch>=" not in reqs:
    errors.append("requirements.txt no longer declares torch")
if re.search(r"download\.pytorch\.org|cu1\d\d|nvidia", ci_reqs, re.I):
    errors.append("requirements-ci.txt must stay free of a CUDA torch index")

for name in ("redis:", "inference-api:", "dashboard:"):
    if name not in demo:
        errors.append(f"demo compose lost service {name}")
for mapping in ('"6379:6379"', '"8000:8000"', '"3000:3000"'):
    if mapping not in demo:
        errors.append(f"demo compose lost local port mapping {mapping}")

for mapping in ("6379:6379", "8000:8000", "3000:3000"):
    if mapping in prod:
        errors.append(f"production compose publishes {mapping}")
for needle in (
    "sentinel-private:",
    "internal: true",
    'user: "999:999"',
    'user: "10001:10001"',
    'user: "101:101"',
    "NET_RAW",
    "cap_drop:",
    "no-new-privileges:true",
    "redis-data:",
    "postgres-data:",
    "model-store:",
    "REDIS_PASSWORD:",
    "POSTGRES_PASSWORD:",
    "SENTINEL_API_TOKEN:",
    "SENTINEL_TLS_CERT_FILE:",
    "profiles: [\"capture\"]",
    "nginx-tls.conf",
):
    if needle not in prod:
        errors.append(f"production compose missing {needle}")
if "listen 8443 ssl;" not in nginx:
    errors.append("TLS ingress config missing")
for name in ("REDIS_PASSWORD=", "POSTGRES_PASSWORD=", "SENTINEL_API_TOKEN="):
    if name not in env_example:
        errors.append(f"prod.env.example missing {name}")

secret_value = re.compile(
    r"(?i)^(?!\s*#).*(password|secret|token)\s*[:=]\s*"
    r"(?!\$\{)(?!\s*$)['\"]?[A-Za-z0-9/+_-]{6,}"
)
for rel in (
    "deploy/docker-compose.prod.yml",
    "deploy/prod.env.example",
    "deploy/nginx-tls.conf",
    "deploy/CI.md",
    ".github/workflows/ci.yml",
    "docker-compose.yml",
):
    text = read(rel)
    if "BEGIN PRIVATE KEY" in text or "BEGIN CERTIFICATE" in text or "BEGIN OPENSSH PRIVATE KEY" in text:
        errors.append(f"{rel} contains key or certificate material")
    for raw in text.splitlines():
        if secret_value.match(raw):
            errors.append(f"{rel} has a secret-looking value: {raw.strip()[:80]}")

script = read("deploy/check_local.sh")
banned_start = "docker-" + "up"
if re.search(r"(?m)^(?!\s*#).*\bcompose\s+[^\n#]*\sup\b", script) or banned_start in script:
    errors.append("local check must not start compose services")

if errors:
    print("release/dependency check failed:", file=sys.stderr)
    for item in errors:
        print(f"  - {item}", file=sys.stderr)
    sys.exit(1)
print("dependency check: pass")
print("release check: pass")
PY

cleanup() {
  if command -v docker >/dev/null 2>&1; then
    docker compose -p "$project" -f "$root/docker-compose.yml" down --remove-orphans >/dev/null 2>&1 || true
    docker compose -p "$project" --profile capture -f "$root/deploy/docker-compose.prod.yml" --env-file "$root/deploy/prod.env.example" down --remove-orphans >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
  echo "SKIP image check: docker is unavailable"
  echo "LOCAL_CHECK=pass image=skip"
  exit 0
fi

docker compose -p "$project" -f docker-compose.yml config -q
rendered=$(mktemp)
docker compose -p "$project" --profile capture -f deploy/docker-compose.prod.yml --env-file deploy/prod.env.example config >"$rendered"
python3 - "$rendered" <<'PY'
import re
import sys
from pathlib import Path

text = Path(sys.argv[1]).read_text()
errors = []
for match in re.finditer(r"(?m)^\s*published:\s*\"?(\d+)\"?", text):
    port = int(match.group(1))
    if port in {6379, 8000, 3000}:
        errors.append(f"rendered production config publishes host port {port}")
for mapping in ("6379:6379", "8000:8000", "3000:3000"):
    if mapping in text:
        errors.append(f"rendered production config contains {mapping}")
if not re.search(r"(?m)^\s*published:\s*\"?8443\"?", text):
    errors.append("rendered production config does not publish TLS port 8443")
for service in ("redis:", "postgres:", "inference-api:", "dashboard:", "ingress:", "capture:"):
    if service not in text:
        errors.append(f"rendered production config missing {service}")
if "BEGIN PRIVATE KEY" in text or "BEGIN CERTIFICATE" in text:
    errors.append("rendered config contains certificate material")
if errors:
    print("image check failed:", file=sys.stderr)
    for item in errors:
        print(f"  - {item}", file=sys.stderr)
    sys.exit(1)
print("image check: pass")
PY
rm -f "$rendered"

left=$(docker ps -aq --filter "label=com.docker.compose.project=${project}" || true)
if [ -n "$left" ]; then
  echo "image check left containers for ${project}" >&2
  exit 1
fi

echo "LOCAL_CHECK=pass image=ok"
echo "did not publish host ports 6379, 8000, or 3000"
