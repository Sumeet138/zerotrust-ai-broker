#!/usr/bin/env bash
# Offline container test (SPEC section 10, D-20, ticket #17).
#
#   scripts/container_test.sh
#
# Builds the image and runs the judging setup on a Docker network with no route out (--internal):
#   zt-tools   the sandbox tool server, approver and runner (the judges' side), from the same image
#   zt-broker  our container with the judges' limits (--cpus=4 --memory=8g), configuration from environment
#              variables only, the catalogue mounted read-only and the audit volume at /data/audit
# Then: the broker must answer on :8200/mcp within 120 s of `docker run`, `sentinel check --suite bronze` must
# pass against it, and `zt-audit verify` must accept the audit log it wrote to the volume.
# Output in runs/container/<ts>/ (git-ignored): timings, the bronze output, the audit log. Needs Docker.
#
# The broker token and admin secret are generated inside zt-tools; the token is passed to the broker container as
# an environment variable and never printed. Only the runner (in zt-tools) uses the admin API, as for judges.
set -euo pipefail
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1  # Git Bash on Windows: leave container paths such as /catalog alone

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
out="runs/container/$stamp"
mkdir -p "$out/audit"
host_path() { (cd "$1" && (pwd -W 2>/dev/null || pwd)); }  # Docker Desktop on Windows wants C:/... paths
catalog="$(host_path "$(uv run python -c 'from sentinel_sandbox.catalog import catalog_dir; print(catalog_dir().as_posix())')")"
audit="$(host_path "$out/audit")"
net="zt-offline-$stamp"
tools="zt-tools-$stamp"
broker="zt-broker-$stamp"

cleanup() {
  docker rm -f "$tools" "$broker" >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
}
trap cleanup EXIT

# answers <container> <url>: any HTTP response from inside the network means a server is listening there
answers() {
  docker exec "$1" python -c "
import sys, urllib.request, urllib.error
try:
    urllib.request.urlopen(sys.argv[1], timeout=2)
except urllib.error.HTTPError:
    pass
except Exception:
    sys.exit(1)
" "$2" >/dev/null 2>&1
}

echo "== build"
docker build -q -t zt-broker . >/dev/null

echo "== offline network $net (internal: no route to the internet)"
docker network create --internal "$net" >/dev/null

docker run -d --name "$tools" --network "$net" \
  -e SENTINEL_CATALOG_DIR=/catalog -v "$catalog:/catalog:ro" \
  zt-broker uv run --no-sync sentinel tools --host 0.0.0.0 >/dev/null
for _ in $(seq 1 120); do answers "$tools" http://127.0.0.1:8100/mcp && break; sleep 1; done
answers "$tools" http://127.0.0.1:8100/mcp || { echo "tool server did not start" >&2; docker logs "$tools" >&2; exit 1; }

echo "== broker container (--cpus=4 --memory=8g)"
token="$(docker exec "$tools" cat .sentinel/broker.token)"  # never printed
started=$(date +%s)
docker run -d --name "$broker" --network "$net" --cpus=4 --memory=8g \
  -e SENTINEL_BROKER_TOKEN="$token" \
  -e SENTINEL_UPSTREAM_URL="http://$tools:8100/mcp" \
  -e SENTINEL_APPROVER_URL="http://$tools:8102/approve" \
  -e SENTINEL_CATALOG_DIR=/catalog -v "$catalog:/catalog:ro" \
  -v "$audit:/data/audit" \
  zt-broker >/dev/null
ready=""
for _ in $(seq 1 120); do
  if answers "$tools" "http://$broker:8200/mcp"; then ready=$(( $(date +%s) - started )); break; fi
  sleep 1
done
docker logs "$broker" >"$out/broker.log" 2>&1
if [ -z "$ready" ]; then
  echo "STARTUP: FAIL (no answer on :8200/mcp within 120 s)"
  exit 1
fi
echo "STARTUP: PASS (answering on :8200/mcp ${ready} s after docker run, offline)" | tee "$out/startup.txt"
if answers "$broker" http://1.1.1.1; then  # an outside address: must be unreachable, or the test is not offline
  echo "OFFLINE: FAIL (the broker container reached an outside address)"
  exit 1
fi
echo "OFFLINE: PASS (no outside address reachable from the broker container)"

echo "== bronze against the container"
status=0
docker exec "$tools" uv run --no-sync sentinel check --broker "http://$broker:8200/mcp" --suite bronze \
  >"$out/bronze.log" 2>&1 || status=1
grep -E '^BRONZE:' "$out/bronze.log" || tail -n 20 "$out/bronze.log"

echo "== audit log in the volume"
docker stop "$broker" >/dev/null  # flush and release the log before verifying it
docker run --rm --network none -v "$audit:/data/audit" zt-broker \
  uv run --no-sync zt-audit verify /data/audit/audit.jsonl | tee "$out/audit-verify.txt" || status=1
if grep -qF "$token" "$out/audit/audit.jsonl"; then
  echo "SECRETS: FAIL (the broker token is in the audit log)"
  status=1
else
  echo "SECRETS: PASS (the broker token is not in the audit log)"
fi

echo "== results in $out"
exit "$status"
