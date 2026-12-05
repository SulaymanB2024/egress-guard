#!/bin/bash
# Heavy slot required. Docker must already be running in an authorized local
# disposable context. No sudo, no new VM or account, no Mac Chrome changes.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
if [[ $# -lt 1 ]]; then echo "Usage: $0 /path/to/frozen/chrome [--card] [--cost-study] [--rounds N]" >&2; exit 2; fi
BASE="$(cd "$1" && pwd)"; shift
[[ -r "$BASE/manifest.json" && -r "$BASE/rules/build.json" ]] || { echo "frozen ordinary companion required" >&2; exit 2; }
# Verify the daemon is a local Linux lab context. This runner intentionally
# does not start Docker/Colima or operate any existing container.
[[ "$(docker info --format '{{.OSType}}')" == linux ]] || { echo "local Linux Docker daemon required" >&2; exit 2; }
docker_endpoint="$(docker context inspect "$(docker context show)" --format '{{.Endpoints.docker.Host}}')"
[[ "$docker_endpoint" == unix://* && -z "${DOCKER_HOST:-}" ]] || { echo "local unix Docker context required" >&2; exit 2; }
disk_ok() { [[ "$(df -Pk "$ROOT" | awk 'NR==2{print $4}')" -ge 5242880 ]]; }
quiet() {
  if [[ "$(uname -s)" == Darwin ]]; then
    sysctl -n vm.loadavg | awk -v cores="$(sysctl -n hw.logicalcpu)" '{exit !($2<=cores/2)}'
  else
    awk -v cores="$(getconf _NPROCESSORS_ONLN)" '{exit !($1<=cores/2)}' /proc/loadavg
  fi
}
disk_ok || { echo "less than 5 GB available" >&2; exit 2; }
cost=0
for arg in "$@"; do [[ "$arg" != --cost-study ]] || cost=1; done
# Building the image is a separate, explicitly scheduled operation. Avoid
# quiet-gate contamination by failing rather than pulling/building here.
docker image inspect egress-guard-managed-lab:local >/dev/null || { echo "build lab image during assigned slot first" >&2; exit 2; }
if ((cost)) && ! quiet; then echo "host load is above half the cores; cost not run" >&2; exit 3; fi
name="eg-managed-lab-$$"
cleanup() { docker rm -f "$name" >/dev/null 2>&1 || true; }
trap cleanup EXIT INT TERM
# All browsing, the test CRX key, policies and temporary profiles remain
# inside this single networkless container; both host mounts are read-only.
docker run --rm --name "$name" --init --network none --cap-drop ALL --security-opt no-new-privileges \
  --shm-size 256m --tmpfs /etc/chromium/policies/managed:rw,nosuid,nodev \
  --mount "type=bind,source=$ROOT,target=/lab,readonly" --mount "type=bind,source=$BASE,target=/input/chrome,readonly" \
  -e "EG_WR_HOST_MONITOR=$cost" egress-guard-managed-lab:local \
  --managed-webrequest-lab --baseline /input/chrome "$@" &
pid=$!
while kill -0 "$pid" 2>/dev/null; do
  if ! disk_ok || { ((cost)) && ! quiet; }; then
    echo "ABORT: disk or host load gate failed; all cost results unqualified" >&2
    cleanup
    wait "$pid" || true
    exit 3
  fi
  sleep 1
done
wait "$pid"
