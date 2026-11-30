#!/usr/bin/env bash
# OWASP ZAP baseline scan of the hardened container (spec 12.1, J6): first the
# public pages, then the whole interface with an administrator session.
# Baseline = spider (links only, GET, forms neither processed nor posted) +
# passive rules, driven by an automation plan (scripts/zap_plan.py): nothing is
# submitted, which the script checks in the service log afterwards. Rules that
# do not apply are listed, with the reason, in tests/zap/rules.tsv.
# Usage: scripts/zap-baseline.sh IMAGE
set -euo pipefail

image="${1:?usage: $0 IMAGE}"
root="$(cd "$(dirname "$0")/.." && pwd)"
zap_image="ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c" # stable
work="$(mktemp -d)"
net="pw-zap-$$"
app="pw-zap-app-$$"
host="paperwoob.home.lan"
port="${PAPERWOOB_HOST_PORT:-18082}"

cleanup() {
  if [[ "${status:-1}" != 0 ]]; then docker logs "$app" 2>&1 | tail -40 >&2 || true; fi
  docker rm -f "$app" >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
  docker run --rm --user 0 --entrypoint /opt/venv/bin/python -v "$work:/w" "$image" \
    -c "import shutil; shutil.rmtree('/w/data', ignore_errors=True)" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

key="$(docker run --rm --network none "$image" generate-key 2>/dev/null)"
mkdir -m 700 "$work/data"
docker run --rm --user 0 --entrypoint /opt/venv/bin/python -v "$work:/w" "$image" \
  -c "import os; os.chown('/w/data', 65532, 65532)"
# ZAP runs as its own user: it must reach its working directory (sticky, so
# that no other user replaces its files). The plan of the authenticated scan
# holds the session of this throwaway instance: never copied to the reports.
chmod 711 "$work"
mkdir -m 1777 "$work/zap"
cp "$root/tests/zap/rules.tsv" "$work/zap/rules.tsv"
docker network create "$net" >/dev/null

docker run -d --name "$app" --network "$net" --network-alias "$host" \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=256m -v "$work/data:/data" \
  -e PAPERWOOB_SECRET_KEY="$key" -e PAPERWOOB_ALLOWED_HOSTS="$host" \
  -e PAPERWOOB_BASE_URL="http://$host:8080" \
  -p "127.0.0.1:$port:8080" "$image" >/dev/null
for _ in $(seq 1 60); do
  [[ "$(docker inspect --format '{{.State.Health.Status}}' "$app")" == "healthy" ]] && break
  sleep 2
done
[[ "$(docker inspect --format '{{.State.Health.Status}}' "$app")" == "healthy" ]] || fail "not healthy"

scan() {
  local name="$1" session="${2:-}"
  python3 "$root/scripts/zap_plan.py" "$name" "http://$host:8080/" "$root/tests/zap/rules.tsv" \
    ${session:+"$session"} >"$work/zap/$name.yaml"
  local before
  before="$(docker logs "$app" 2>&1 | wc -l)"
  set +e
  docker run --rm --network "$net" -v "$work/zap:/zap/wrk:rw" \
    "$zap_image" zap.sh -cmd -autorun "/zap/wrk/$name.yaml" | grep -iE "warn|error|fail" | grep -v "^20[0-9][0-9]-"
  local code=${PIPESTATUS[0]}
  set -e
  if [[ -n "${ZAP_REPORT_DIR:-}" ]]; then
    mkdir -p "$ZAP_REPORT_DIR"
    cp "$work/zap/$name.json" "$work/zap/$name.html" "$ZAP_REPORT_DIR/" 2>/dev/null || true
  fi
  # 0: no alert left; 1 or 2: alerts of rules not listed in rules.tsv; other: ZAP error.
  [[ $code == 0 ]] || fail "ZAP $name scan: exit $code (see the report)"
  # The scan itself changed nothing: no state-changing request during it.
  if docker logs "$app" 2>&1 | tail -n "+$((before + 1))" | grep -E '"(POST|PUT|PATCH|DELETE) '; then
    fail "the $name scan sent state-changing requests"
  fi
  echo "ok   ZAP $name scan: no alert, nothing changed"
}

scan public

token="$(docker logs "$app" 2>&1 | sed -n 's/.*single use): \([A-Z0-9-]*\).*/\1/p' | tail -1)"
[[ -n "$token" ]] || fail "installation token not found in the logs"
PW_SESSION_COOKIE="$(python3 "$root/scripts/zap_session.py" "http://127.0.0.1:$port" "$host:8080" "$token")"
export PW_SESSION_COOKIE
scan authenticated --session
# The scan must have run as the administrator.
logs="$(docker logs "$app" 2>&1)"
grep -q '"GET /security HTTP/1.1" 200' <<<"$logs" || fail "the authenticated scan was not authenticated"

status=0
echo "ZAP baseline: all scans passed"
