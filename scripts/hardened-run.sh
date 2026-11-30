#!/usr/bin/env bash
# Start the image with the reference hardened Compose file (spec section 8) and
# check that it serves /healthz (J0 deliverable), plus the failure modes that
# must stay explicit (EF-03, CT-04).
# Usage: scripts/hardened-run.sh IMAGE
set -euo pipefail

image="${1:?usage: $0 IMAGE}"
root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
project="paperwoob-hardened-$$"
port="${PAPERWOOB_HOST_PORT:-18080}"
created_network=0

compose() {
  PAPERWOOB_IMAGE="$image" PAPERWOOB_ENV_FILE="$work/paperwoob.env" PAPERWOOB_HOST_PORT="$port" \
    docker compose -p "$project" --project-directory "$work" \
      -f "$root/deploy/compose.yaml" -f "$root/tests/e2e/compose.ci.yaml" "$@"
}

cleanup() {
  compose logs --no-color >"$work/compose.log" 2>&1 || true
  if [[ "${status:-1}" != 0 ]]; then cat "$work/compose.log" >&2 || true; fi
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  if [[ "$created_network" == 1 ]]; then docker network rm paperless_default >/dev/null 2>&1 || true; fi
  # The data directory belongs to the container user; remove it through the image.
  docker run --rm --user 0 --entrypoint /opt/venv/bin/python -v "$work:/w" "$image" \
    -c "import shutil; shutil.rmtree('/w/data', ignore_errors=True)" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok   $*"; }

# --- EF-03: no key, no start, and the message says how to generate one.
mkdir -m 700 "$work/data"
docker run --rm --user 0 --entrypoint /opt/venv/bin/python -v "$work:/w" "$image" \
  -c "import os; os.chown('/w/data', 65532, 65532)"
set +e
out="$(docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --tmpfs /tmp:rw,noexec,nosuid,nodev -v "$work/data:/data" "$image" 2>&1)"
code=$?
set -e
[[ $code -ne 0 ]] || fail "started without PAPERWOOB_SECRET_KEY"
grep -q "generate-key" <<<"$out" || fail "missing-key message does not explain generate-key"
pass "refuses to start without a key (exit $code) and explains generate-key"

# --- CT-04: unwritable /data gives an actionable message.
key="$(docker run --rm --network none "$image" generate-key 2>/dev/null)"
mkdir -m 755 "$work/rootdata"
set +e
out="$(docker run --rm --read-only --cap-drop ALL --user 12345:12345 -e PAPERWOOB_SECRET_KEY="$key" \
  --tmpfs /tmp:rw,noexec,nosuid,nodev -v "$work/rootdata:/data:ro" "$image" 2>&1)"
code=$?
set -e
[[ $code -ne 0 ]] || fail "started with an unwritable /data"
grep -q "chown" <<<"$out" || fail "unwritable /data message does not explain the fix"
pass "explains how to fix an unwritable /data"

# --- Reference deployment.
umask 077
printf 'PAPERWOOB_SECRET_KEY=%s\n' "$key" >"$work/paperwoob.env"
if ! docker network inspect paperless_default >/dev/null 2>&1; then
  docker network create paperless_default >/dev/null
  created_network=1
fi
compose up -d --quiet-pull

cid="$(compose ps -q paperwoob)"
for _ in $(seq 1 60); do
  health="$(docker inspect --format '{{.State.Health.Status}}' "$cid")"
  [[ "$health" == "healthy" ]] && break
  [[ "$(docker inspect --format '{{.State.Running}}' "$cid")" == "true" ]] || fail "container exited"
  sleep 2
done
[[ "$health" == "healthy" ]] || fail "container never became healthy (last: $health)"
pass "container is healthy with the hardened configuration"

body="$(curl -fsS -H 'Host: paperwoob.home.lan' "http://127.0.0.1:$port/healthz")"
[[ "$body" == "ok" ]] || fail "/healthz returned: $body"
pass "/healthz answers ok"

status_code="$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: evil.example' "http://127.0.0.1:$port/")"
[[ "$status_code" == "400" ]] || fail "unknown Host was not rejected ($status_code)"
pass "unknown Host is rejected"

csp="$(curl -fsS -D - -o /dev/null -H 'Host: paperwoob.home.lan' "http://127.0.0.1:$port/healthz" | tr -d '\r' | grep -i '^content-security-policy:')"
grep -q "script-src 'self'" <<<"$csp" || fail "CSP header missing"
pass "security headers present"

# J5: the scheduler runs in the hardened container, and the API wants a token.
# (Logs read into a variable: `grep -q` closing the pipe early would make
# `compose logs` fail under pipefail.)
for _ in $(seq 1 15); do
  logs="$(compose logs --no-color paperwoob 2>&1)"
  grep -q "scheduler started" <<<"$logs" && break
  sleep 1
done
grep -q "scheduler started" <<<"$logs" || fail "the scheduler did not start"
api="$(curl -s -w ' %{http_code}' -X POST -H 'Host: paperwoob.home.lan' "http://127.0.0.1:$port/api/v1/sync")"
[[ "$api" == '{"error":"unauthorized"} 401' ]] || fail "API without a token answered: $api"
pass "scheduler started; the API refuses requests without a token"

# Effective hardening of the running container.
inspect() { docker inspect --format "$1" "$cid"; }
[[ "$(inspect '{{.HostConfig.ReadonlyRootfs}}')" == "true" ]] || fail "rootfs is not read-only"
[[ "$(inspect '{{.HostConfig.CapDrop}}')" == *ALL* ]] || fail "capabilities not dropped"
[[ "$(inspect '{{.HostConfig.SecurityOpt}}')" == *no-new-privileges* ]] || fail "no-new-privileges missing"
[[ "$(inspect '{{.Config.User}}')" == "65532:65532" ]] || fail "unexpected user"
[[ "$(inspect '{{.HostConfig.Privileged}}')" == "false" ]] || fail "privileged container"
pass "read-only, no capabilities, no-new-privileges, non-root"

# CT-05: nothing was written outside the volume and the tmpfs.
changes="$(docker diff "$cid")"
[[ -z "$changes" ]] || fail "filesystem changes outside /data and /tmp: $changes"
pass "no write outside /data and /tmp"

# The database and the woob directories are private.
listing="$(docker run --rm --user 0 --entrypoint /opt/venv/bin/python -v "$work/data:/d:ro" "$image" -c \
  "import os,stat; print(' '.join(f'{n}:{oct(stat.S_IMODE(os.stat(os.path.join(\"/d\", n)).st_mode))}' for n in sorted(os.listdir('/d')) if not n.endswith(('-wal','-shm'))))")"
for entry in paperwoob.db:0o600 woob:0o700; do
  grep -q "$entry" <<<"$listing" || fail "unexpected permissions in /data: $listing"
done
pass "database 0600 and woob directory 0700"

# CT-10: SIGTERM stops the service cleanly and quickly.
start=$(date +%s)
compose stop -t 30 >/dev/null
elapsed=$(( $(date +%s) - start ))
exit_code="$(docker inspect --format '{{.State.ExitCode}}' "$cid")"
[[ "$exit_code" == "0" ]] || fail "exit code after SIGTERM: $exit_code"
(( elapsed < 25 )) || fail "graceful stop took ${elapsed}s"
pass "graceful stop on SIGTERM (${elapsed}s, exit 0)"

# --- J1: command-line synchronisation of the fake module, in the hardened
# container (read-only, no capability, non-root), with workers confined.
cp -R "$root/tests/woob_modules" "$work/modules"
# Read-only for the container user (the umask above made the copy private).
chmod -R a+rX "$work/modules"
run_cli() {
  docker run --rm -i --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --user 65532:65532 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m \
    -v "$work/data:/data" -v "$work/modules:/modules:ro" \
    -e PAPERWOOB_SECRET_KEY="$key" -e PAPERWOOB_ALLOW_UNSIGNED_REPOSITORIES=true \
    "$image" "$@"
}
login="ci${RANDOM}x"
printf 'pw-%s\n' "$login" | run_cli account add Phone --module paperwoob_fake --modules-dir /modules \
  --param "login=$login" --param documents=2 >/dev/null
first="$(run_cli sync Phone --output /data/export --modules-dir /modules --non-interactive)"
while IFS= read -r line; do echo "     $line"; done <<<"$first"
grep -q "imported=2" <<<"$first" || fail "first synchronisation did not import the 2 documents"
if grep -q "Landlock ABI 0" <<<"$first"; then
  echo "note: Landlock unavailable on this kernel, workers isolated as processes only"
else
  grep -q "filesystem=True, network=True" <<<"$first" || fail "workers were not confined"
fi
second="$(run_cli sync Phone --output /data/export --modules-dir /modules --non-interactive)"
grep -q "imported=0" <<<"$second" || fail "second synchronisation imported documents again"
pass "CLI synchronisation of the fake module (2 documents, then nothing new)"
secret_hits="$(docker run --rm --user 0 --entrypoint /opt/venv/bin/python -v "$work/data:/d:ro" "$image" -c \
  "import sys; print(sum(open(sys.argv[1], 'rb').read().count(s.encode()) for s in sys.argv[2:]))" \
  /d/paperwoob.db "pw-$login" "$login")"
[[ "$secret_hits" == "0" ]] || fail "credentials found in clear in the database"
pass "credentials are encrypted in the database"

status=0
echo "hardened run: all checks passed"
