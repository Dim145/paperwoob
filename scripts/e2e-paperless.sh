#!/usr/bin/env bash
# End-to-end test against a real Paperless-ngx (spec 12.1, J2 deliverable):
# the reference hardened deployment imports the fake module's documents with
# a dedicated, least-privileged Paperless user (ES-31), then a second run
# imports nothing.
# Usage: scripts/e2e-paperless.sh IMAGE
set -euo pipefail

image="${1:?usage: $0 IMAGE}"
root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
port="${E2E_PAPERLESS_PORT:-18000}"
api="http://127.0.0.1:$port/api"
pl_project="pw-e2e-paperless-$$"
pw_project="pw-e2e-app-$$"

rand() { python3 -c "import secrets; print(secrets.token_urlsafe(24))"; }
E2E_PAPERLESS_SECRET="$(rand)"
E2E_ADMIN_PASSWORD="$(rand)"
export E2E_PAPERLESS_SECRET E2E_ADMIN_PASSWORD E2E_PAPERLESS_PORT="$port"
export E2E_MODULES="$work/modules" PAPERWOOB_IMAGE="$image" PAPERWOOB_ENV_FILE="$work/paperwoob.env"
export PAPERWOOB_HOST_PORT="${PAPERWOOB_HOST_PORT:-18081}"

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok   $*"; }

paperless() { docker compose -p "$pl_project" -f "$root/tests/e2e/paperless/compose.yaml" "$@"; }
app() {
  docker compose -p "$pw_project" --project-directory "$work" -f "$root/deploy/compose.yaml" \
    -f "$root/tests/e2e/compose.ci.yaml" -f "$root/tests/e2e/compose.e2e.yaml" "$@"
}
cli() { app run --rm -T --no-deps paperwoob "$@"; }

cleanup() {
  if [[ "${status:-1}" != 0 ]]; then paperless logs --no-color --tail 80 webserver >&2 || true; fi
  app down -v --remove-orphans >/dev/null 2>&1 || true
  paperless down -v --remove-orphans >/dev/null 2>&1 || true
  docker run --rm --user 0 --entrypoint /opt/venv/bin/python -v "$work:/w" "$image" \
    -c "import shutil; shutil.rmtree('/w/data', ignore_errors=True)" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

# JSON helper on the runner (the image has no shell, the host has Python).
jq_py() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
admin_api() {
  local method="$1" path="$2" body="${3:-}"
  curl -fsS -X "$method" -H "Authorization: Token $admin_token" -H "Accept: application/json; version=10" \
    -H "Content-Type: application/json" ${body:+--data "$body"} "$api$path"
}

# --- Paperless-ngx 3.5.1 with a dedicated, least-privileged user.
paperless up -d --quiet-pull
for _ in $(seq 1 90); do
  curl -fsS -o /dev/null "$api/" 2>/dev/null && break
  sleep 3
done
admin_token="$(curl -fsS -X POST --data-urlencode username=admin --data-urlencode "password=$E2E_ADMIN_PASSWORD" "$api/token/" | jq_py 'd["token"]')"
pass "Paperless-ngx is up"

user_password="$(rand)"
perms='["add_document","view_paperlesstask","view_correspondent","view_tag","view_documenttype","view_storagepath","view_customfield","view_document"]'
admin_api POST /users/ "{\"username\":\"paperwoob\",\"password\":\"$user_password\",\"is_active\":true,\"user_permissions\":$perms}" >/dev/null
token="$(curl -fsS -X POST --data-urlencode username=paperwoob --data-urlencode "password=$user_password" "$api/token/" | jq_py 'd["token"]')"
corr="$(admin_api POST /correspondents/ '{"name":"Telecom","matching_algorithm":0,"owner":null}' | jq_py 'd["id"]')"
dtype="$(admin_api POST /document_types/ '{"name":"Invoice","matching_algorithm":0,"owner":null}' | jq_py 'd["id"]')"
tag="$(admin_api POST /tags/ '{"name":"paperwoob","matching_algorithm":0,"owner":null}' | jq_py 'd["id"]')"
amount="$(admin_api POST /custom_fields/ '{"name":"Amount","data_type":"monetary"}' | jq_py 'd["id"]')"
source_field="$(admin_api POST /custom_fields/ '{"name":"Source","data_type":"string"}' | jq_py 'd["id"]')"
pass "dedicated user and metadata created"

# --- paperwoob, reference hardened deployment.
mkdir -m 700 "$work/data"
docker run --rm --user 0 --entrypoint /opt/venv/bin/python -v "$work:/w" "$image" \
  -c "import os; os.chown('/w/data', 65532, 65532)"
cp -R "$root/tests/woob_modules" "$work/modules"
key="$(docker run --rm --network none "$image" generate-key 2>/dev/null)"
umask 077
printf 'PAPERWOOB_SECRET_KEY=%s\nPAPERWOOB_PAPERLESS_TOKEN=%s\n' "$key" "$token" >"$work/paperwoob.env"

check="$(cli paperless check 2>&1)"
grep -q "can be used" <<<"$check" || fail "paperless check: $check"
grep -q "administration" <<<"$check" && fail "dedicated user reported as admin"
pass "least-privileged token accepted (ES-31)"

login="e2e${RANDOM}x"
added="$(printf 'pw-%s\n' "$login" | cli account add Phone --module paperwoob_fake \
  --modules-dir /modules --param "login=$login" --param documents=3 2>&1)"
cli mapping type-set bill Invoice >/dev/null
cli mapping field-set total_price Amount >/dev/null
cli mapping field-set source_id Source >/dev/null
cli classify Phone --correspondent Telecom --title '{account} – {label}' >/dev/null

first="$(cli sync Phone --modules-dir /modules --non-interactive --wait 300 2>&1)"
while IFS= read -r line; do echo "     $line"; done <<<"$first"
grep -q "imported=3" <<<"$first" || fail "first synchronisation did not import 3 documents"

# --- Verify in Paperless (as admin).
docs="$(admin_api GET "/documents/?tags__id__all=$tag&ordering=-created&page_size=10")"
count="$(jq_py 'd["count"]' <<<"$docs")"
[[ "$count" == "3" ]] || fail "expected 3 documents in Paperless, got $count"
printf '%s' "$docs" >"$work/docs.json"
python3 - "$work/docs.json" "$corr" "$dtype" "$tag" "$amount" "$source_field" <<'PY' || fail "document metadata"
import json, sys
corr, dtype, tag, amount, source = map(int, sys.argv[2:])
with open(sys.argv[1]) as handle:
    docs = json.load(handle)["results"]
bill = next(d for d in docs if d["title"] == "Phone – Document 2025-12")
assert bill["created"].startswith("2025-12-01"), bill["created"]
assert bill["correspondent"] == corr, bill["correspondent"]
assert bill["document_type"] == dtype, bill["document_type"]
assert tag in bill["tags"], bill["tags"]
fields = {f["field"]: f["value"] for f in bill["custom_fields"]}
assert fields[amount] == "EUR42.50", fields
assert fields[source].startswith("paperwoob_fake:1:line-0:"), fields
others = [d for d in docs if d is not bill]
assert all(d["document_type"] is None for d in others if "Document 2025-11" in d["title"])
PY
pass "documents in Paperless with title, date, correspondent, type, tags and custom fields"

second="$(cli sync Phone --modules-dir /modules --non-interactive --wait 60 2>&1)"
grep -q "uploaded=0" <<<"$second" || fail "second synchronisation uploaded again"
count="$(admin_api GET "/documents/?tags__id__all=$tag" | jq_py 'd["count"]')"
[[ "$count" == "3" ]] || fail "documents duplicated in Paperless ($count)"
pass "second synchronisation imports nothing"

# --- Spec 12.1: the secrets are never in clear in /data nor in the output.
hits="$(LEAK_1="pw-$login" LEAK_2="$token" LEAK_3="$key" docker run --rm --user 0 \
  -e LEAK_1 -e LEAK_2 -e LEAK_3 --entrypoint /opt/venv/bin/python -v "$work/data:/d:ro" "$image" -c '
import os, pathlib
secrets = [os.environ[f"LEAK_{i}"].encode() for i in (1, 2, 3)]
files = [p for p in pathlib.Path("/d").rglob("*") if p.is_file()]
print(sum(p.read_bytes().count(s) for p in files for s in secrets))')"
[[ "$hits" == "0" ]] || fail "secrets found in clear in /data ($hits)"
for secret in "pw-$login" "$token" "$key"; do
  # Command output and service log (stderr) of every command.
  if grep -qF -- "$secret" <<<"$check$added$first$second"; then fail "a secret appears in the output"; fi
done
pass "no secret in clear in /data nor in the output (spec 12.1)"

status=0
echo "e2e paperless: all checks passed"
