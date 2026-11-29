#!/usr/bin/env bash
# Static checks of the built image (CT-01, CT-02, CT-06, CT-12).
# Usage: scripts/check-image.sh IMAGE
set -euo pipefail

image="${1:?usage: $0 IMAGE}"
workdir="$(mktemp -d)"
trap 'rm -rf "$workdir"; docker rm -f "${cid:-}" >/dev/null 2>&1 || true' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok   $*"; }

cid="$(docker create "$image")"
docker export "$cid" > "$workdir/rootfs.tar"
tar -tvf "$workdir/rootfs.tar" > "$workdir/listing.txt"
tar -tf "$workdir/rootfs.tar" | sed 's|^\./||' > "$workdir/paths.txt"

# CT-01: no shell, no package manager, no compiler.
forbidden='^(usr/)?(s?bin)/(sh|bash|dash|ash|zsh|busybox|apt|apt-get|dpkg|apk|pip[0-9.]*|gcc|cc|make|curl|wget)$'
if grep -E "$forbidden" "$workdir/paths.txt"; then
  fail "forbidden binaries found in the image"
fi
pass "no shell, package manager, compiler, curl or wget"

# CT-06: no setuid/setgid binary (s or S in the owner or group execute bit).
if awk '$1 ~ /^-..[sS]|^-.....[sS]/' "$workdir/listing.txt" | grep .; then
  fail "setuid/setgid files found"
fi
pass "no setuid/setgid file"

# CT-02: gpgv is present and runs (woob silently skips signature checks without it).
docker run --rm --network none --entrypoint /usr/bin/gpgv "$image" --version >/dev/null \
  || fail "gpgv does not run in the image"
pass "gpgv runs"

# The application imports with the bundled woob, as the image user.
docker run --rm --network none --read-only --cap-drop ALL "$image" version
pass "paperwoob and woob import (read-only, no capabilities)"

# CT-04: default user.
user="$(docker image inspect --format '{{.Config.User}}' "$image")"
[[ "$user" == "65532:65532" ]] || fail "unexpected image user: $user"
pass "runs as 65532:65532"

# CT-03: healthcheck is a Python command.
docker image inspect --format '{{json .Config.Healthcheck.Test}}' "$image" | grep -q 'healthcheck' \
  || fail "missing HEALTHCHECK"
pass "HEALTHCHECK defined"

# CT-12: report the size.
size="$(docker image inspect --format '{{.Size}}' "$image")"
echo "image size: $((size / 1024 / 1024)) MiB"
