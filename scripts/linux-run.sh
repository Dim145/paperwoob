#!/usr/bin/env bash
# Run a command against a copy of the working tree inside a Linux container,
# with the same restrictions as production (no capability, no-new-privileges,
# non-root). Useful on macOS, where prctl/Landlock tests are skipped.
#
# The tree is streamed through stdin (no bind mount), so the result does not
# depend on Docker Desktop's file-sharing cache.
#
# Usage: scripts/linux-run.sh [COMMAND...]      (default: the test suite)
#   scripts/linux-run.sh
#   scripts/linux-run.sh uv run pytest -k landlock -q
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
image="${PAPERWOOB_LINUX_IMAGE:-ghcr.io/astral-sh/uv:python3.13-trixie-slim}"
if [[ $# -eq 0 ]]; then
  set -- uv run pytest -q -p no:cacheprovider
fi

COPYFILE_DISABLE=1 tar --no-xattrs -C "$root" --exclude=./.venv --exclude=./graphify-out --exclude=./.git \
    --exclude='*/__pycache__' --exclude=./.mypy_cache --exclude=./.ruff_cache -cf - . |
  docker run --rm -i \
    --user "$(id -u):$(id -g)" \
    --cap-drop ALL \
    --security-opt no-new-privileges:true \
    -e HOME=/tmp \
    -e UV_PROJECT_ENVIRONMENT=/tmp/venv \
    -e UV_CACHE_DIR=/tmp/uv-cache \
    -e UV_FROZEN=1 \
    -e UV_PYTHON_DOWNLOADS=never \
    -e UV_PYTHON=python3.13 \
    -e PYTHONDONTWRITEBYTECODE=1 \
    "$image" \
    sh -c 'mkdir -p /tmp/w && cd /tmp/w && tar -xf - && uv sync -q && exec "$@"' sh "$@"
