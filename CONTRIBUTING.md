# Contributing to paperwoob

Thanks for your interest! This document explains how to work on paperwoob.

## Ground rules

- **Security requirements are blocking.** The specification identifies them
  as `ES-*` (security) and `CT-*` (container). A change that weakens one of
  them is not merged, even behind an option, unless it is disabled by default
  and documented as risky.
- **English everywhere** in the repository: code, comments, commit messages and
  documentation. The web interface is translated into English (default) and
  French.
- **No personal data, no real credentials** in issues, tests, fixtures or logs.
  Tests use generated values and fake woob modules; they never connect to a real
  website.
- **Keep dependencies minimal.** Every new runtime dependency must be justified
  in the commit message.
- **No home-made cryptography.** Use high-level primitives of vetted libraries.

## Development setup

Requirements: Python 3.12+, [uv](https://docs.astral.sh/uv/), Docker.

```bash
uv sync                     # creates .venv with runtime and dev dependencies
uv run pytest               # unit and integration tests
uv run ruff format .        # formatting
uv run ruff check .         # lint
uv run mypy                 # strict type checking
uv run bandit -c pyproject.toml -r src
```

Interface tests in a real browser (`tests/test_browser.py`) are skipped
until Chromium is installed for Playwright:

```bash
uv run playwright install chromium
uv run pytest tests/test_browser.py
```


Run the service locally:

```bash
export PAPERWOOB_SECRET_KEY="$(uv run python -m paperwoob generate-key 2>/dev/null)"
export PAPERWOOB_DATA_DIR="$PWD/.data" && mkdir -p -m 700 .data
uv run python -m paperwoob serve
```

On macOS, Linux-only tests (Landlock, `prctl`, `RLIMIT_AS`, orphan reaping)
are skipped; run the suite in a hardened Linux container with:

```bash
scripts/linux-run.sh                          # full test suite
scripts/linux-run.sh uv run pytest -k worker  # any command
```

Try the command-line synchronisation with the fake module:

```bash
export PAPERWOOB_ALLOW_UNSIGNED_REPOSITORIES=true   # local, unsigned modules (dev only)
uv run python -m paperwoob account add Demo --module paperwoob_fake \
    --modules-dir tests/woob_modules --param login=demo   # password: pw-demo
uv run python -m paperwoob sync Demo --output ./export --modules-dir tests/woob_modules
```

To synchronise into a real Paperless instead of a directory, configure it
(`uv run python -m paperwoob paperless configure --url http://…` then
`paperless check`) and drop `--output`.

Build and check the image exactly like the CI does:

```bash
docker build -t paperwoob:dev .
scripts/check-image.sh paperwoob:dev      # no shell, no setuid, gpgv, user…
scripts/hardened-run.sh paperwoob:dev     # reference Compose file, read-only, no capability
scripts/e2e-paperless.sh paperwoob:dev    # real Paperless-ngx, least-privileged user
scripts/zap-baseline.sh paperwoob:dev     # OWASP ZAP baseline, public then as administrator
```

## Database migrations

Migrations live in `src/paperwoob/db/migrations/versions/` and are applied
automatically at startup. To add one after changing `src/paperwoob/db/models.py`:

```bash
uv run alembic upgrade head
uv run alembic revision --autogenerate --rev-id 0002 -m "describe the change"
```

Review the generated file: SQLite needs batch operations, and migrations must
not import application types (they are frozen snapshots).

## Commits and pull requests

- Use [Conventional Commits](https://www.conventionalcommits.org/)
  (`feat:`, `fix:`, `docs:`, `chore:`…), and reference the specification
  requirement when relevant, e.g. `feat(vault): AES-GCM at rest (ES-01)`.
- Keep pull requests focused. CI must pass: lint, types, tests, bandit,
  CodeQL, pip-audit, gitleaks, hadolint, image checks, Trivy and the hardened
  run.
- Update `CHANGELOG.md` and the documentation in the same pull request.

## Reporting a broken woob module

paperwoob depends on woob modules, which are scrapers and break when websites
change. Use the "Broken module" issue template, and never paste personal data:
paperwoob can generate a sanitized bug report from the module page.

## Releasing

Maintainers only. Version tags `vX.Y.Z` must be protected by a tag ruleset
(only maintainers create them, nobody moves or deletes them), and the
`release` environment can require an approval.

1. Set `__version__` in `src/paperwoob/__init__.py` and move the
   `[Unreleased]` entries of `CHANGELOG.md` under `## [X.Y.Z] - date`.
2. Review [docs/security-checklist.md](docs/security-checklist.md) (ES-62)
   and the manual part of [docs/acceptance.md](docs/acceptance.md).
3. Push a signed tag `vX.Y.Z`. The release workflow runs the whole CI on it,
   then publishes the signed multi-architecture image with its SBOM and
   provenance, and the GitHub release with the notes and the image size.

Release from the latest version line only: every release also moves the
`latest` tag. After the first release, make the `paperwoob` container
package public in the package settings (packages published from a personal
account start private), so that anyone can pull and verify it.

