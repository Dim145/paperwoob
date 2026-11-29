# Changelog

All notable changes to this project are documented in this file. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project
uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added — milestone J0 (foundations)

- Repository skeleton, MIT license, contribution and security policies, issue
  templates.
- Configuration from `PAPERWOOB_*` variables with strict validation, `_FILE`
  variants for secrets and all problems reported at once (spec 6.1).
- Master key handling and `generate-key` command; the service refuses to start
  without a valid key and explains how to create one (EF-03).
- SQLite database through SQLAlchemy 2 with Alembic migrations for the whole
  data model (spec section 9); append-only audit log enforced by triggers
  (ES-30); private database file (0600) with `secure_delete`.
- `GET /healthz` (EF-80), `Host` header validation (ES-27) and strict security
  headers including CSP (ES-26).
- Main-process hardening: non-dumpable process, core dumps disabled, private
  umask (ES-12, ES-13); every command, including the HEALTHCHECK started by
  `docker exec`, becomes non-dumpable first; secrets removed from the
  environment after loading.
- Log masking of registered secrets, sensitive fields (quoted or not), JSON
  pairs, `Cookie`/`Authorization` headers, URL credentials and token patterns,
  in linear time (ES-06).
- Minimal hardened image: distroless Python 3.13 (Debian 13), no shell, non-root
  65532, read-only root filesystem, no capability, `gpgv` for woob signature
  checks (section 8, CT-01 to CT-10). Uncompressed size: about 323 MiB, mostly
  woob's own dependencies (babel, pycountry, Pillow, lxml).
- CI: ruff, mypy, pytest (3.12 and 3.13), bandit, pip-audit, gitleaks,
  CodeQL, hadolint, image checks, Trivy and a hardened run of the reference
  Compose file on amd64 and arm64.
