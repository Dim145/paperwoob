# Security checklist

Versioned checklist of every security (`ES-*`) and container (`CT-*`)
requirement (ES-62). It is reviewed before each minor release and its result is
copied into the release notes. Status values: **done**, **partial** (what is
missing is stated), **planned** (milestone).

Last review: milestone J6, 2026-11-30, for release 1.0.0; ES-06 updated for 1.0.1.

## Secrets and encryption

| Id | Requirement | Status | Evidence / notes |
|---|---|---|---|
| ES-01 | AES-256-GCM, HKDF sub-keys per purpose, AAD binding, key id | done | `paperwoob.vault` (purposes: credentials, sessions, settings, auth; AAD = purpose + table + column + row); `tests/test_vault.py` |
| ES-02 | Master key never in `/data`, never logged, never sent to workers; `rotate-key` | done | Workers get an explicit environment without any `PAPERWOOB_*` variable; atomic `rotate-key` (`paperwoob.rotation`, every `_enc` column registered, enforced by a test) |
| ES-03 | Decrypt at use time; workers get only their account's secrets via stdin | done | `AccountService.params` decrypts per synchronisation; secrets only in the `open` frame on stdin; never on the command line (test) |
| ES-04 | argon2id, TOTP secret encrypted, hashed recovery codes and API tokens, constant-time comparisons | done | `paperwoob.auth.passwords` (argon2id, dummy verification for unknown users), TOTP secret in the vault (purpose AUTH), replay refused (last step stored), recovery codes of ~99 bits stored as SHA-256, `hmac.compare_digest` everywhere. API tokens (`paperwoob.api_tokens`): `pwb_<8 hex>_<256 random bits>`, only the SHA-256 stored, shown once, prefix shown and audited, scope `sync`, revocable, constant-time comparison including for unknown prefixes |
| ES-05 | Secrets never sent to the browser nor in URLs | done | Secret fields shown as “set”, never re-rendered; secrets typed before a connection test kept server-side in memory (opaque draft key, 15 min); tests check the password never appears in pages |
| ES-06 | Log masking: known secrets, sensitive names, token patterns; no locals in tracebacks | done | `paperwoob.logging_setup` (linear-time patterns; since 1.0.1 also address parameters with a credential-like name: OAuth codes, CAS tickets, signed links); worker side masks its parameters and 2FA answers; main side re-masks worker stderr with the account's values and session strings before storing run logs; module tracebacks are masked and bounded |
| ES-07 | No home-made cryptography | done | `cryptography` (AES-256-GCM, HKDF), `argon2-cffi`, `pyotp`, stdlib `secrets`/`hmac`/`hashlib`; signatures checked by `gpgv` |

## Isolation of woob modules

| Id | Requirement | Status | Evidence / notes |
|---|---|---|---|
| ES-10 | Module code only in workers | done | Main process only imports woob core (version, exceptions); describe/validate/sync/check all go through `python -m paperwoob.worker` |
| ES-11 | Minimal worker environment, no inherited fds, private 0700 dir | done | `worker_environment`, `close_fds`, own session/process group, `mkdtemp` 0700 removed at the end (tests) |
| ES-12 | Worker resource limits, `RLIMIT_CORE=0` | done | Workers: `RLIMIT_CORE=0`, `RLIMIT_AS`, `RLIMIT_CPU`, `RLIMIT_FSIZE`, `RLIMIT_NOFILE`, non-dumpable; wall-clock watchdog kills the process group (tests: timeout, memory) |
| ES-13 | Main process non-dumpable; Python is PID 1 | done | `prctl(PR_SET_DUMPABLE, 0)` verified in the container: `/proc/1/environ` unreadable from another process of the same UID. Every `python -m paperwoob` command (including the HEALTHCHECK run by `docker exec`) becomes non-dumpable first; the interpreter start-up window is a documented residual risk without Landlock |
| ES-14 | Landlock when available | done | `paperwoob.sandbox.landlock` (ABI 1–8): read-only system/app/module dir, private dir writable, TCP connect limited to 53/80/443 + proxy ports, signal and abstract-socket scoping; `paperwoob_evil` probes all denied on Linux (test + hardened run). `gpgv` (untrusted signatures) runs through `paperwoob.sandbox.confined_exec`: limits, read-only files, one private writable directory, no TCP at all, same `PAPERWOOB_WORKER_SANDBOX` mode |
| WM-26 | Integrity of installed modules | done | SHA-256 manifest of every file (bytecode included) recorded at installation; the whole installed modules directory is compared before each worker start and at startup; altered modules and unexpected entries refuse workers, move their accounts to `module_tampered` and raise an alert until restored, reinstalled or removed; checked again every day by the maintenance (J5) |
| WM-25 | No update while a module is in use | done | Workers hold a shared lock for their whole run; swaps need it exclusively (tests) |
| ES-28 | Unsigned module icons | done | PNG signature, IHDR and size checked before caching; served as `image/png` with `nosniff` and a sandbox CSP (tests) |
| ES-15 | Documented limits without Landlock | done | `docs/threat-model.md` |
| ES-16 | Worker network access documented | done | `docs/threat-model.md`, `docs/hardening.md` |

## Web application

| Id | Requirement | Status | Evidence / notes |
|---|---|---|---|
| ES-20 | `local` and `proxy` modes, no unauthenticated mode | done | Every page requires a user (`require_user`); TOTP optional or mandatory (`PAPERWOOB_REQUIRE_TOTP`), recovery codes; setup wizard behind the one-time installation token (EF-01) |
| ES-21 | Identity header only from trusted proxies | done | Own `ForwardedMiddleware` keeps the direct peer; header from another address → 403 + audit (`tests/test_web_auth.py`). In proxy mode re-authentication is delegated to the proxy (confirmed 2026-11-29) |
| ES-22 | Server-side sessions, 256-bit id, cookie flags, expiry | done | `paperwoob.auth.sessions`: SHA-256 of a 256-bit token, idle and maximum age, new id at login, logout deletes, list and revoke on the security page; `HttpOnly`, `SameSite=Strict`, `Secure` + `__Host-` prefix over HTTPS (tests) |
| ES-23 | Rate limiting with progressive lockout, uniform errors | done | In-memory limiter (5 free failures, then 1 s doubling up to 15 min) on login (per IP and per user name, known or not), TOTP, installation token, re-authentication, presented API tokens refused (per IP; requests without a token or from a web page, `Sec-Fetch-Site: cross-site`, never count); one message for unknown user and wrong password, one 401 for any refused token (tests). Each API token: 10 synchronisations and 120 reads per minute; notification tests limited |
| ES-24 | Recent re-authentication for sensitive actions | done | 5 minutes: editing account parameters/secrets, deleting an account, Paperless settings, disabling TOTP, new recovery codes, module installs/updates/rollbacks/removals, repositories, unfreezing a module, diagnostics, notification addresses, creating and revoking API tokens |
| ES-25 | CSRF tokens + `Origin`/`Referer` checks | done | App-wide dependency on every unsafe request: HMAC token bound to the session (or pre-session) cookie, form field or `X-CSRF-Token` (HTMX); real `Origin`/`Referer` must match. With `Referrer-Policy: no-referrer` browsers send `Origin: null`: `Sec-Fetch-Site: same-origin` is then required (confirmed 2026-11-29) |
| ES-26 | Strict CSP and security headers, HSTS over HTTPS | done | `paperwoob.web.middleware` (CSP, COOP, CORP, COEP, frame and content-type options, referrer and permissions policies); OWASP ZAP baseline in CI, public and authenticated (`scripts/zap-baseline.sh`); no inline script/style in any page (test); vendored HTMX 2.0.11 (hash pinned by a test) configured without eval, injected styles or history cache |
| ES-27 | `Host` validation; `X-Forwarded-*` only from trusted proxies | done | Host middleware (only `/healthz` exempt); `ForwardedMiddleware` honours `X-Forwarded-For/Proto` only from `PAPERWOOB_TRUSTED_PROXIES` |
| ES-28 | External data untrusted, autoescape, strict icon content types | done | Jinja2 `autoescape=True`, no `safe` filter, `StrictUndefined`; module regular expressions only evaluated in workers; escaping test with HTML in an account name |
| ES-29 | Server-side validation, restricted title formatter | done | Restricted title formatter (injection tests, live preview included); bounded URL-encoded form parser (64 KiB, 300 fields, no multipart); generated form checked server-side and by the module in a worker |
| ES-30 | Append-only audit log | done | SQLite triggers; events: logins (success/failure), re-authentication, TOTP changes, session revocations, account creation/update/deletion/secret change, settings, key rotation, module and repository operations, API tokens (creation, revocation, refusals, synchronisations started, run reads once per token and per hour, with the token prefix); read-only pages |

## Paperless, personal data, network

| Id | Requirement | Status | Evidence / notes |
|---|---|---|---|
| ES-31 | Least-privileged Paperless user, admin-rights warning | done | `paperless check` (side-effect-free probes when `ui_settings` is not readable), admin detection, step-by-step guide in `docs/hardening.md`; verified against Paperless-ngx 3.5.1 in the e2e test. Re-checked by the daily maintenance (J5) |
| ES-32 | TLS always verified, private CA support | done | System trust store + optional CA bundle, no option to disable verification, redirects refused, environment proxies ignored for Paperless, plain-HTTP warning for non-local hosts (tests) |
| ES-40 | Data minimisation in the database | done | Schema has no amount nor content columns; invoice amounts only travel to Paperless custom fields (test). Answers to a website's login questions (EF-51) only live in memory until the waiting run takes them; the question itself is deleted as soon as it is answered, cancelled or expired (tests check the database and the audit trail) |
| ES-41 | Documents only in tmpfs, never in logs | done | Worker and transit directories in `/tmp`, removed right after upload or failure (tests) |
| WM-60 | Debug output only in diagnostic mode | done | woob DEBUG logs only in diagnostic runs, HTTP capture only on explicit option (spec 4.7): started and downloaded after a re-authentication, the archive is cleaned (known secrets in raw/URL/JSON forms, cookies, auth headers, password/token/code-like names, binary bodies), kept in `/tmp`, handed out once, deleted at download or after one hour, audited; DEBUG lines never reach the service log nor the run log. Text pages remain (personal data, possibly session tokens: stated on the page and in the archive README) |
| WM-61 | Bug report without personal data | done | Exception type and traceback reduced to frame locations and source lines, every exception message dropped, paths shortened (tests) |
| ES-42 | Notifications without personal data | done | `paperwoob.notifications`: account name, event, counts, link from `PAPERWOOB_BASE_URL`; never the website's messages (test with a message holding a name and an IBAN). Addresses stored encrypted, masked in logs (URL, password, long path segments), never sent back to the browser; addresses that make Apprise read a file or a template (`template=`, `keyfile=`, `subfile=`, `pgppub=`/`pgpprv=`, local paths, read as Python and as Apprise parse them, and the instantiated service inspected) are refused; no Apprise plugin directory, memory-only storage. Test button limited (ES-23) |
| ES-43 | Retention periods applied | done | Daily maintenance (`paperwoob.maintenance.purge`): run logs after `PAPERWOOB_LOG_RETENTION_DAYS`, audit after `PAPERWOOB_AUDIT_RETENTION_DAYS` (≥ 30 days, also enforced by a database trigger), expired login questions; diagnostic archives expire after one hour (J4) |
| ES-50 | Only required outbound connections, no telemetry | done | Outbound connections: account websites (workers), woob repositories, Paperless, the configured notification services; no telemetry |
| ES-51 | `HTTP(S)_PROXY`/`NO_PROXY` honoured | done | Passed to workers (woob reads them) and their ports added to the Landlock allow-list |
| ES-52 | TLS verification never disabled | done | No code path disables it; woob's `_ssl_verify` option is refused; notification addresses whose Apprise service would not verify certificates (`verify=no`) are refused, `PAPERWOOB_APPRISE_URLS` included (checked at start-up) |
| ES-53 | Unprivileged port; HTTPS + TOTP behind a reverse proxy | done | Port ≥ 1024 enforced; in local mode, TOTP is mandatory as soon as `PAPERWOOB_TRUSTED_PROXIES` is set (an explicit `PAPERWOOB_REQUIRE_TOTP=false` is refused): until it is enabled, every page leads to the enrolment, existing sessions included (tests for a fresh setup and an upgrade); HTTPS and a single trusted proxy address documented in `docs/hardening.md` |

## Tests of spec 12.1

| Test | Status | Evidence |
|---|---|---|
| Secret-leak test | done | `tests/test_secret_leaks.py` (data files, service log, HTTP responses, notifications, workers' command line and environment); `scripts/e2e-paperless.sh` (`/data` and output of the hardened deployment) |
| OWASP ZAP baseline | done | `scripts/zap-baseline.sh`, CI job `zap` |
| Interface in a real browser | done | `tests/test_browser.py` (Playwright): no console error nor CSP violation on the critical journeys, CI job `browser` |

## Packaging (PK)

| Id | Requirement | Status | Evidence / notes |
|---|---|---|---|
| PK-01 | Multi-arch image on ghcr.io per version tag; immutable `X.Y.Z`, moving `X.Y` and `latest` | done | `.github/workflows/release.yml`: amd64 + arm64 pushed by digest, scanned, checked, signed and attested, then tagged; an existing version is refused |
| PK-02 | Locked dependencies with hashes, minimal set, module dependencies in the image | done | `uv.lock` (hashes, 7-day cooldown), each runtime dependency justified in `pyproject.toml` and its commit; `python-jose` replaced by a minimal verification-free reader for `bouygues`; tested modules in `docs/modules.md` |
| PK-03 | Checks on every pull request | done | `ci.yml`: ruff, mypy, pytest (3.12, 3.13), browser tests, bandit, pip-audit, gitleaks, hadolint, image build + Trivy (fixable HIGH/CRITICAL fail) on amd64 and arm64, no shell/setuid, hardened run, e2e with Paperless-ngx, ZAP; `codeql.yml` |
| PK-04 | SBOM attested, provenance, cosign keyless, GitHub release with changelog and size | done | `release.yml`: BuildKit SBOM and provenance, GitHub provenance and SBOM attestations (`actions/attest`), `cosign sign`, then the same verifications as `docs/verify.md`, `gh release create`; `docs/verify.md` |
| PK-05 | Actions pinned by SHA, minimal permissions, nothing for forks, publication on protected tags | done | Every action pinned by full SHA (checked against the GitHub API), build tools (binfmt, BuildKit, SBOM scanner) by digest; `release.yml` and `weekly.yml` default to no permission, `ci.yml` and `codeql.yml` to `contents: read`; no `pull_request_target`, fork pull requests get no secret; only `GITHUB_TOKEN` is used; publication only from `v*` tags: a ruleset lets only administrators create, move or delete them, and the `release` environment only accepts `v*` tags; Actions' default token is read-only |
| PK-06 | Weekly updates and rebuilds | done | Renovate (dependencies, actions, base image digests, woob; 7-day cooldown); `weekly.yml` rescans the latest release and opens an issue asking for a patch release |
| PK-07 | Repository hygiene | done | README, CONTRIBUTING, SECURITY, CHANGELOG, LICENSE, threat model, hardening guide, reference Compose file, NAS guides, issue templates without personal data; `main` cannot be deleted or force-pushed (ruleset); release tags are annotated (signed tags once the maintainer has a signing key) |
| PK-08 | Licence | done | MIT; woob (LGPL-3.0-or-later) and its modules downloaded at run time, stated in the README |

## Security process

| Id | Requirement | Status | Evidence / notes |
|---|---|---|---|
| ES-60 | `SECURITY.md`, private vulnerability reporting, advisories | done | `SECURITY.md`; private vulnerability reporting enabled on the repository (2026-11-30), with secret scanning, push protection and Dependabot alerts |
| ES-61 | `docs/threat-model.md` and `docs/hardening.md` | done | Kept up to date at each milestone |
| ES-62 | This checklist reviewed before each minor release | done | This file |

## Container

| Id | Requirement | Status | Evidence / notes |
|---|---|---|---|
| CT-01 | Multi-stage, no shell/package manager/compiler, base pinned by digest | done | `Dockerfile`, `scripts/check-image.sh`, ADR 0001 |
| CT-02 | `gpgv` present for signature checks | done | Checked by `scripts/check-image.sh`; startup logs an error if missing; `paperwoob.modules` refuses to download or trust anything without it (fail closed) |
| CT-03 | Python commands only (`serve`, `healthcheck`, `generate-key`, `rotate-key`), `HEALTHCHECK` | done | All present; `healthcheck` keeps a fast path without application imports (test) |
| CT-04 | Fixed non-root UID 65532, any `user:` works, no `chown`, clear error if `/data` is not writable | done | Hardened run checks the error message |
| CT-05 | Read-only root filesystem; `HOME`/XDG on tmpfs; enforced in CI | done | `docker diff` is empty in the hardened run |
| CT-06 | `cap_drop: [ALL]`, unprivileged port, no setuid/setgid | done | Hardened run and image checks |
| CT-07 | `no-new-privileges`, default seccomp/AppArmor | done | Reference Compose file, hardened run |
| CT-08 | No Docker socket, host network, devices or host PID | done | Reference Compose file and `docs/hardening.md` |
| CT-09 | Memory and PID limits recommended | done | Reference Compose file |
| CT-10 | Python is PID 1, graceful `SIGTERM`, reaps children | done | Graceful stop verified; workers terminated on shutdown; orphan reaper (zombies via `/proc`, never stealing tracked workers) when PID 1 (tests) |
| CT-11 | OCI labels, immutable version tags, digest pinning recommended | done | OCI labels (version, revision, created, source, licence); the release workflow refuses to push an `X.Y.Z` tag that already exists, moves `X.Y` and `latest`; documentation pins by digest |
| CT-12 | Image size measured and published | done | Compressed size per platform computed by the release workflow and written in the release notes (376 MiB uncompressed locally at J6) |
