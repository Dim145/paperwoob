# CLAUDE.md — paperwoob

Guidance for Claude Code sessions working on this repository. The maintainer
keeps the full specification (in French) privately; this file summarises its
rules and tracks progress. Requirement ids (`EF-`, `WM-`, `ES-`, `CT-`, `PK-`)
refer to that specification and are used in commits and docs.

## What paperwoob is

A self-hosted Docker service that logs in to customer portals with
[woob](https://woob.tech/) modules implementing `CapDocument`, downloads new
documents and uploads them to Paperless-ngx through its API, classified
(correspondent, type, tags, storage path, custom fields), never twice.

Architecture (spec 3): one main process (PID 1, uvicorn: FastAPI + Jinja2 +
HTMX UI, `/api/v1`, APScheduler, vault, woob management, Paperless client)
holds the master key and **never runs woob module code**. Every sync, login or
module-parameter read runs in an ephemeral, self-confined **worker**
(`python -m paperwoob.worker`, JSON length-prefixed over stdin/stdout, secrets
only via stdin). SQLite in `/data`, transit files in `/tmp` (tmpfs). No Redis,
no queue, no extra container.

## Non-negotiable rules

- **Security requirements (`ES-*`, `CT-*`) are blocking.** A milestone is not
  done while one that concerns it is neither satisfied nor explicitly deferred
  below with a justification validated by the maintainer.
- When a feature conflicts with security, choose security and say so.
- Verify every woob or Paperless API in the installed source/docs before using
  it; never trust memory. Record findings in `docs/woob-notes.md`.
- If a requirement proves infeasible or much costlier than expected, stop and
  propose an alternative instead of working around it silently.
- No home-made crypto; pinned, vetted libraries only.
- Never commit a secret, even for tests (fake modules use generated values).
  Automated tests never connect to a real website.
- Minimal dependencies; justify each new runtime dependency in its commit.
- English for code, comments, commits and docs. UI in English (default) and
  French, user-selectable.
- Safest defaults everywhere, including deployment examples.

## Commands

```bash
uv sync                                   # dev environment (.venv)
uv run pytest                             # tests (local port binding needed for CLI tests)
uv run ruff format . && uv run ruff check . && uv run mypy
uv run bandit -c pyproject.toml -r src
scripts/semgrep.sh                        # semgrep --config auto, with the 2 justified exclusions
docker build -t paperwoob:dev .
scripts/check-image.sh paperwoob:dev      # CT-01/02/04/06 static checks
scripts/hardened-run.sh paperwoob:dev     # reference Compose file + CLI sync (J0/J1 deliverables)
scripts/linux-run.sh                      # test suite in a hardened Linux container (macOS dev)
scripts/e2e-paperless.sh paperwoob:dev    # real Paperless-ngx 3.5.1 end to end (J2 deliverable)
scripts/zap-baseline.sh paperwoob:dev     # OWASP ZAP baseline, public then authenticated (J6)
uv run alembic revision --autogenerate --rev-id NNNN -m "..."   # new migration
```

Layout: `src/paperwoob/` (`config.py`, `sensitive.py`, `hardening.py`,
`logging_setup.py`, `storage.py`, `db/`, `web/`, `server.py`, `cli.py`,
`cli_commands.py`, `vault.py`, `rotation.py`, `accounts.py`, `audit.py`,
`module_paths.py`, `reaper.py`, `sandbox/` (limits, Landlock), `worker/`
(protocol, runtime, client), `providers/` (base, woob), `sync/` (engine,
sinks)), `tests/woob_modules/` (fake and hostile modules),
`tests/`, `deploy/compose.yaml` (reference hardened deployment, used by CI),
`docs/` (threat model, hardening, ADRs, woob notes, security checklist,
design tokens).

## Working process

- Each milestone ends with passing tests and a commit, then **a review pause**
  in two passes before starting the next one:
  1. tools: semgrep (plus ruff/mypy/bandit/hadolint/gitleaks/trivy);
  2. a manual review hunting for bugs and security issues.
- Keep `docs/security-checklist.md`, `CHANGELOG.md` and this file current.
- After modifying code, run `graphify update .` (see below).
- UI work follows the Figma design described in `docs/design.md` (tokens,
  screens, node ids). Use the design skills available in the session.

## Milestones

| Milestone | Scope | Status |
|---|---|---|
| J0 | Skeleton, base image ADR, hardened image, config, master key + `generate-key`, DB + migrations, `/healthz`, base CI | **done** (2026-11-29) |
| J1 | Vault (AES-GCM/HKDF, `rotate-key`), isolated workers (protocol, limits, Landlock), fake modules `paperwoob_fake`/`paperwoob_evil`, `WoobProvider`, CLI sync to a local directory | **done** (2026-11-29) |
| J2 | Paperless client, classification and custom fields, deduplication, task tracking, document statuses | **done** (2026-11-29) |
| J3 | UI security base (install token, auth, TOTP, sessions, re-auth, CSRF, rate limiting, audit) + accounts, dashboard, history, logs, settings | **done** (2026-11-29) |
| J4 | woob management (repositories and pinned keyring, catalogue, install/update/freeze/rollback, integrity, parameter evolution, diagnostics) | **done** (2026-11-30), reviewed |
| J5 | Scheduler with jitter, interactive 2FA flow, Apprise notifications, token API | **done** (2026-11-30), reviewed |
| J6 | Hardening pass (ZAP, threat model, checklist), EN/FR translations, docs and NAS guides, SBOM/provenance/signature, release | **done** (2026-11-30), reviewed; **1.0.0 published** (2026-11-30) |

## Decisions taken (spec 14.2, by the maintainer on 2026-11-29)

- Name `paperwoob`, repository `github.com/Dim145/paperwoob`, image
  `ghcr.io/dim145/paperwoob`.
- License MIT.
- Default schedule weekly (`0 6 * * 1`).
- TOTP optional but strongly suggested by the setup wizard; to be made
  mandatory when exposed through a reverse proxy / proxy auth mode.
- Base image: distroless Python 3.13 on Debian 13 + `gpgv` (ADR 0001).

## Deferred security items

| Item | Deferred to | Justification | Validated |
|---|---|---|---|
| CT-03 `rotate-key` command | J1 | Needs the vault | yes — delivered in J1 |
| CT-10 reaping of child processes | J1 | No child process before the workers | yes — delivered in J1 |
| ES-60 private vulnerability reporting | GitHub repo creation | Repository settings, not code | yes — enabled at publication (2026-11-30) |

## Decisions taken during J1 (confirmed by the maintainer on 2026-11-29)

- Workers may only open TCP connections to ports 53, 80, 443 and the
  configured proxy ports (Landlock ABI 4+). Stronger than the spec; a site on
  an unusual port would need a future setting.
- woob core options are restricted to `_proxy` and `_proxy_ssl`
  (`_ssl_verify`, `_debug_dir`… are refused).
- Each worker loads modules from exactly one directory; local unsigned
  directories (`--modules-dir`) require `PAPERWOOB_ALLOW_UNSIGNED_REPOSITORIES`.

## Decisions taken during J2 (confirmed by the maintainer on 2026-12-04)

- Supported Paperless: 3.x only (API version 10).
- paperwoob looks up documents by SHA-256 before uploading (optional
  `view_document`), since Paperless only rejects duplicates when
  `CONSUMER_DELETE_DUPLICATES` is on.
- Imported documents belong to the dedicated Paperless user; a Paperless
  workflow gives them to humans (documented, not automated).
- Consumption tasks are followed after the website session is closed (default
  5 minutes in the CLI); unfinished ones are checked at the next run.

## Decisions taken during J3 (confirmed by the maintainer on 2026-11-29)

- CSRF origin check: pages send `Referrer-Policy: no-referrer` (ES-26), so
  browsers post with `Origin: null`; `Sec-Fetch-Site: same-origin` is then
  required instead (a real `Origin`/`Referer` must still match).
- Proxy mode: re-authentication (ES-24) is delegated to the proxy; any
  identity presented by a trusted proxy is accepted once setup is done.
- An expired installation token is replaced and logged again on demand.
- Interface language is a global setting (single administrator).
- Semgrep: two non-applicable registry rules excluded in `scripts/semgrep.sh`.

## J4 plan (prepared 2026-11-29, started 2026-11-30)

Facts in `docs/woob-notes.md` ("Repositories, index and installation").
The maintainer asked for one step at a time, with a pause after each.

1. **Done (2026-11-30).** `paperwoob.modules` package (`gpg.py`,
   `repository.py`): fetch `modules.list` and `trusted.gpg(.sig)`
   with httpx (no woob browser in the main process), refuse a keyring whose
   SHA-256 differs from the pinned one, refuse everything without `gpgv`.
   Nothing is written to the database yet: recording `keyring_rejected`
   events and repository state belongs to step 2.
2. **Done (2026-11-30).** Catalogue (WM-20): parse the index (bounded,
   untrusted), store in `repositories`/`catalogue_entries` (migration 0003),
   mark modules whose `woob_spec` excludes the core. `modules/index.py`,
   `modules/catalogue.py`; CLI `paperwoob module refresh|list`.
3. **Done (2026-11-30).** Install/update (WM-21..26): download tarball +
   `.sig`, `gpgv` check, extract with the `data` filter in staging,
   integrity manifest (SHA-256 per file), keep the previous archive, atomic
   swap, `module_events` + audit. `modules/installer.py`; CLI
   `paperwoob module install`. Checked in the hardened image with the
   official `ameli` (+ `franceconnect`) and `bouygues`, then
   `module describe` in a confined worker.
4. **Done (2026-11-30).** Freeze, rollback, update policy
   (`auto`/`notify`/`off`, per module), integrity re-check before each
   worker start (`module_tampered`). `modules/management.py`,
   `modules/integrity.py`; CLI `paperwoob module
   update|policy|rollback|restore|remove|verify`. Checked in the hardened
   image with `PAPERWOOB_WORKER_SANDBOX=required` (confined `gpgv`).
5. **Done (2026-11-30).** Parameter evolution (WM-34): compare declared
   fields before/after an update in a worker; accounts move to
   `config_review`. `modules/parameters.py` (migration 0004:
   `modules.config_fields`); run by the CLI after install, update,
   rollback and restore, and by `update_modules(vault=...)` (J5 scheduler).
6. **Done (2026-11-30).** Diagnostics mode (section 4.7), re-authenticated,
   one-time archive. `paperwoob.diagnostics`, `SyncEngine.sync(diagnostic=
   True)`, `DiagnosticSink`; page `/accounts/<id>/diagnostic`; CLI
   `paperwoob account diagnose`. Aligned with spec 4.7 on 2026-11-30 (HTTP
   capture on explicit option, archive in `/tmp` for one hour) and WM-61
   (bug report) added.
7. **Done (2026-11-30).** Modules page per Figma 8:114
   (`web/routes/modules_pages.py`, `modules.html`, `module.html`):
   repository card, global policy, installed / catalogue / repositories
   tabs, module history, per-module page (policy, update, rollback,
   restore, removal); third-party signed repositories behind
   `PAPERWOOB_ALLOW_CUSTOM_REPOSITORIES` and re-authentication (WM-12).

## Decisions taken during J4 (delegated by the maintainer, 2026-11-30)

No new environment variable: these are security choices with a single safe
setting. The existing `PAPERWOOB_WOOB_UPDATE_POLICY` and
`PAPERWOOB_WORKER_SANDBOX` (also applied to `gpgv`) are reused.

- The index signature `modules.list.sig` is required and checked, although
  woob never checks it. A third-party signed repository without it would be
  refused (to revisit in step 7).
- Repository downloads (main process) honour `HTTPS_PROXY`/`ALL_PROXY` like
  the workers (ES-51); `NO_PROXY` is ignored (repositories are public).
- `gpgv` runs through `paperwoob.sandbox.confined_exec`: limits, Landlock
  (read-only work files, private writable home, no TCP), minimal
  environment, timeout.
- The catalogue lives in `catalogue_entries` (one row per repository and
  module), so several repositories can offer the same module (WM-14:
  highest `priority` wins, then the most recently added repository).
  `modules` only holds installed modules.
- A signed index older than the last accepted one is refused (replay).
- Keyring rejections are recorded in `module_events` with the module name
  `*` (repository-wide), plus the audit trail. The keyring accepted at each
  refresh is kept in `/data/woob/keyrings/<sha256>.gpg` and checked against
  the pin again whenever it is read (offline rollback and restore).
- Installing a module installs its missing dependencies first (like woob);
  installed dependencies are not updated. Reinstalling the same version is
  allowed (repair) and recorded as `install`.
- Archives of the current and previous versions only are kept in
  `/data/woob/archives/<module>/`.
- The integrity manifest covers every file, bytecode included; installation
  drops `__pycache__` and `*.pyc` from archives.
- Swaps use `renameat2(RENAME_EXCHANGE)` on Linux (two renames elsewhere or
  on filesystems without it, repaired at the next operation). One operation
  at a time (`.operation.lock`); swaps and their database update hold
  `.swap.lock` exclusively, integrity checks hold it shared (30 s wait).
- Effective policy: the module's own (`auto`, `notify`, `frozen`) or the
  global one (`auto`, `notify`, `off`). Automatic checks update `auto`
  modules only and are skipped entirely when everything is `off`/`frozen`;
  an administrator's "update" updates every module except frozen ones; a
  frozen module cannot be updated even by hand.
- A rollback freezes the module so the next check does not bring the faulty
  version back; `restore` reinstalls the installed version from its archive.
- `remove` refuses a module used by an account or needed by another
  installed module.
- Integrity checks cover the whole installed modules directory (a worker
  can import any module in it): any altered module or unexpected entry
  (e.g. `woob_modules/__init__.py`) refuses every worker. A tampered module
  stays refused until restored, reinstalled or removed, even if its files
  come back. Checked before each worker start and at server startup.
- Modules page: installing, updating, rolling back, restoring, removing a
  module and adding, enabling, disabling or removing a repository need a
  re-authentication (they change the code workers run); "Check now" and
  policies do not. Operations run synchronously in the request.
- The global update policy follows EF-65: `PAPERWOOB_WOOB_UPDATE_POLICY`
  when set (shown locked), otherwise the interface choice (setting
  `modules.update_policy`), default `auto`.
- Third-party repositories (WM-12): https URL, keyring SHA-256 pinned at
  creation, signed index required, priority -100..100. Unsigned local
  directories (WM-13) stay a command-line, development-only feature
  (`--modules-dir` with `PAPERWOOB_ALLOW_UNSIGNED_REPOSITORIES`): the page
  only states whether they are allowed (validated by the maintainer on
  2026-11-30).
- Module versions (`YYYYmmddHHMM` stamps) are displayed as
  `YYYY-MM-DD HH:MM`.
- WM-25: every worker using the installed modules (synchronisations,
  interface, CLI, parameter reads) holds `.swap.lock` shared for its whole
  run (`modules_in_use`); swaps take it exclusively and give up after 5 s
  ("try again when it ends"), so the J5 scheduler retries automatic
  updates. After a change, enabled accounts in `module_error` or
  `module_tampered` that store all their secrets are run again
  (`accounts_to_relaunch`; the J5 scheduler must call it too).
- WM-26/WM-10 alerts: `alert.woob_modules` (altered modules, cleared when a
  check passes) and `alert.woob_keyring` (kind = repository URL, cleared by
  a successful refresh of that repository); shown in the dashboard notice
  and as a dot on "woob modules".
- WM-12: no fingerprint typing: the keyring presented by the repository is
  downloaded, its SHA-256 shown, and pinned only with the confirmation box;
  the refresh that follows must present the same keyring.
- WM-20 icons (ES-28): fetched lazily from the winning repository, accepted
  only as PNG (signature, IHDR, ≤ 512 px, ≤ 64 KiB), cached under
  `/data/woob/icons` (negative cache `.none`), served with `image/png`,
  `nosniff` and a sandbox CSP.
- WM-34: `accounts.review_fields` (migration 0006) lists the parameters to
  point out in the form; values of parameters the module no longer declares
  are erased at the review.
- Parameter review (WM-34) compares keys only (kind, required, secrecy,
  choices), never values: an account is flagged when a new required
  parameter is missing, or a parameter it sets was removed or changed.
  Synchronisations are not blocked (the module's own validation still runs
  in the worker); editing the account clears the review, as before.
- Diagnostic runs are simulations (nothing downloaded or delivered, no
  Paperless needed) with woob DEBUG logs and, only on explicit option
  (WM-60), woob's own HAR capture
  (`woob.tools.log.settings['responses_dirname']`, worker private dir).
  Capture cleaning masks known secrets in raw/URL/JSON forms, cookies,
  authorization headers and every name matching
  pass/token/secret/session/otp/pin/code/key…, and drops binary bodies;
  text bodies are kept (that is what module maintainers need), so the
  archive contains personal data — stated on the page and in its README.
  Archives are files in a private `/tmp` directory (2 at most), deleted at
  download or after one hour (WM-60); starting and downloading need a
  re-authentication and are audited. DEBUG lines never reach the service log
  or the stored run log.
- Bug reports (WM-61): for module errors, the run keeps the exception type
  and a traceback reduced to frame locations and source lines (paths
  shortened, every exception message dropped); the account page links to a
  read-only report and to woob's tracker (URL from woob's package
  metadata). Migration 0005 (`runs.bug_report`).

## J4 end-of-milestone review (2026-11-30)

- Tools: ruff, mypy, bandit, semgrep, hadolint, gitleaks (one false positive,
  the public woob key fingerprint, in `.gitleaksignore`), trivy (unfixed
  base-image CVEs assessed in `docs/threat-model.md`), `check-image.sh`,
  `hardened-run.sh`: clean.
- Manual review (independent agent): no critical or high finding; the 4
  medium and 10 low findings were fixed with tests:
  - turning `PAPERWOOB_ALLOW_CUSTOM_REPOSITORIES` off now disables existing
    third-party repositories (startup, every catalogue entry point) and
    `refresh_repository` refuses them;
  - module archives are bound to the signed index version: the newest file
    time must match the announced `YYYYmmddHHMM` stamp within ±14 h (woob
    builds the stamp the same way), which stops validly signed downgrades;
  - bug reports keep only frames, one source line and markers per frame,
    and exception types (multi-line messages and notes dropped);
  - diagnostic cleaning masks sensitive query parameters anywhere (headers,
    pages, log lines) and every leaf under a sensitive JSON key;
  - smaller memory bounds for diagnostics, bounded stderr line reads,
    `RecursionError` handled, busy modules no longer abort
    `update_modules`, fresh rows for integrity checks, files swapped back
    when the database update fails, disabled accounts left alone, SOCKS
    proxies refused cleanly, no second rollback to a faulty version,
    authentication before account lookups, alerts and icon cache cleared.

## J5 plan (prepared 2026-11-30)

Spec sections 5.4 (EF-30..38), 5.6 (EF-50..54), 5.8 (EF-70..72), 5.9
(EF-80..82), ES-04, ES-23, ES-24, ES-31, ES-42, ES-43, and the items left by
J4 (WM-23 automatic checks, WM-25 relaunch, WM-26 daily check).

1. **Done (2026-11-30).** Scheduler (APScheduler 3, cron triggers): global
   schedule editable in the settings unless `PAPERWOOB_SCHEDULE` is set
   (EF-65), per-account schedule (EF-30), random delay per account up to the
   jitter (EF-38), next runs on the dashboard (EF-60); daily maintenance:
   integrity (WM-26), module updates by policy and relaunch (WM-23, WM-25),
   Paperless rights (ES-31), retention purge (ES-43). `paperwoob.cron`,
   `paperwoob.scheduler`, `paperwoob.maintenance`.
2. **Done (2026-11-30).** Notifications (Apprise): URLs from the
   environment or the settings (encrypted), events toggled one by one, test
   button, no personal data, links from `PAPERWOOB_BASE_URL` (EF-70..72,
   ES-42). `paperwoob.notifications`.
3. **Done (2026-11-30).** Interactive login (Figma 6:97): "Log in" button,
   questions with fields or app validation, expiry after 10 minutes,
   answers never stored (EF-50..54). `paperwoob.interactions`,
   `web/routes/account_login.py`.
4. **Done (2026-11-30).** Token API: tokens on the security page (shown
   once, hashed, prefix, revocable, re-authentication), `POST /api/v1/sync`,
   `POST /api/v1/accounts/{id}/sync`, `GET /api/v1/runs/{id}`, rate
   limited, audited (EF-80..82, ES-04, ES-23, ES-30). `paperwoob.api_tokens`,
   `paperwoob.sync.batch`, `web/routes/api.py`.
5. **Done (2026-11-30).** End-of-milestone review (below).

## Decisions taken during J5 (delegated by the maintainer)

- APScheduler 3 numbers days of the week from Monday = 0 (`0 6 * * 1`
  would fire on Tuesdays): `paperwoob.cron` converts the crontab
  day-of-week field to day names. Expressions restricting both the day of
  the month and the day of the week are refused (crontab ORs them,
  APScheduler ANDs them).
- One job per account (global or own schedule) with the jitter on each, so
  accounts sharing a schedule start at different times; jobs are rebuilt
  from the database every minute and on schedule changes; next runs are
  stored in `accounts.next_run_at` for the dashboard.
- Scheduled runs skip accounts that wait for a human (disabled, invalid
  credentials, login required, action needed, configuration to review,
  module altered) and those asking for a secret at each connection.
- Daily maintenance at 03:20 (time zone `TZ`) plus the jitter: integrity,
  updates following the policies then relaunch, Paperless rights, purge of
  run logs, audit entries and expired questions. Each task is independent.
- ES-24: unfreezing a module needs a re-authentication.
- Section 10 backoff: after 3 failures in a row, a scheduled run waits
  1 h, 2 h, 4 h... (7 days at most) after the last attempt; manual and API
  runs are not delayed.
- Notifications are detected, not pushed: every minute and after each run,
  `notifications.detect` compares accounts (status, failures over the
  threshold), alerts (`alert.woob_modules`, `alert.woob_keyring`), modules
  waiting for approval (`notify` policy) and finished runs with the state
  stored in `notifications.state` (not audited). Runs from the CLI are
  covered too; a problem is notified once (a run in progress keeps the
  previous state); the first check only records. Events of one check make
  one notification, in the interface language.
- Notification texts: account name, event, counts, module names, link;
  never `status_message` (website text). Default events: all but the import
  summary; failure threshold 3 (2..50).
- Notification addresses: re-authentication to save or remove (they hold
  tokens), never shown again; refused when a query parameter names a file
  or template (`template`, `keyfile`, `pgpkey`, `attach`, or a value
  starting with `/`, `~`, `\`, `file:`): some Apprise services read local
  files named in the URL. Apprise is used without plugin paths, with
  memory-only storage, secure logging and a 30 s service timeout. Its
  requests honour `HTTPS_PROXY` like the rest.
- The test button sends to the saved addresses only, 5 tests then a
  progressive lockout (shared limiter).
- Interactive login: "Log in" queues an ordinary (manual) run with an
  interaction handler; the login window polls the server every 2 s (HTMX)
  until a question or the end of the run; the page behind it is `inert`.
  A question is stored (kind, website message, field specs) only while a
  run waits for it; answers stay in memory (`InteractionBroker`) and are
  only audited as "answered". Unanswered questions expire after 10 minutes,
  cancelled ones at once; both end the run with "login required". Rows left
  by a previous process are deleted at start-up.
- The worker's wall-clock limit is paused while a question waits (at least
  2 minutes are left after an answer); its CPU limit is unchanged.
- A refused answer (invalid credentials whose bad fields are all fields the
  website asked during the run) gives "login required", not "invalid
  credentials" (the fake module and real modules report a wrong code so).
- The login button replaces "Synchronise now" when the account needs a
  login; otherwise it sits in the account card ("Interactive login").
- API tokens: `pwb_` + 8 hex (the stored, unique `prefix`) + `_` + 32
  random bytes in URL-safe base64; SHA-256 of the whole token stored (256
  bits of entropy: no slow hash needed); unknown prefixes compared against a
  dummy hash. 50 active tokens at most. Shown once on a page rendered by the
  creation request (like recovery codes).
- API runs are created `queued` before being handed to the runner (the API
  answers with their id); a run that cannot start ends `cancelled` with the
  reason in its log. `POST /api/v1/sync` creates a global run
  (`account_id` NULL) whose children (`runs.parent_id`, migration 0007) are
  the accounts a schedule would start (enabled, not waiting for a human, no
  secret asked at each connection, not already queued); it ends with the
  last child: succeeded, partial or failed, counters added up plus
  `accounts`, `failed_accounts`, `cancelled_accounts`.
- `POST /api/v1/accounts/{id}/sync` behaves like "Synchronise now": refused
  (409) when the account is disabled, asks secrets at each connection or is
  already queued; 503 while Paperless is not configured or its token is
  refused. Errors are JSON (`{"error": ...}`), including 404/405 under
  `/api/`.
- ES-23 for the API: refused tokens count as failures per client address
  (shared progressive limiter); each token may start 10 synchronisations
  and read 120 times per minute (in-memory sliding window, 429 with
  `Retry-After`).
- ES-30: token creation, revocation, refusals and synchronisations are
  audited (with the token prefix); reading a run only updates
  `last_used_at` (a polling client would flood the audit trail).
- At start-up the server closes runs left by the previous process: queued
  ones are cancelled, ones started more than twice the worker time limit
  ago fail (a recent one may belong to a command-line run), and global runs
  end with their children.
- A run waiting for an answer shows `waiting_interaction`.

## J5 end-of-milestone review (2026-11-30)

- Tools: ruff, mypy, bandit, semgrep, hadolint, gitleaks, trivy (no fixable
  HIGH/CRITICAL), `check-image.sh`, `hardened-run.sh` (now also checks that
  the scheduler starts and the API wants a token), Linux test run: clean.
  The pass found the log formatter masking the first word of messages of
  `paperwoob.auth.*` loggers (logger name read as a `key: value` pair):
  only the message, exception and stack are masked now.
- Manual review (independent agent): no critical or high finding; the 3
  medium and 7 low findings were fixed with tests:
  - runs closed at start-up: every queued or started run of the previous
    server (`runs.by_server`, migration 0008), restoring the status the
    account had before (`runs.previous_status`); command-line runs only
    when older than twice the worker limit. At shutdown, runs waiting for an
    answer are cancelled and runs stop following Paperless tasks, so the
    process exits within Docker's grace period;
  - notification addresses turning TLS verification off (`verify=no`) are
    refused (ES-52), `PAPERWOOB_APPRISE_URLS` included, checked at start-up;
  - the file-reading check reads parameters as Python and as Apprise parse
    them (`#`, `;`), refuses `subfile`, `pgppub`, `pgpprv`, values that look
    like local paths (except `path=`), and inspects the instantiated service
    (attachments such as templates);
  - storing next runs no longer touches `accounts.updated_at` (it dates the
    sync lock); interactive runs refresh it after each answer;
  - cron day ranges follow cronie (`7-7` is Sunday, `1/2` is `1-7/2`, a
    range must not go backwards) and expressions that never run are refused;
  - each maintenance task rolls back on failure;
  - the login window follows its own run (created queued, `?run=`) and
    reports a failed run even when the account status is unchanged;
  - API requests without a token, or from a web page
    (`Sec-Fetch-Site` cross-site or same-site, answered 403), are not counted
    as guesses (no lock-out of clients sharing the address, no audit row);
  - a global run whose child disappeared with its account still ends;
  - Apprise bound `>=2.3,<3` (the version whose behaviour was verified).
  Also from the review's notes: messages stored for interactive logins are
  translated when shown; the login window is not redrawn while nothing
  changes (204, focus kept); a failed notification delivery is tried again
  at the next checks (5 attempts) and no write transaction is held while
  sending; unknown stored event names are ignored; module updates refused
  because modules were busy are tried again every 30 minutes (4 times,
  WM-25); a scheduled run missed while paperwoob was stopped is caught up
  once at start-up (accounts never synchronised excepted); tokens in the
  host part of notification URLs are masked; the address field is no longer
  truncated silently.

Points left open at the end of J5, settled as "best and practical" by
delegation of the maintainer (2026-11-30):

- The global API synchronisation keeps the scheduler's choice of accounts
  (no account waiting for a human, none asking secrets at each connection).
- Token use is audited without flooding: synchronisations every time, run
  reads once per token and per hour (`api.token_used`).
- A scheduled run missed while paperwoob was stopped is caught up once.

## Decisions taken during J6 (delegated by the maintainer)

- ZAP baseline (spec 12.1) runs twice against the hardened container: the
  public pages, then the whole interface with an administrator session
  created through the setup wizard (`scripts/zap_session.py`). It is driven
  by an automation plan (`scripts/zap_plan.py`): the spider follows links
  only (forms neither processed nor posted: the packaged baseline posted
  them, logging the session out and submitting settings), and the script
  fails if the service log shows any state-changing request. Every alert
  fails the job except the rules listed with their reason in
  `tests/zap/rules.tsv` (informational rules, reflected values that are
  escaped, session addresses shown on purpose). ZAP image pinned by digest.
- Its only real finding, the missing `Cross-Origin-Embedder-Policy`, was
  added (`require-corp`: every resource is served by paperwoob).
- Secret-leak test (criterion 9): one pass through the interface, workers,
  interactive login, notifications and API with generated secrets, then a
  search in `/data` files, the log as written by the service, every HTTP
  response, the notifications sent and the command line and environment of
  every process started; the API token is allowed only on the page that
  shows it once. The e2e test against Paperless also searches `/data` and
  the command output of the hardened deployment.
- Browser tests: Playwright (dev dependency) drives Chromium against the
  real server (uvicorn in a thread, simulated Paperless, fake module
  installed); any console error (CSP violations included) or HTTP error of a
  page or resource fails a test. Skipped without Chromium, required in CI
  (`PAPERWOOB_BROWSER_TESTS=required`, dedicated job).
- README screenshots are produced by `tests/test_browser.py`
  (`PAPERWOOB_SCREENSHOTS=docs/screenshots`), so they follow the interface.
- NAS guides follow each platform's documentation and say they were not
  checked on real hardware; the tested-modules page only claims what was
  done (installations of `bouygues`, `payfit`, `ameli`); real accounts are
  the maintainer's part of the acceptance checklist.
- Release: the tag `vX.Y.Z` runs the whole CI (`ci.yml` is reusable), then
  a job in the `release` environment builds amd64 and arm64 with QEMU,
  refuses an existing `X.Y.Z`, pushes `X.Y.Z`, `X.Y` and `latest`, signs
  with cosign keyless, attests provenance and SBOM (GitHub attestations,
  pushed to the registry), and creates the release with the changelog
  section, the digest, the compressed sizes and the SPDX file. No
  third-party action beyond Docker's, Sigstore's and GitHub's own; all
  pinned by SHA after checking them with the GitHub API, preferring
  releases older than seven days (Renovate's cooldown).
- PK-06: base image fixes arrive through Renovate's weekly digest updates;
  `weekly.yml` rescans the latest published image and opens an issue asking
  for a patch release, rather than tagging releases automatically (tags
  stay a human, protected action).
- They found two interface bugs, fixed: the menu made every page scroll
  sideways on a phone (EF-67), and modules without an icon showed a broken
  image (a transparent pixel is served instead; unknown modules stay 404).

## J6 plan (prepared 2026-11-30)

Spec 11 (PK-01..08), 12.1 (ZAP, Playwright, secret-leak test), 12.2
(acceptance criteria 1–11), 13.1 (J6), ES-53, ES-60..62, CT-11, CT-12.

1. **Done (2026-11-30).** J5 leftovers and ES-53: hourly audit of token reads; TOTP mandatory
   when the interface sits behind a reverse proxy in local mode (decision
   14.2); checklist statuses brought up to date.
2. **Done (2026-11-30).** Hardening pass: secret-leak test (criterion 9)
   and OWASP ZAP baseline scan of the hardened container (script + CI
   job); findings fixed. `tests/test_secret_leaks.py`,
   `scripts/zap-baseline.sh`, `tests/zap/rules.tsv`.
3. **Done (2026-11-30).** Interface tests in a real browser (Playwright,
   CI): setup wizard, account creation, 2FA flow, module management, phone
   layout. `tests/test_browser.py`.
4. **Done (2026-11-30).** Translations: a test that catches untranslated
   template text; review of the French wording (independent agent: 42
   corrections, terminology aligned on Paperless-ngx's own French:
   « étiquette », « réauthentification », « dossier », « processus »).
5. **Done (2026-11-30).** Documentation: README (presentation,
   screenshots, installation, configuration, 2FA FAQ, security summary),
   configuration reference, API guide, hardening (reverse proxy, egress
   proxy, backups and key), NAS guides (Synology, Unraid, TrueNAS), tested
   modules, acceptance checklist for the maintainer (criterion 3), release
   verification. `docs/`.
6. **Done (2026-11-30)**, except the version bump, done at publication.
   Release engineering: release workflow (multi-arch, SBOM, provenance,
   cosign keyless signature, GitHub release with image size), weekly
   rebuild and scan. `.github/workflows/release.yml`, `weekly.yml`.
7. **Review done (2026-11-30)**, below. **Published (2026-11-30)** at the
   maintainer's request, see "Publication" below. Left for him: the manual
   acceptance checks (docs/acceptance.md, criterion 3 with real accounts,
   arm64 start-up) and the NAS guides on real hardware.

## J6 end-of-milestone review (2026-11-30)

- Tools: ruff, mypy, bandit, semgrep, gitleaks, actionlint, shellcheck,
  pip-audit, Renovate config validator, trivy (no fixable HIGH/CRITICAL),
  `check-image.sh`, `hardened-run.sh`, `e2e-paperless.sh`, ZAP baseline,
  Linux test run: clean. The Linux run showed browser tests failing instead
  of skipping where Playwright's driver cannot start: fixed.
- Manual review (independent agent): 1 high, 2 medium, 10 low findings,
  all fixed with tests or documentation:
  - **high**: TOTP "mandatory" behind a reverse proxy was only a redirect
    after login; `require_user` now sends every request but the enrolment
    (and logout) to it while TOTP is off, setup and existing sessions
    included (tests for a fresh setup and an upgrade);
  - the egress-proxy example left a direct route to the Internet (every
    network of paperwoob must be internal) and the reverse-proxy example
    trusted a whole network (a single proxy address now, and only the
    authenticating proxy in proxy mode);
  - release: the image is pushed by digest, scanned on both platforms,
    checked, signed, attested and verified like `docs/verify.md` before it
    gets its version tags; the immutability check fails closed; build tools
    pinned by digest and tracked by Renovate (regex manager), with the ZAP
    image; `actions/attest` replaces the deprecated `attest-sbom`;
  - ZAP: reports never include the plan (session cookie), sticky working
    directory, each scan checked for state-changing requests on its own;
  - secret-leak test: TOTP secret and recovery codes, session cookie,
    base64 forms, workers' explicit environment; e2e: stderr searched too;
  - browser tests: pre-bound socket, server stop checked, error listeners
    on the phone test; worker isolation claims qualified (database only
    unreadable with Landlock); Unraid key kept off the flash drive; icon
    placeholder cached one hour; single config error for a bad
    `REQUIRE_TOTP`; API docs (503 `unavailable`, any run readable);
    checklist header and PK rows.

## Publication (2026-11-30)

- Pushed to `github.com/Dim145/paperwoob` (public) after a last check:
  gitleaks on the whole history, no private path, name or e-mail address
  in the tree, commits authored with the GitHub no-reply address.
- Repository settings (gh): private vulnerability reporting, secret
  scanning and push protection, Dependabot alerts (updates stay with
  Renovate), Actions' default token read-only, rulesets "Main branch" (no
  deletion, no force push) and "Version tags" (`refs/tags/v*`: creation,
  update and deletion reserved to administrators), environment `release`
  limited to `v*` tags. Wiki off, topics and description set.
- The first CI run found one bug hidden by Docker Desktop: the hardened run
  copied the fake modules under `umask 077`, unreadable by the container
  user on Linux (fixed). CodeQL raised 15 `py/path-injection` alerts on
  module names: they were all validated, but `$` accepted a final newline,
  so every validation pattern now ends with `\Z`, and `installed_module()`
  validates too; the alerts were then dismissed as false positives with
  that justification (CodeQL does not model the regex guard).
- Release 1.0.0: tag `v1.0.0` (annotated), release workflow green on its
  first run; image `ghcr.io/dim145/paperwoob:1.0.0@sha256:bd98ef3b…256a`
  (also `1.0` and `latest`), 85 MiB (amd64) / 84 MiB (arm64) compressed,
  pulled anonymously (the package is public), cosign signature and GitHub
  attestations verified from outside like `docs/verify.md`. cosign-installer
  installs cosign 3, whose bundle format cosign 2 cannot find:
  `docs/verify.md` now asks for cosign 3.

## 1.0.1 (2026-12-01)

First real accounts (maintainer): `bouygues`, `payfit` and `scaleway` fail,
all three in the modules (details in `docs/woob-notes.md`, "First real
accounts"; status in `docs/modules.md`): bouygues' OAuth callback moved
(fixed upstream on 2026-11-08, not published), PayFit's API answers 403 to
everything, Scaleway's API returns `null` due dates. Found on the way and
fixed: `redact()` did not mask one-time credentials in addresses (`code`,
`ticket`, `SAMLResponse`, `sig`...) outside diagnostics, although modules
and `requests` connection errors quote addresses in messages; bug reports
dropped the HTTP status (woob's messages are `403 Client Error: Forbidden`,
without URL): kept as `ClientError: HTTP 403`.

## 1.0.2 and 1.0.3 (2026-12-30)

1.0.2: urllib3 2.8.1 and updated base images; Pillow 13.0.0 assessed in
`docs/threat-model.md` (pip-audit ignores CVE-2026-137940 until 13.1.0).
1.0.3: the form adding a repository keeps what was typed when it is refused;
refusals and failed module operations are written to the service log, with
`%r` and never with an address that may hold credentials.

## Module store (decided and published on 2026-12-30)

Separate repository `github.com/Dim145/paperwoob-modules` (local clone next to
this one), served at `https://dim145.github.io/paperwoob-modules/`: a signed
woob repository with a few modules only, those fixed in woob's git but not in
its official store (`bouygues`) or patched by us (`scaleway`, `payfit`). `payfit`
is a rewrite (Auth0 login with a code, current API), checked with a real
account on 2026-12-30; `scripts/try-module.sh MODULE` there tries
a module with a real account before it is published.

- paperwoob does **not** read woob's git directly: commits carry no single
  project key (CT-02) and `master` targets a newer core. The store follows that
  git twice a month (1st and 15th, or by hand) through a reviewed pull request.
- Used like any third-party repository (WM-12):
  `PAPERWOOB_ALLOW_CUSTOM_REPOSITORIES`, priority above 0. Its version hides
  the official one, so modules leave it once woob publishes the same files.
- The signing key lives in a GitHub environment (`signing`) approved by the
  maintainer; the job that uses it never runs module code.
- When the woob version of the image changes, change it there too
  (`pyproject.toml`).
- Keyring SHA-256:
  `11f07768431786c3287c5ec3f707223c115320d64cfb001bc096a5fb0f3b28f5`.
- The published store was checked with paperwoob's own code (HTTPS, `gpgv`,
  installation, worker, integrity). `payfit` and `scaleway` work with real
  accounts (2026-12-30); `bouygues` is still to be tried. Both fixes are
  proposed to woob (merge requests 1184 and 1185): once merged and published
  there, remove the modules from the store.

## Verified Paperless facts: `docs/paperless-notes.md`

## Verified woob facts (details in `docs/woob-notes.md`)

- woob silently **skips signature checks without `gpg`/`gpgv`** → image ships
  `gpgv`; installs must fail closed.
- woob trusts a new keyring on first use (SHA-1 prompt, auto-accepted when
  non-interactive) → paperwoob pins the keyring SHA-256 and refuses mismatches.
- woob extracts module tarballs with `tarfile.extractall()` without a filter →
  paperwoob must verify, then extract with the `data` filter in staging.
- `Woob(workdir=..., datadir=...)` accepts explicit directories (WM-03).

## graphify

This project has a knowledge graph at `graphify-out/` with god nodes,
community structure and cross-file relationships.

- For codebase questions, first run `graphify query "<question>"` when
  `graphify-out/graph.json` exists. Use `graphify path "<A>" "<B>"` for
  relationships and `graphify explain "<concept>"` for focused concepts.
- If `graphify-out/wiki/index.md` exists, use it for broad navigation.
- Read `graphify-out/GRAPH_REPORT.md` only for broad architecture reviews.
- After modifying code, run `graphify update .` (AST-only, no API cost).
