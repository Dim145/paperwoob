# Changelog

All notable changes to this project are documented in this file. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project
uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.0.3] - 2026-12-30

### Fixed

- Adding a module repository: when the address is refused, the form keeps it
  (and the priority), and the reason is written to the service log. An
  address with an invisible character shows an error instead of a server
  error.
- The reason of a failed module operation (installation, update, rollback...)
  is also written to the service log.

### Added

- Documentation of an optional signed store for modules that woob fixed but
  has not published yet, or that are patched meanwhile
  (`docs/modules.md`, "Additional store").

## [1.0.2] - 2026-12-30

### Security

- urllib3 2.8.1 (was 2.8.0). A website visited by a worker, or a
  notification server, could make paperwoob use memory without limit: with
  a negative chunk size (CVE-2026-141414) or with a small response made of
  several gzip members (CVE-2026-141413). Workers are stopped by their own
  memory limit; for notifications, only the memory limit of the container
  applied. The two other issues fixed by this version (CVE-2026-141412,
  CVE-2026-141415) do not concern paperwoob.
- Base images updated: OpenSSL 3.5.10 (CVE-2026-107494, CVE-2026-124709) and
  glibc 2.41-12+deb13u6 (CVE-2026-136270), reported by the weekly scan of
  1.0.1. paperwoob was not exposed: it does not use QUIC, and the glibc issue
  needs a setuid program, which the image does not contain.
- The two known vulnerabilities of Pillow 13.0.0, which have no fixed
  release yet, are assessed in `docs/threat-model.md`: the bundled Brotli
  1.2.0 (CVE-2026-111497) and `ImageMath` (CVE-2026-137940). Neither
  paperwoob, woob nor its official modules reach the vulnerable code.

### Fixed

- In rare cases, a response made of several gzip members was read with
  repeated data (same urllib3 fix), which could corrupt a downloaded
  document.

## [1.0.1] - 2026-12-01

### Security

- Log and message masking also covers address parameters with a
  credential-like name (`code`, `ticket`, `SAMLResponse`, `sig`, `key`,
  `nonce`…), in query strings, fragments and matrix parameters: one-time
  login codes and tickets quoted by a module or by a connection error no
  longer reach the run messages, run logs or service log in clear. This
  masking was only applied to diagnostic archives.

### Changed

- Bug reports keep the status code of HTTP errors (`ClientError: HTTP
  403`), still without the message, so that woob's maintainers can tell a
  closed API from a moved page.

### Fixed

- `docs/verify.md` asks for cosign 3: release signatures use Sigstore's
  bundle format, which cosign 2 does not find.
- The reference Compose file names a published image by its digest instead
  of a placeholder.

## [1.0.0] - 2026-11-30

First public release. paperwoob logs in to customer portals with woob
modules, downloads the new documents and files them into Paperless-ngx,
classified and never twice, from a hardened container with a web interface
(English and French): woob module management with signature and integrity
checks, schedules, interactive two-factor logins, notifications, a token
API, and signed multi-architecture images with SBOM and provenance. The
sections below list everything by milestone.

### Changed — J6

- TOTP is mandatory for the local login as soon as
  `PAPERWOOB_TRUSTED_PROXIES` is set (interface behind a reverse proxy,
  decision 14.2, ES-53); `PAPERWOOB_REQUIRE_TOTP=false` is then refused.
  Whenever TOTP is mandatory, every page leads to its enrolment until it is
  enabled, existing sessions included (before, only the login redirected).
- API token use is audited: run reads once per token and per hour
  (`api.token_used`), synchronisations every time.
- Responses carry `Cross-Origin-Embedder-Policy: require-corp`.
- Phones: the menu no longer makes every page scroll sideways (EF-67).
- Modules without an icon show nothing instead of a broken image.

### Added — J6 (hardening, translations, documentation, release)

- Secret-leak test (spec 12.1, acceptance criterion 9) through the
  interface, the workers, the interactive login, the notifications and the
  API; the end-to-end test against Paperless also searches `/data` and the
  output of the hardened deployment.
- OWASP ZAP baseline scan of the hardened container, public pages then the
  whole interface as administrator, in CI (`scripts/zap-baseline.sh`).
- Release workflow: multi-architecture image signed with cosign (keyless),
  SBOM and provenance attestations, immutable version tags, GitHub release
  with the image size; weekly scan of the latest release (PK-01, PK-04 to
  PK-06).
- Documentation: README with screenshots and FAQ, configuration reference,
  API guide, hardening guide (reverse proxy, authenticating proxy, egress
  proxy, notifications, updates), NAS guides (Synology, Unraid, TrueNAS
  SCALE), tested modules, acceptance checklist, release verification.
- Interface tests in a real browser (Playwright, Chromium; spec 12.1):
  setup wizard, account creation and synchronisation, the 2FA window,
  module pages, phone layout and dark theme. New development dependency:
  Playwright.

### Added — J5 (schedules, 2FA, notifications, API)

- Scheduled synchronisations (EF-30, EF-38): a global cron schedule, set in
  the settings unless `PAPERWOOB_SCHEDULE` fixes it, which each account can
  replace; every account starts at a random delay up to
  `PAPERWOOB_SCHEDULE_JITTER`; the dashboard shows the next runs. Crontab
  semantics are kept (APScheduler 3 numbers week days from Monday).
- Daily maintenance: module integrity (WM-26), module updates following the
  update policies, then the accounts whose module was failing run again
  (WM-23, WM-25), check of the Paperless token rights (ES-31), purge of run
  logs and audit entries past their retention (ES-43).
- New runtime dependency: APScheduler 3 (spec 3.2).
- Unfreezing a module now asks for the password again (ES-24).
- Scheduled runs of an account failing again and again (website unavailable)
  wait longer and longer after the third failure: 1 h, 2 h, 4 h... up to
  7 days after the last attempt (section 10).
- Notifications through Apprise (EF-70 to EF-72): addresses from
  `PAPERWOOB_APPRISE_URLS` or the settings (stored encrypted, never shown
  again, re-authentication to change), each event enabled separately (login
  required, credentials refused or action needed, N failures in a row,
  module failing or altered, repository keyring refused, module updates
  waiting for approval, documents imported), a test button, in the interface
  language. Events are detected from the database every minute and after
  each run, and notified once; several events make one notification. No
  personal data: account name, event, counts and a link built from
  `PAPERWOOB_BASE_URL` (ES-42). Addresses that would make Apprise read a
  file or a template are refused.
- Interactive login (EF-51 to EF-54, Figma 6:97): a "Log in" button runs
  the account interactively and opens a window over its page; the website's
  questions appear there (fields to fill, or "I have validated" for a
  validation in an app). Answers go to the waiting run in memory only; a
  question expires after 10 minutes (or when cancelled) and the account goes
  back to "login required". A refused code means "login required", not
  "credentials refused". The worker's time limit is paused while a question
  waits. The session obtained is reused by the next scheduled runs (EF-53);
  a CAPTCHA puts the account in "action needed" with an explanation (EF-54).
- Token API (EF-80 to EF-82): `POST /api/v1/sync` (every account a
  schedule would start, as one global run), `POST /api/v1/accounts/{id}/sync`
  and `GET /api/v1/runs/{id}`, with `Authorization: Bearer` and a token of
  scope `sync`. The answer comes at once with the run id; run states carry
  ids, statuses, dates and counters only. Tokens (ES-04) are created and
  revoked on the security page (re-authentication), shown once, stored as a
  SHA-256, identified by their `pwb_…` prefix; refused tokens are blocked
  progressively per address, and each token has a budget per minute
  (ES-23); use is audited (ES-30). Migration 0007: `runs.parent_id`.
- Runs left queued or running by a previous process are closed at start-up
  (every run of the previous server, migration 0008), and the account
  statuses they held are restored; at shutdown, runs waiting for an answer
  are cancelled and runs stop following Paperless tasks.
- A scheduled run missed while paperwoob was stopped happens once at
  start-up; module updates refused because modules were in use are tried
  again every 30 minutes.
- Notification addresses that turn off TLS verification are refused, the
  environment variable included; the file-reading check follows Apprise's
  own parsing; failed deliveries are tried again.
- API requests without a token or coming from a web page are not counted
  against the client address.
- Log lines keep their logger name unmasked (`paperwoob.auth.*` lost the
  first word of their message).
- Validation patterns (module names, API tokens, TOTP codes, durations,
  hosts…) no longer accept a trailing newline (`\Z` instead of `$`), and
  module names are checked before any file path is built from them
  (CodeQL, py/path-injection).
- New runtime dependency: Apprise (spec 3.2), with markdown, PyYAML,
  requests-oauthlib and oauthlib (about 16 MB, mostly Apprise's service
  plugins).

### Added — J4 (woob management)

- Signed repositories (WM-10, CT-02): `paperwoob.modules` downloads
  `trusted.gpg` and `modules.list` over HTTPS only (certificate checked, no
  redirect, no content encoding, bounded sizes), refuses a keyring whose
  SHA-256 differs from the pinned one before `gpgv` ever reads it, and
  requires a valid signature of the index — which woob itself never checks.
  Nothing is downloaded when `gpgv` is missing. Repository downloads honour
  `HTTPS_PROXY`/`ALL_PROXY` like the workers (ES-51).
- Catalogue (WM-20, WM-14, WM-02): the verified index is parsed defensively
  (bounded, every value validated, invalid sections skipped) and stored per
  repository in the new `catalogue_entries` table (migration 0003); the
  enabled repository with the highest priority wins for a module; modules
  whose `woob_spec` excludes the woob core are marked as needing another
  woob version. A signed index older than the last one accepted is refused
  (replay), and keyring rejections are recorded in `module_events` and the
  audit trail.
- Installation and update (WM-21..27): `paperwoob module refresh|list|install`.
  Each module tarball is verified with `gpgv` before being read, its members
  are checked while streaming (only files and directories below the module
  directory, bounded count and sizes), it is extracted with the `data`
  filter into a staging area on `/data`, the integrity manifest (SHA-256 of
  every file) is stored, the current and previous archives are kept for
  rollback, and directories are swapped with renames (an interrupted swap is
  repaired at the next installation). Missing dependencies are installed
  first; one installation runs at a time across processes.
- `packaging` is now a declared dependency (already required by woob) to
  evaluate `woob_spec` exactly as woob does.
- Update policies, freeze and rollback (WM-22..25): per-module policy
  (`inherit`, `auto`, `notify`, `frozen`) over `PAPERWOOB_WOOB_UPDATE_POLICY`;
  automatic checks update only `auto` modules and report the others; a
  frozen module is never updated until unfrozen. A rollback reinstalls the
  previous version from the kept archive, verified again with the keyring
  stored at the last refresh (works offline), and freezes the module.
  `restore` repairs the installed version from its archive; `remove`
  uninstalls a module no account or installed module needs. CLI:
  `paperwoob module update|policy|rollback|restore|remove|verify`.
- Integrity (WM-26): before each worker start and at startup, the whole
  installed modules directory is compared with the manifests; any change,
  bytecode included, or unexpected entry refuses the worker
  (`module_tampered`, account status “Module altered”) until the module is
  restored, reinstalled or removed.
- Directory swaps are atomic on Linux (`renameat2(RENAME_EXCHANGE)`, with a
  fallback to two renames) and happen under a lock that integrity checks
  share, so a worker never starts on a half-updated module.
- `gpgv` is confined like the workers (limits, Landlock, no network).
- Parameter evolution (WM-34): after an installation, update, rollback or
  restoration, the parameters the module declares are read in a confined
  worker (migration 0004 stores them) and compared with the previous
  version's; accounts whose configuration may no longer fit (new required
  parameter they lack, a parameter they set removed or changed in type,
  secrecy or choices) move to “Configuration to review” with the reasons,
  and an audit event.
- Diagnostic mode (spec 4.7, WM-60): from the account page (re-authentication
  required) or `paperwoob account diagnose NAME --output FILE`, a simulation
  runs with woob's DEBUG log and, only on explicit option
  (`--capture-http`), an HTTP capture (HAR). The archive is cleaned (known
  secrets in raw, URL- and JSON-encoded forms, cookies, authorization
  headers, password/token/code-like names, binary bodies), kept in `/tmp`,
  handed out once after a re-authentication and deleted at download or
  after one hour (the CLI writes a new 0600 file), and audited. DEBUG lines
  never reach the service log nor the stored run log. The page and the
  archive README warn that it contains personal data and may contain
  session tokens.
- Bug report (WM-61): for a module error, the account page prepares a
  report for woob's tracker (module and versions, exception type, traceback
  without any error message), to read before copying it.
- Log masking: a sensitive pair inside the value of a harmless one
  (`logger: password=x`) is now masked.
- woob modules page (Figma 8:114): official repository card (keyring
  fingerprint, last signed index), global update policy, installed modules
  with versions, accounts, integrity and policy, catalogue with search,
  repositories, module history, and a page per module (policy, update,
  rollback, restore, removal, accounts). Changes to the code workers run
  need a re-authentication. Third-party signed repositories can be added
  when `PAPERWOOB_ALLOW_CUSTOM_REPOSITORIES=true`. English and French.
- The global update policy can be chosen in the interface unless
  `PAPERWOOB_WOOB_UPDATE_POLICY` sets it (then shown locked, EF-65).
- Completed against section 4 of the specification:
  - no module update, rollback or removal while a worker uses the modules
    (synchronisations hold a shared lock for their whole run; an update
    gives up after a few seconds and says so), and accounts whose module was
    failing or altered run again after it changed (WM-25);
  - an altered module moves its accounts to “Module altered” at once and
    raises an alert shown on the dashboard, cleared once repaired; the module
    page offers to reinstall it from its repository (WM-26);
  - a refused repository keyring raises an alert too (WM-10);
  - choosing a website that is not installed yet when creating an account
    installs its module, after a re-authentication (WM-22);
  - after an update, the account form points out new or changed parameters
    and the values of removed ones are erased (WM-34, migration 0006);
  - the module page shows the document types, the declared parameters,
    the website, the capabilities and a link to woob's tracker (WM-21);
  - a third-party repository is added in two steps: its keyring
    fingerprint is shown, then pinned on explicit confirmation (WM-12);
    repositories show their type and number of modules, and their priority
    can be changed (WM-11, WM-14);
  - a permanent warning is shown while unsigned modules are allowed (WM-13);
  - the catalogue shows each module's status, installed version, accounts
    and icon; icons are not signed, so they are served only as checked,
    small PNG files (WM-20, ES-28); the dashboard counts the updates
    available (WM-23).

### Security — J4 review

- Third-party repositories are disabled as soon as
  `PAPERWOOB_ALLOW_CUSTOM_REPOSITORIES` is turned off, and never refreshed.
- A module archive must be the version announced by the signed index
  (newest file time), which stops downgrades with older signed archives.
- Bug reports drop multi-line exception messages and notes.
- Diagnostic archives also mask sensitive query parameters in headers, pages
  and log lines, and every value under a sensitive JSON key.
- Robustness: bounded memory for diagnostics and worker output lines, deep
  JSON handled, an update blocked by a running synchronisation no longer
  stops the others, files are put back if the database update fails, no
  second rollback to the faulty version, account pages require login before
  looking up the account.

### Added — J3 (web interface and its security base)

- Setup wizard behind a one-time installation token printed in the logs
  (EF-01, EF-02): administrator, optional or mandatory TOTP with recovery
  codes, Paperless connection with the token's rights checked.
- Authentication: argon2id passwords checked against an embedded list of
  common passwords, TOTP with replay protection, server-side sessions,
  progressive rate limiting, re-authentication for sensitive actions, CSRF
  protection on every state-changing request, proxy mode limited to trusted
  proxies, audit events (ES-20..30).
- Interface following the Figma design: dashboard, accounts (form generated
  from the module's parameters with a connection test, subscriptions,
  Paperless classification with live title preview), history with retry and
  ignore, run logs, settings (Paperless, type table, custom fields, tags,
  language) and security page. Light and dark themes, mobile layout, English
  and French.
- Background synchronisation and simulation started from the interface,
  including “Synchronise all” and secrets asked at each connection.
- New runtime dependencies (spec 3.2): Jinja2, argon2-cffi, pyotp, and segno
  for the TOTP QR code. HTMX 2.0.11 and the Atkinson Hyperlegible fonts (OFL)
  are vendored, checked against their npm integrity hashes. Forms are parsed
  without python-multipart.

### Added — after J2

- Support for the official `bouygues` woob module through a minimal,
  worker-only `jose` shim (unverified token reading only), instead of
  `python-jose`, which carries unfixed critical advisories.

### Added — milestone J2 (Paperless-ngx)

- Paperless-ngx client (API v10, Paperless-ngx 3.x): upload with metadata,
  task tracking, duplicate detection by SHA-256, metadata lists, creation of
  correspondents/tags without auto-matching; TLS always verified, private CA,
  no redirects, no environment proxy, plain-HTTP warning (EF-40 to EF-43,
  ES-32).
- Token check (ES-31): missing permissions and administration rights, with
  side-effect-free probes when `/api/ui_settings/` is not readable.
- Classification (EF-20 to EF-27): global type table, account and
  subscription overrides, system and year tags, invoice custom fields
  (amount, due date, number, period) and source id, restricted title
  formatter (ES-29).
- Paperless sink: uploads during the site session, consumption followed
  afterwards, documents still being consumed checked at the next run;
  Paperless failures raise a global alert, a refused token suspends every
  synchronisation (section 10); no document is lost when Paperless stops
  (criterion 10).
- CLI: `paperless configure|check|list`, `mapping type-set|field-set…`,
  `classify`, `settings`, and `sync` to Paperless by default.
- End-to-end test against a real Paperless-ngx 3.5.1 with a least-privileged
  user, run in CI.
- New runtime dependency: `httpx` (Paperless client, imposed by the spec).

### Added — milestone J1 (vault, isolated workers, CLI synchronisation)

- Vault: AES-256-GCM with HKDF sub-keys per purpose, ciphertexts bound to
  their table/column/row, versioned key identifier (ES-01 to ES-03);
  `rotate-key` re-encrypts everything in one transaction (CT-03).
- Isolated workers (`python -m paperwoob.worker`): length-prefixed JSON over
  stdin/stdout, secrets only on stdin, explicit minimal environment, private
  0700 directory, resource limits, non-dumpable, wall-clock watchdog, and
  Landlock self-confinement (filesystem, TCP ports 53/80/443 + proxies,
  signal and abstract-socket scoping) when the kernel allows it (ES-10 to
  ES-14). Replies are validated as untrusted input; downloaded files are
  copied without following symlinks and hashed by the main process.
- `WoobProvider` (spec 3.3): module description (all woob value types,
  essential/advanced groups), server-side validation by the module's rules,
  subscriptions, documents (type filters, invoice metadata kept transient),
  downloads with PDF preference, interactive 2FA (codes and app validation),
  session storage returned and stored encrypted (WM-51), error classification
  (section 10). woob core options are restricted to `_proxy`/`_proxy_ssl`.
- Fake modules `paperwoob_fake` (all scenarios of spec 12.1) and
  `paperwoob_evil` (sandbox escape probes, all denied under Landlock).
- Synchronisation engine (EF-32 to EF-37): per-account lock, run records with
  masked logs, deduplication, initial import modes, dry run, document statuses,
  account statuses after errors; local-directory sink.
- CLI: `module describe`, `account add|list|check|remove|forget-session`
  (secrets prompted, never on the command line), `sync`, `rotate-key`.
- Orphan reaping and worker shutdown when running as PID 1 (CT-10).
- New runtime dependency: `cryptography` (vault). Image size: about 345 MiB
  uncompressed (+7 %).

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
