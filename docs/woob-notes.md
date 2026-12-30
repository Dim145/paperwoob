# woob internals — verified facts

The specification marks several assumptions about woob as "to be verified".
This file records what was checked, **in the source of the installed version**,
and the consequences for paperwoob. Update it whenever the woob version
changes.

Version checked: **woob 3.7** (latest PyPI release, 2024-10-29). The official
module repository for the 3.x core is `https://updates.woob.tech/3/main/` and
is still updated (index dated 2026-09-09; 294 modules, 63 implementing
`CapDocument`, including `bouygues`, `payfit`, `ameli`, `freemobile`, `free`,
`orange`).

## Directories (WM-03) — verified

`woob.core.woob.Woob.__init__(workdir=None, datadir=None, ...)` accepts explicit
paths; otherwise it falls back to `WOOB_WORKDIR`/`WOOB_DATADIR`, then to
`$XDG_CONFIG_HOME/woob` and `$XDG_DATA_HOME/woob`. paperwoob always passes
explicit paths under `/data/woob` (see `paperwoob.storage.WoobPaths`), and the
image points `HOME`/`XDG_*` at the tmpfs so that a forgotten default can never
write to the read-only root filesystem.

## Signature verification (CT-02) — verified

`woob/core/repositories.py`:

- `Keyring.is_valid()` runs `gpg --verify` (with a temporary home) or `gpgv`
  as a subprocess, and requires both `GOODSIG` and `VALIDSIG`.
- **If neither `gpg` nor `gpgv` is found, verification is skipped silently**:
  `install()` only checks signatures `if module.signed and (find_gpg() or
  find_gpgv())`, and `update_repositories()` only prints an error.

Consequences: the image ships `gpgv`; paperwoob checks its presence at startup
and its own installation code (J4) must refuse to install anything when it is
missing (fail closed).

## Keyring trust (WM-10) — verified

`Repository.retrieve_keyring()` downloads `trusted.gpg` and `trusted.gpg.sig`.
On first contact it asks `progress.prompt()` to accept the SHA-1 of the
keyring; non-interactive progress objects accept automatically (trust on first
use). Later keyring updates (`key_update` increased in the index) must be
signed by the previous keyring.

Consequences: paperwoob pins the **SHA-256** of the official keyring in the
image (`paperwoob.constants.OFFICIAL_WOOB_KEYRING_SHA256`, overridable through
`PAPERWOOB_WOOB_KEYRING_FINGERPRINT`) and must refuse — not prompt — when the
presented keyring differs. Pinned value (fetched over HTTPS on 2026-11-29,
`key_update = 202103171007`): `a1755b379793ff4922a7bfb5f566c019205f805b96f3420aee95938cd0d1634a`
(woob displays the SHA-1 `b5fc136c2d500b8483696a0ee722865842a4cc45` for the
same file). **Cross-checked on 2026-11-30 through a second, independent
channel** (the woob source repository on GitLab, separate infrastructure from
`updates.woob.tech`):

- the keyring holds exactly two public keys: `F27DB41B7301A41E90CECE2FF1AE6C086B34DC6D`
  (RSA 2048, Romain Bignon, 2009) and `2DA136D019B9C45B798CF52CE58D16B98A2641CE`
  (DSA 1024, Florent Fourcot, 2007), both long-standing woob/weboob
  maintainers;
- the signed release tags `3.7` (2024-10-29) and `3.6` (2023-05-23) of
  `https://gitlab.com/woob/woob.git` verify with `gpgv` against this keyring
  (`VALIDSIG F27DB41B…DC6D`): the key that signs the modules is the key that
  signs woob releases;
- both keys are published on `keyserver.ubuntu.com` under the same
  fingerprints (absent from `keys.openpgp.org`).

The SHA-256 pin is therefore kept as is. Any change of the keyring (new
`key_update`) is refused until the pin is reviewed again the same way.

## Module extraction — verified, to be handled in J4

`Repositories.install()` extracts the module tarball with
`tarfile.extractall()` **without an extraction filter** (marked `# nosec` with
a TODO upstream). paperwoob's installation code (J4) must verify the signature
first, then extract with the `data` filter (Python 3.12+) into a staging
directory, compute the integrity manifest (WM-26) and only then move it into
place.

## Loading modules without repositories (J1) — verified

`WoobBase(modules_path=dir)` imports modules as `woob_modules.<name>` from one
directory, with no configuration file, repository or network access. Installed
modules live in `<datadir>/modules/<woob version>/woob_modules`
(`Repositories.MODULES_DIR`, `MODULES_SUBDIR`). `ModulesLoader.check_version`
reads an optional `requirements.txt` next to the module. paperwoob gives each
worker exactly one modules directory, which is the only module code Landlock
lets it read.

## Backends, storage and sessions (WM-51) — verified

`build_backend(module, params, storage, name)` instantiates the module class
(module code runs in the constructor: workers only). Persistent state goes
through `BackendStorage` → an `IStorage` (`load/save/set/delete/get` with
`('backends', name, ...)` paths, `YamlConfig` semantics). `Module.deinit()`
dumps the browser state into it (`browser_state`). paperwoob injects an
in-memory storage, returns it to the main process at the end of the session
and stores it encrypted.

## Core-level options (WM-32) — verified, restricted

`Module.__init__` keeps parameters starting with `_` as "private config":
`_proxy`, `_proxy_ssl` (per-backend proxy), `_proxy_headers`, **`_ssl_verify`
(can disable TLS verification)**, `_debug_dir` (dumps HTTP responses to any
path) and `_highlight_el`. paperwoob only accepts `_proxy` and `_proxy_ssl`;
the others are refused (ES-52, WM-60).

## Parameters (WM-30, WM-31) — verified

`woob.tools.value`: `Value` (with `choices`, `regexp` anchored automatically,
`masked`, `transient`, `required` defaulting to "no default"),
`ValueBackendPassword` (masked, empty allowed), `ValueBool` (internally a
`y`/`n` choice: must be detected before generic choices), `ValueInt`,
`ValueFloat`, `ValueDate`, `ValueTransient`. Validation runs inside a worker
(`BackendConfig.load` → `Module.ConfigError.bad_fields`), so module-provided
regular expressions never run in the main process.

## Interactive mode and 2FA (WM-50, EF-51) — verified

`TwoFactorBrowser` is interactive when the `request_information` value is not
`None` (woob's console sets it to `{}`). Interactive modules raise
`BrowserQuestion(*fields)` (answers are set with `config[field.id].set()`) or
`DecoupledValidation`/`AppValidation(message)` (then `config['resume']` is set
to `True`), and the operation is retried. Non-interactive runs get
`NeedInteractiveFor2FA`. `BrowserRedirect` (external login page) is not
supported and reported as an action needed.

## Exceptions (section 10) — verified

`woob/exceptions.py`: `BrowserIncorrectPassword` (+`BrowserUserBanned`,
`bad_fields`), `ActionNeeded` (+`BrowserPasswordExpired`,
`AuthMethodNotImplemented`), `BrowserForbidden`, `NeedInteractive`
(+`NeedInteractiveFor2FA`, `NeedInteractiveForRedirect`), `CaptchaQuestion`,
`WrongCaptchaResponse`, `BrowserUnavailable` (+`ScrapingBlocked`,
`BrowserSSLError`), `BrowserHTTPError`, `ModuleLoadError`. Mapping:
`paperwoob.providers.woob_errors.classify`.

HTTP errors (`woob/browser/browsers.py`, `raise_for_status`): 404 raises
`HTTPNotFound`, other 4xx `ClientError`, 5xx `ServerError` (a
`BrowserUnavailable`), with the message `"<status> Client Error: <reason>"`
(or `Server Error`) and no URL, unlike `requests`' own `HTTPError` (`... for
url: <url>`). Bug reports keep the status only (`ClientError: HTTP 403`).
Other messages may quote addresses: `requests`' connection errors include
the path and query string, and modules often put `self.url` in their
assertions, so the log masking also masks address parameters with a
credential-like name (`code`, `ticket`, `SAMLResponse`, `sig`...).

## PDF conversion (WM-43) — verified

`CapDocument.download_document_pdf` has no converter in woob 3.7: it returns
`download_document` for PDFs and raises `NotImplementedError` otherwise,
unless a module overrides it. No external tool is needed or embedded; when no
conversion exists, the original format is kept (EF-43 decides in J2).

## HTTP capture for diagnostics (spec 4.7, WM-60) — verified in woob 3.7

- `woob.tools.log.settings` is a process-wide `defaultdict(None)`. When
  `settings['responses_dirname']` is set, `Module.create_browser()` passes
  `responses_dirname=<that>/<_debug_dir or backend name>` to the browser
  (`tools/backend.py`); otherwise only an absolute `_debug_dir` does (refused
  by paperwoob).
- With `responses_dirname`, the browser's `HARManager` writes
  `<dir>/bundle.har` (HAR 1.2): request headers **including `Cookie`**,
  cookies, query string, `postData` (form bodies with **passwords in clear**,
  `params` for urlencoded forms), response headers (`Set-Cookie`) and bodies
  in base64. The legacy one-file-per-response layout only exists with
  `WOOB_USE_OBSOLETE_RESPONSES_DIR=1` (not set by paperwoob).
- paperwoob sets the setting only in diagnostic workers asked for an HTTP
  capture (explicit option, WM-60), inside their private work directory, reads the files after the worker has exited
  (links never followed, bounded) and cleans them before building the
  archive (`paperwoob.diagnostics`).

## Landlock under Docker (ES-14) — verified

Docker's default seccomp profile allows the three Landlock syscalls: with
`cap_drop: [ALL]`, `no-new-privileges` and `read_only`, a worker in the
paperwoob image gets Landlock ABI 8 on a 7.0 kernel (Docker Desktop). The
syscall numbers (444–446) are the same on amd64 and arm64.

## Official modules `bouygues` and `payfit` (after J2) — verified

Downloaded from `https://updates.woob.tech/3/main/<name>.tar.gz` (+ `.sig`) on
2026-11-29: both signatures verify with `gpgv` against the pinned keyring
(signing key `F27DB41B7301A41E90CECE2FF1AE6C086B34DC6D`), which also
cross-checks the pinned keyring SHA-256 against real signed artefacts.

- Both declare `woob ~= 3.2` in their `requirements.txt` (compatible with 3.7).
- **`bouygues` also requires `python-jose`**, only to read the claims of an
  OpenID token without verifying it (`jwt.get_unverified_claims`).
  `python-jose` 3.5.0 has an unfixed critical advisory (CVE-2026-85394,
  algorithm confusion when verifying) and pulls `ecdsa` (unfixed
  CVE-2024-23342). Decision (maintainer, 2026-11-29): paperwoob ships a
  minimal `jose` instead (`src/paperwoob/compat/jose`, on the workers'
  `PYTHONPATH` only) providing unverified claim/header reading, and declares
  an in-memory `python-jose` distribution in workers so that woob's
  `requirements.txt` check passes without any `.dist-info` on disk (which
  scanners would report). Verification/signing raise `JWTError`.
- The tarballs contain `__pycache__/` directories: the installer (J4) must
  drop them and only keep sources in the integrity manifest.

## First real accounts (1.0.0, 2026-12-01) — verified

Three failures reported by the maintainer, all in the modules (the
published versions date from 2025-02-28; the channels `3`, `stable` and
`unstable` of `updates.woob.tech` serve the same versions):

- `bouygues` 202502281228: `HTTPNotFound` in `handle_otp` after the code was
  accepted. The OAuth `redirect_uri` (`callback`, on
  `assets.bouyguestelecom.fr/PICASSO-FRONT/main@0.19.1/...`) now answers 404;
  woob fixed it on 2026-11-08 (new callback URL, `client_id`
  `a360.bouyguestelecom.fr`, `tmpl=sasUnique`) but has not published the
  module yet. paperwoob's interactive flow worked: the code was submitted.
- `payfit` 202502281228: `ClientError` at `POST /auth/signin`. Every
  `api.payfit.com` endpoint the module uses answers `403 RBAC: access denied`,
  even anonymously: the module needs rewriting upstream.
  What the site does now, read in its public web application on 2026-12-30
  (confirmed with a real account that day, one employer, `signMethod` excepted):
  - every address of `api.payfit.com`, old or new, answers `403 RBAC: access
    denied` without a token: this only proves that the old login is closed,
    not each old address;
  - login: Auth0 (`login.payfit.com`), authorization code with PKCE, audience
    `https://api.payfit.com`, redirect to `https://app.payfit.com`; e-mail
    first, then the password, then a code depending on the account. No
    CAPTCHA announced by the login page that day. The access token is sent as
    a `Bearer` header;
  - employers: `GET individuals-bff/accounts`; one is selected, even when it is
    the only one, by a new `/authorize` with an `accountChoice` parameter: the
    whole entry of that list as JSON. Its `account` part alone is ignored
    without any error, and payslips then answer `401 connected user is not an
    employee` (seen with a real account on 2026-12-30);
  - payslips: `GET payroll-bff/employee-space/payslip/definitive?employeeId=`
    (`payYear`, `payMonth`, `payPeriod`, `payslipFileId`...);
  - PDF: `GET files/file/<payslipFileId>/presigned-url?attachment=1` (`url`,
    `signMethod`).
- `scaleway` 202502281831: `TypeError` in `iter_documents`, which calls
  `datetime.fromisoformat(invoice["due_date"])`; the billing API
  (`v2beta1`, `DueDate *time.Time` in Scaleway's SDK) returns `null` for some
  invoices. To report to woob. Also seen in the module (2026-12-30): the API
  is paginated with `page`/`page_size`, the module sends `per_page` and reads
  one page only; it sets the decimal precision to 6 digits, which rounds
  amounts from 10,000.00. Fixed by a patch in `paperwoob-modules`.

## Repositories, index and installation (J4) — verified in woob 3.7

`woob/core/repositories.py`:

- **Index**: `<repository>/modules.list`, an INI file. The `DEFAULT` section
  holds `name`, `update` (`YYYYmmddHHMM` as an integer), `maintainer`,
  `signed`, `key_update`, `obsolete` and optionally `url`. Each other section
  is a module: `version` (integer, `YYYYmmddHHMM`), `capabilities` and
  `dependencies` (space separated), `description`, `maintainer`, `license`,
  `icon`, `woob_spec`.
- **Core requirement (WM-02)**: `woob_spec` is a PEP 440 `SpecifierSet`;
  `_install_one_module` refuses a module whose spec does not contain the
  running core version (`ModuleInstallError`). paperwoob must show such
  modules as "needs a newer woob" rather than failing at install time.
- **Files**: module tarball `<repository url>/<name>.tar.gz`, detached
  signature `<name>.tar.gz.sig` checked with the repository keyring
  (`Keyring.is_valid(data, sig)`), icon `<name>.png` (unsigned: serve it with
  `image/png` only after checking the PNG signature and size, ES-28).
- **Source list**: one URL per line in `sources.list`; `%(version)s` is
  replaced by the core major version.
- **Priority (WM-14)**: `get_all_modules_info()` walks the repositories in
  *reverse* order and keeps the first name seen: when a module exists in
  several repositories, **the last repository of the source list wins**.
  paperwoob's `priority` column must reproduce this explicitly.
- **Installation**: the module directory is **deleted before** the new
  tarball is extracted (no rollback in woob), extraction uses
  `tarfile.extractall()` without filter, then `compile_dir()` writes
  `__pycache__` and `versions.list` records the version. paperwoob keeps the
  previous archive itself (rollback), verifies the signature, extracts with
  the `data` filter in staging, excludes `__pycache__` from the integrity
  manifest (or compiles before computing it) and swaps directories
  atomically.
- A previously signed repository cannot become unsigned
  (`RepositoryUnavailable`), and an `obsolete` index means the core is too
  old.
- **The index is signed but woob never checks it** (verified 2026-11-30):
  the official repository serves `modules.list.sig` (310 bytes), which
  verifies with `gpgv` against the pinned keyring (signing key
  `F27DB41B7301A41E90CECE2FF1AE6C086B34DC6D`), yet `retrieve_index()` only
  downloads `modules.list`. paperwoob requires and checks this signature
  (`paperwoob.modules.repository`), so a tampered index cannot advertise
  versions or `woob_spec` values.
- `updates.woob.tech` also answers over plain HTTP without redirecting to
  HTTPS: paperwoob only accepts `https://` repository URLs and refuses
  redirects.
- `trusted.gpg.sig` is a signature of the keyring by itself (by the previous
  keyring after a key update). With the SHA-256 pin it adds nothing to trust;
  paperwoob still checks it, which proves that `gpgv` works with the keyring
  before any index is accepted.
- `gpgv` refuses a complete signed message given as a detached signature
  ("not a detached signature", exit 2), and reports `NEWSIG` per signature
  with `ERRSIG`/`NO_PUBKEY` for unknown keys. paperwoob accepts a result only
  with exit code 0, no error keyword, one `GOODSIG` and `VALIDSIG` per
  `NEWSIG`, and a document signature class (`00`/`01`).
- **Index contents** (official index of 2026-09-09, 295 sections):
  `capabilities` also lists base classes (`BasePasteModule`), not only
  `Cap*` names; one module name starts with a digit (`750g`), which
  paperwoob's module-name rule refuses (not a document module); `woob_spec`
  values are `~=3.2`, `~=3.4`, `~=3.5`, `~=3.6`, `>=3.5` or empty, all
  compatible with 3.7; 63 modules implement `CapDocument`. Dependencies
  are common (`ameli` → `franceconnect`, banks → `linebourse`…): paperwoob
  installs missing dependencies first, like woob.
- The index `DEFAULT` values are inherited by every module section
  (`configparser`): a module without `maintainer` shows the repository's.
- **Tarball layout** (`bouygues.tar.gz`, 13 KiB): one top directory named
  after the module, regular files and directories only, directory mode
  `drwxr-sr-x` (setgid), owner `rom1`, plus an empty `__pycache__/`.
  paperwoob only accepts members below `<name>/`, refuses links and special
  files, drops `__pycache__`/`*.pyc`, extracts with the `data` filter and
  sets modes to 0700/0600.
- The tarball URL is not versioned (`<name>.tar.gz` is always the latest):
  paperwoob refreshes the signed index right before downloading, to record
  the version installed. The signature does not cover the version either:
  woob computes a module version as the newest file time of its tree, in
  the builder's local time (`Repositories.get_tree_mtime`), and the archives
  keep those times. paperwoob requires the newest file time of the archive
  to match the announced version within ±14 h (checked on 2026-11-30 for
  the 63 document modules of the official index: all match, at UTC+1), so a
  validly signed but older archive is refused. The integrity manifest covers **every** file,
  `__pycache__` included, because Python can load bytecode without checking
  the source.

## Still to verify

| Item | Milestone |
|---|---|
| Landlock on the maintainer's NAS kernels (Synology often lacks it) | after J2 |
