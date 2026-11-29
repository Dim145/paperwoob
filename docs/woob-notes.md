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
same file). **To do (J4): cross-check this value with the woob maintainers or a
second independent channel before the first release.**

## Module extraction — verified, to be handled in J4

`Repositories.install()` extracts the module tarball with
`tarfile.extractall()` **without an extraction filter** (marked `# nosec` with
a TODO upstream). paperwoob's installation code (J4) must verify the signature
first, then extract with the `data` filter (Python 3.12+) into a staging
directory, compute the integrity manifest (WM-26) and only then move it into
place.

## Still to verify

| Item | Milestone |
|---|---|
| How the index exposes modules requiring a newer core (WM-02) | J4 |
| Repository priority semantics when a module exists in several repositories (WM-14) | J4 |
| Core-level backend options such as a per-backend proxy (WM-32) | J1/J4 |
| Exception classes: `BrowserIncorrectPassword`, `ActionNeeded`, `BrowserPasswordExpired`, `NeedInteractiveFor2FA`, `BrowserUnavailable`, question types (section 10) | J1 |
| Whether `download_document_pdf` needs an external HTML renderer (WM-43) | J1 |
| Landlock availability under Docker's default seccomp profile (ES-14) | J1 |
