# Acceptance checklist (v1)

The acceptance criteria of the specification (12.2), how each one is
verified, and what is left to a person. Automated checks run in CI on every
change; the manual ones are done by the maintainer before the release and
recorded in the release notes.

| # | Criterion | Verification |
|---|---|---|
| 1 | Starts on amd64 and arm64 with the hardened configuration, with only a generated key and a Paperless token | CI `image` job on both architectures: `scripts/check-image.sh` and `scripts/hardened-run.sh` (read-only, no capability, `no-new-privileges`, non-root, healthy, nothing written outside `/data` and `/tmp`) |
| 2 | The setup wizard requires the installation token and works | `tests/test_web_auth.py`, `tests/test_browser.py` (real browser) |
| 3 | Real `bouygues` and `payfit` accounts configured entirely from the interface | **Manual**, below |
| 4 | The initial import brings the history into Paperless, classified; a second run imports nothing | `scripts/e2e-paperless.sh` (real Paperless-ngx 3.5.1), `tests/test_paperless_sync.py` |
| 5 | A new document appears after the next scheduled run, or right after an API call | `tests/test_scheduler.py`, `tests/test_api.py`, `tests/test_sync.py` |
| 6 | A 2FA request sends a notification, the login is done in the interface, later scheduled runs work again | `tests/test_notifications.py`, `tests/test_interactions.py`, `tests/test_browser.py` (2FA window) |
| 7 | Catalogue, install, update, freeze, rollback, removal and every module parameter from the interface | `tests/test_web_modules.py`, `tests/test_modules_install.py`, `tests/test_modules_management.py`, `tests/test_modules_parameters.py`; real installs checked manually (below) |
| 8 | A module file changed by hand is detected and the module disabled | `tests/test_modules_management.py` (integrity), `tests/test_web_modules.py` |
| 9 | The secret-leak test finds nothing | `tests/test_secret_leaks.py`, `scripts/e2e-paperless.sh` |
| 10 | Paperless stopped during a run: nothing lost, retried at the next run | `tests/test_paperless_sync.py` (unreachable Paperless, transient failures) |
| 11 | The published image is signed, `cosign verify` passes, no fixable critical or high vulnerability | Release workflow (Trivy gate, cosign keyless signature); [verification](verify.md) after publication |

## Manual checks before a release

Use a test deployment with the reference Compose file and the release
candidate image.

### Real accounts (criterion 3)

For `bouygues` and `payfit`, from the interface only:

- [ ] **woob modules**: the module installs from the catalogue (signature
      verified, no warning).
- [ ] **Add an account**: every parameter of the generated form is
      understandable; **Test the connection** succeeds (or asks for a
      verification, answered with **Log in**).
- [ ] The first synchronisation imports the available history into
      Paperless with the right correspondent, type, tags, date, title and
      custom fields.
- [ ] A second synchronisation imports nothing.
- [ ] If the site asks for a code: the notification arrives, **Log in**
      works, and the next scheduled run succeeds without asking again (as
      long as the website keeps the session).
- [ ] The run log, the audit log and the service log show no password, no
      code and no session cookie.

Record the module versions, the date and the result in
[modules.md](modules.md).

### Modules (criterion 7)

- [ ] Update a module (policy `notify`, then **Update**), freeze it, roll it
      back, restore it, remove it.
- [ ] Change a parameter of an account, including an advanced one.

### Release (criteria 1 and 11)

- [ ] Start the published image on an arm64 machine (or NAS) with the
      reference file.
- [ ] Verify the signature and the provenance as described in
      [verify.md](verify.md).
- [ ] Review [security-checklist.md](security-checklist.md) (ES-62) and copy
      its summary into the release notes.
