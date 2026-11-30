# paperwoob

**paperwoob** is a self-hosted service that logs in to your customer portals
(telecom operators, payroll, utilities, health insurance…), downloads the new
documents and sends them to [Paperless-ngx](https://docs.paperless-ngx.com/),
already filed: correspondent, document type, tags, date, title and custom
fields such as the amount.

Many services never e-mail their invoices or payslips: they send a
notification and keep the PDF in your customer area. paperwoob fetches them
for you, on a schedule, and never imports the same document twice.

It does not reimplement the website logins: it relies on
[woob](https://woob.tech/), whose modules implementing the `CapDocument`
capability already cover dozens of French services (Bouygues Telecom, PayFit,
Free, Orange, SFR, EDF, Ameli, banks…). paperwoob adds everything around woob:
a hardened container, a web interface, module management, scheduling,
two-factor login handling, tracking of imported documents and the upload to
Paperless.

![Dashboard](docs/screenshots/dashboard.png)

## Features

- **Accounts** configured from the interface, with forms generated from each
  woob module, a connection test, the choice of the documents to collect and
  of the first import (all the history, since a date, or only new ones).
- **Filing** in Paperless: correspondent, document type, tags, storage path,
  custom fields (amount, number, source) and a title template, globally,
  per account or per subscription. Documents are matched by checksum, so
  nothing is imported twice.
- **Schedules**: a weekly collection by default, a cron schedule per account
  if you want, with a random delay so that websites do not see a robot.
- **Two-factor logins**: when a website asks for a code or a validation in
  its app, you get a notification and answer it from the interface; the
  session is then reused for the next collections.
- **woob modules**: catalogue of the official repository, installation,
  automatic or approved updates, freeze, rollback, integrity checks, and a
  diagnostic mode that prepares bug reports for woob's maintainers.
- **Notifications** through [Apprise](https://github.com/caronc/apprise)
  (ntfy, Gotify, e-mail, Telegram…), without personal data.
- **API** for n8n, Home Assistant or scripts: start a synchronisation when
  the "your invoice is available" e-mail arrives ([API guide](docs/api.md)).
- Interface in **English and French**, light and dark, usable on a phone.

| Account | 2FA login | woob modules |
|---|---|---|
| ![Account](docs/screenshots/account.png) | ![Login](docs/screenshots/login.png) | ![Modules](docs/screenshots/modules.png) |

## Security first

paperwoob holds credentials to sensitive accounts (payroll, telecom, possibly
banking), live sessions on those websites and a token to your document
archive. Security is a first-class requirement:

- Credentials and sessions are encrypted at rest (AES-256-GCM, per-purpose
  keys derived with HKDF) with a master key that never touches the data
  volume. Two-factor answers are never stored.
- woob module code only runs in short-lived worker processes that never
  receive the master key nor other accounts' secrets, with resource limits;
  when the kernel offers Landlock, they cannot read the database nor reach
  other services either.
- The official woob repository keyring is pinned, every module is signature-
  and integrity-checked; third-party or unsigned repositories need an
  explicit environment variable.
- The container is minimal (distroless, no shell), runs as non-root on a
  read-only filesystem, with **no Linux capability** and `no-new-privileges`.
- The interface has no unauthenticated mode: password and TOTP (mandatory
  behind a reverse proxy) or an authenticating proxy, strict CSP, CSRF
  protection, host validation, rate limiting and an append-only audit log.
- Paperless is used through a dedicated user with minimal rights; no
  telemetry; documents only transit through memory.
- Every release is signed, with an SBOM and a provenance attestation
  ([verification](docs/verify.md)); CI runs tests in a real browser, an
  OWASP ZAP scan, a secret-leak test and an end-to-end test against
  Paperless-ngx with the hardened configuration.

Read the [threat model](docs/threat-model.md) and the
[hardening guide](docs/hardening.md) before deploying. Vulnerabilities:
please report them privately ([SECURITY.md](SECURITY.md)).

## Quick start

You need Docker Compose and a running Paperless-ngx.

1. Create the data directory, owned by the container user:

   ```bash
   mkdir -m 700 data && sudo chown 65532:65532 data
   ```

2. Generate a master key, and keep a copy in your password manager — never
   next to the backups of `./data`:

   ```bash
   docker run --rm ghcr.io/dim145/paperwoob generate-key
   ```

3. Copy [`deploy/compose.yaml`](deploy/compose.yaml) and
   [`deploy/paperwoob.env.example`](deploy/paperwoob.env.example) (as
   `paperwoob.env`, mode `600`), put the key in it, then adapt the image
   digest, the published address, `PAPERWOOB_BASE_URL`,
   `PAPERWOOB_ALLOWED_HOSTS` and the Paperless network:

   ```bash
   docker compose up -d
   docker compose logs paperwoob | grep "installation token"
   ```

4. Open the address in a browser and enter the installation token: the setup
   wizard creates the administrator (TOTP recommended) and connects
   Paperless with the token of a [dedicated, least-privileged
   user](docs/hardening.md#paperless-user-with-minimal-permissions-es-31).

5. **woob modules → Catalogue**: install the modules of your services, then
   **Accounts → Add an account**.

NAS guides: [Synology](docs/nas/synology.md), [Unraid](docs/nas/unraid.md),
[TrueNAS SCALE](docs/nas/truenas.md).

## Configuration

Everything is set with `PAPERWOOB_*` environment variables or in the
settings; the [configuration reference](docs/configuration.md) lists them
all. The most important:

| Variable | Default | Purpose |
|---|---|---|
| `PAPERWOOB_SECRET_KEY` | — (required) | Master key (`generate-key`) |
| `PAPERWOOB_PAPERLESS_URL` | — | Internal URL of the Paperless API, e.g. `http://webserver:8000` |
| `PAPERWOOB_PAPERLESS_TOKEN` | — | API token of the dedicated Paperless user |
| `PAPERWOOB_BASE_URL` | — | Public URL of paperwoob (links in notifications) |
| `PAPERWOOB_ALLOWED_HOSTS` | host of `BASE_URL`, `localhost` | Accepted `Host` headers |
| `PAPERWOOB_SCHEDULE` | `0 6 * * 1` | Global schedule (cron, weekly on Monday at 6:00) |
| `PAPERWOOB_APPRISE_URLS` | — | Notification addresses |
| `TZ` | `UTC` | Time zone of the schedules |

## FAQ

**A website asks for a code (SMS, e-mail, app).** The scheduled collection
stops and the account shows "Login required" (and you get a notification if
they are configured). Open the account, click **Log in** and answer the
question; the session obtained is stored encrypted and reused by the next
collections as long as the website accepts it. A question waits 10 minutes.

**A website shows a CAPTCHA.** paperwoob does not solve CAPTCHAs: the
account shows "Action needed" with an explanation. Log in once on the website
yourself, then synchronise again.

**Which services work?** Those with a woob module implementing `CapDocument`
([tested modules](docs/modules.md)). Modules break when websites change;
woob's maintainers fix them and paperwoob updates them automatically. The
diagnostic mode helps you report a broken module.

**My NAS has no Landlock.** Workers are then isolated as separate processes
only; keep the master key in the environment rather than in a mounted file.
The **Security** page shows the effective level.

**I lost the master key.** The encrypted credentials cannot be recovered:
start from an empty data directory and enter the accounts again. Documents
already in Paperless are untouched.

**Can I expose paperwoob on the Internet?** No: reach it through a VPN
(WireGuard, Tailscale…) or an authenticating proxy. A reverse proxy alone
must at least use HTTPS, and TOTP is then mandatory
([hardening guide](docs/hardening.md#behind-a-reverse-proxy)).

## Documentation

- [Configuration reference](docs/configuration.md) ·
  [API](docs/api.md) · [Hardening](docs/hardening.md) ·
  [Threat model](docs/threat-model.md) ·
  [Security checklist](docs/security-checklist.md)
- [Tested modules](docs/modules.md) ·
  [Release verification](docs/verify.md) ·
  [Acceptance checklist](docs/acceptance.md)
- NAS: [Synology](docs/nas/synology.md) · [Unraid](docs/nas/unraid.md) ·
  [TrueNAS SCALE](docs/nas/truenas.md)

## License

paperwoob is released under the [MIT license](LICENSE).

woob is licensed under the LGPL-3.0-or-later. paperwoob uses woob as a library
and downloads its modules at runtime from the official woob repository; woob
and its modules keep their own licenses.

## Contributing

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Bugs,
broken modules and ideas have their issue templates — without personal data.
