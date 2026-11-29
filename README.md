# paperwoob

**paperwoob** is a self-hosted service that logs in to your customer portals
(telecom operators, payroll, utilities, health insurance…), downloads the new
documents and sends them to [Paperless-ngx](https://docs.paperless-ngx.com/),
already classified: correspondent, document type, tags, date and title.

Many services never email their invoices or payslips: they send a notification
and keep the PDF in your customer area. paperwoob fetches them for you, on a
schedule, and never imports the same document twice.

It does not reimplement the website logins: it relies on
[woob](https://woob.tech/), whose modules implementing the `CapDocument`
capability already cover many French services (Bouygues Telecom, PayFit, Free,
Orange, SFR, EDF, Ameli, banks…). paperwoob adds everything around woob: a
hardened container, a web interface, module management, scheduling, two-factor
authentication handling, tracking of imported documents and the upload to
Paperless.

> **Status: pre-alpha.** The project is under active development and not yet
> usable. Milestone progress is tracked in [CHANGELOG.md](CHANGELOG.md).

## Security first

paperwoob holds credentials to sensitive accounts (payroll, telecom, possibly
banking), live sessions on those websites and a token to your document archive.
Security is treated as a first-class requirement, on par with features. The
design below is being implemented milestone by milestone (see the
[changelog](CHANGELOG.md) for what is already done):

- Credentials and sessions are encrypted at rest (AES-256-GCM, per-purpose keys
  derived with HKDF) with a master key that never touches the data volume.
- woob module code only runs in short-lived, confined worker processes that
  never see the master key nor other accounts (Landlock when the kernel allows).
- The official woob module repository keyring is pinned; module files are
  integrity-checked; third-party or unsigned repositories can only be enabled by
  environment variables.
- The container is minimal (distroless, no shell), runs as non-root on a
  read-only filesystem, with **no Linux capability** and `no-new-privileges`.
- The web interface has no unauthenticated mode, supports TOTP, uses strict
  CSP, CSRF protection, host-header validation and an append-only audit log.
- No telemetry. Documents only transit through a tmpfs.

Read the [threat model](docs/threat-model.md) and the
[hardening guide](docs/hardening.md) before deploying.

## Quick start

> Images will be published at `ghcr.io/dim145/paperwoob` from the first
> release. Until then, build locally with `docker build -t paperwoob .`.

1. Generate a master key and keep a copy in your password manager (never next to
   the backups of `./data`):

   ```bash
   docker run --rm ghcr.io/dim145/paperwoob generate-key
   ```

2. Create the data directory, owned by the container user:

   ```bash
   mkdir -m 700 data && sudo chown 65532:65532 data
   ```

3. Copy [`deploy/compose.yaml`](deploy/compose.yaml) and
   [`deploy/paperwoob.env.example`](deploy/paperwoob.env.example) (as
   `paperwoob.env`, mode `600`), fill in the key, adapt the addresses, then:

   ```bash
   docker compose up -d
   ```

4. On first start the container prints a one-time installation token in its
   logs; the setup wizard asks for it (planned for milestone J3).

## Configuration

Every setting is an environment variable starting with `PAPERWOOB_`. Secrets
also accept a `_FILE` variant. The full reference will live in
`docs/configuration.md`; the most important ones are:

| Variable | Default | Purpose |
|---|---|---|
| `PAPERWOOB_SECRET_KEY` | — (required) | Master key, 32 random bytes in base64 (`generate-key`) |
| `PAPERWOOB_PAPERLESS_URL` | — | Internal URL of the Paperless API, e.g. `http://webserver:8000` |
| `PAPERWOOB_PAPERLESS_TOKEN` | — | API token of a dedicated, least-privileged Paperless user |
| `PAPERWOOB_BASE_URL` | — | Public URL of paperwoob (links in notifications) |
| `PAPERWOOB_ALLOWED_HOSTS` | host of `BASE_URL`, `localhost` | Accepted `Host` headers (DNS-rebinding protection) |
| `PAPERWOOB_SCHEDULE` | `0 6 * * 1` | Global synchronisation schedule (cron, weekly by default) |

## License

paperwoob is released under the [MIT license](LICENSE).

woob is licensed under the LGPL-3.0-or-later. paperwoob uses woob as a library
and downloads its modules at runtime from the official woob repository; woob and
its modules keep their own licenses.

## Contributing and security

- Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md).
- Please report vulnerabilities privately: see [SECURITY.md](SECURITY.md).
