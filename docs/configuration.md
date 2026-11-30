# Configuration reference

Every setting is an environment variable starting with `PAPERWOOB_` (spec
6.1). A value set in the environment always wins over the one saved in the
interface, and the interface then shows it locked. Variables holding a
secret also accept a `_FILE` variant that reads the value from a file (a
Docker or Compose secret); they are removed from the process environment
once read, so no child process can inherit them.

Durations accept `30s`, `15m`, `12h`, `1d` or a number of seconds; sizes
accept `512k`, `384m`, `1g` or a number of bytes. An invalid value stops
the service at start-up with a message naming the variable.

## Essentials

| Variable | Default | Purpose |
|---|---|---|
| `PAPERWOOB_SECRET_KEY` / `_FILE` | — (required) | Master key: 32 random bytes in base64, created by `generate-key`. During a rotation, several keys separated by commas: the first encrypts, the others only decrypt (see [hardening](hardening.md#the-master-key)). |
| `PAPERWOOB_PAPERLESS_URL` | — | Internal address of the Paperless API, e.g. `http://webserver:8000`. Can also be set in the interface. |
| `PAPERWOOB_PAPERLESS_TOKEN` / `_FILE` | — | API token of a dedicated, least-privileged Paperless user ([hardening](hardening.md#paperless-user-with-minimal-permissions-es-31)). Can also be set in the interface. |
| `PAPERWOOB_PAPERLESS_PUBLIC_URL` | `PAPERLESS_URL` | Address used for the links to Paperless shown in the interface. |
| `PAPERWOOB_CA_BUNDLE` | — | Extra certificate authorities (mounted PEM file), for a Paperless served over HTTPS with a private CA. |
| `PAPERWOOB_BASE_URL` | — | Public address of paperwoob; used for the links in notifications. |
| `PAPERWOOB_ALLOWED_HOSTS` | host of `BASE_URL`, `localhost` | Accepted `Host` headers, comma-separated (protection against DNS rebinding). Add the IP address if you browse by IP. |
| `PAPERWOOB_PORT` | `8080` | Listening port inside the container (1024 or more). |
| `PAPERWOOB_DATA_DIR` | `/data` | Data directory (SQLite database, woob modules). |
| `TZ` | `UTC` | Time zone of the schedules and of the dates shown. |

## Access to the interface

| Variable | Default | Purpose |
|---|---|---|
| `PAPERWOOB_AUTH_MODE` | `local` | `local`: administrator account with password and TOTP. `proxy`: identity given by an authenticating reverse proxy. There is no mode without authentication. |
| `PAPERWOOB_TRUSTED_PROXIES` | — | Addresses or CIDR ranges of the trusted reverse proxies; `X-Forwarded-*` and the identity header are only read from them. Required in `proxy` mode. In `local` mode, setting it makes TOTP mandatory. |
| `PAPERWOOB_PROXY_USER_HEADER` | `Remote-User` | Identity header read in `proxy` mode. |
| `PAPERWOOB_REQUIRE_TOTP` | `false` | Makes TOTP mandatory for the administrator. Always on behind a reverse proxy in `local` mode (`false` is then refused). |
| `PAPERWOOB_SESSION_IDLE_TIMEOUT` | `30m` | A session unused for this long expires. |
| `PAPERWOOB_SESSION_MAX_AGE` | `12h` | Maximum lifetime of a session. |

## Synchronisations

| Variable | Default | Purpose |
|---|---|---|
| `PAPERWOOB_SCHEDULE` | `0 6 * * 1` | Global schedule (cron: minute, hour, day of the month, month, day of the week; weekly on Monday at 6:00 by default). Each account can replace it. When set, the interface shows it locked. |
| `PAPERWOOB_SCHEDULE_JITTER` | `30m` | Maximum random delay added to each scheduled run, per account, so that websites do not see a mechanical rhythm. |
| `PAPERWOOB_MAX_CONCURRENT_SYNCS` | `1` | Synchronisations running at the same time (1 to 8). |
| `PAPERWOOB_WORKER_TIMEOUT` | `15m` | Maximum duration of a worker (time spent waiting for your answer to a website question does not count). |
| `PAPERWOOB_WORKER_MEMORY_LIMIT` | `384m` | Memory limit of a worker. |
| `PAPERWOOB_WORKER_SANDBOX` | `auto` | `auto`: Landlock when the kernel offers it; `required`: refuse to run workers without it; `off`: discouraged, permanent warning. |

## woob modules

| Variable | Default | Purpose |
|---|---|---|
| `PAPERWOOB_WOOB_UPDATE_POLICY` | `auto` | `auto`, `notify` or `off`. When set, the interface shows it locked; each module can still be frozen or given its own policy. |
| `PAPERWOOB_WOOB_KEYRING_FINGERPRINT` | pinned in the image | SHA-256 of the official repository keyring. Change it only if woob announces a new key. |
| `PAPERWOOB_ALLOW_CUSTOM_REPOSITORIES` | `false` | Allows adding third-party signed repositories in the interface. |
| `PAPERWOOB_ALLOW_UNSIGNED_REPOSITORIES` | `false` | Allows local unsigned module directories (command line only, for developing modules). Permanent warning. |

## Notifications

| Variable | Default | Purpose |
|---|---|---|
| `PAPERWOOB_APPRISE_URLS` / `_FILE` | — | [Apprise](https://github.com/caronc/apprise/wiki) addresses separated by spaces (ntfy, Gotify, e-mail, Telegram…). When set, the interface shows them locked. Addresses that turn off certificate verification (`verify=no`) or read a local file (`template=`, `keyfile=`…) are refused. |

## Logs and retention

| Variable | Default | Purpose |
|---|---|---|
| `PAPERWOOB_LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING` or `ERROR` for the service log. woob's own debug output only exists in the diagnostic mode. |
| `PAPERWOOB_LOG_RETENTION_DAYS` | `90` | Run logs are deleted after this many days. |
| `PAPERWOOB_AUDIT_RETENTION_DAYS` | `365` | Audit entries are deleted after this many days (30 at least). |

## Network

| Variable | Default | Purpose |
|---|---|---|
| `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY` | — | Outbound proxy for the websites, the woob repository and the notifications (see [egress proxy](hardening.md#egress-proxy)). Paperless is always reached directly. |

There are no `PUID`/`PGID` variables: changing user at start-up would need
Linux capabilities. Choose the user with Compose's `user:` directive and give
it the data directory.

## Storage

| Location | Type | Content |
|---|---|---|
| `/data` | volume | SQLite database and its WAL files; woob directories (modules, index, keyrings, rollback archives). Secrets are encrypted. |
| `/tmp` | tmpfs | Private directories of the workers, documents in transit, diagnostic archives. Nothing survives a restart. |

No document is ever written in clear to `/data`. Everything else is
read-only.

## Backups

`/data` only holds encrypted secrets: a backup of it is useless without the
master key. Back the key up separately (a password manager), never next to
the backups of `/data`. Losing the key means entering every credential
again. Stop the container, or copy the database with SQLite's online backup,
to get a consistent copy of the WAL database.
