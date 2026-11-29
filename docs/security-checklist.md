# Security checklist

Versioned checklist of every security (`ES-*`) and container (`CT-*`)
requirement (ES-62). It is reviewed before each minor release and its result is
copied into the release notes. Status values: **done**, **partial** (what is
missing is stated), **planned** (milestone).

Last review: milestone J2, 2026-11-29.

## Secrets and encryption

| Id | Requirement | Status | Evidence / notes |
|---|---|---|---|
| ES-01 | AES-256-GCM, HKDF sub-keys per purpose, AAD binding, key id | done | `paperwoob.vault` (purposes: credentials, sessions, settings, auth; AAD = purpose + table + column + row); `tests/test_vault.py` |
| ES-02 | Master key never in `/data`, never logged, never sent to workers; `rotate-key` | done | Workers get an explicit environment without any `PAPERWOOB_*` variable; atomic `rotate-key` (`paperwoob.rotation`, every `_enc` column registered, enforced by a test) |
| ES-03 | Decrypt at use time; workers get only their account's secrets via stdin | done | `AccountService.params` decrypts per synchronisation; secrets only in the `open` frame on stdin; never on the command line (test) |
| ES-04 | argon2id, TOTP secret encrypted, hashed recovery codes and API tokens, constant-time comparisons | planned (J3/J5) | Schema stores hashes only |
| ES-05 | Secrets never sent to the browser nor in URLs | planned (J3) | |
| ES-06 | Log masking: known secrets, sensitive names, token patterns; no locals in tracebacks | done | `paperwoob.logging_setup` (linear-time patterns); worker side masks its parameters and 2FA answers; main side re-masks worker stderr with the account's values and session strings before storing run logs; module tracebacks are masked and bounded |
| ES-07 | No home-made cryptography | done | Only stdlib `secrets`/`hmac` so far; `cryptography` in J1 |

## Isolation of woob modules

| Id | Requirement | Status | Evidence / notes |
|---|---|---|---|
| ES-10 | Module code only in workers | done | Main process only imports woob core (version, exceptions); describe/validate/sync/check all go through `python -m paperwoob.worker` |
| ES-11 | Minimal worker environment, no inherited fds, private 0700 dir | done | `worker_environment`, `close_fds`, own session/process group, `mkdtemp` 0700 removed at the end (tests) |
| ES-12 | Worker resource limits, `RLIMIT_CORE=0` | done | Workers: `RLIMIT_CORE=0`, `RLIMIT_AS`, `RLIMIT_CPU`, `RLIMIT_FSIZE`, `RLIMIT_NOFILE`, non-dumpable; wall-clock watchdog kills the process group (tests: timeout, memory) |
| ES-13 | Main process non-dumpable; Python is PID 1 | done | `prctl(PR_SET_DUMPABLE, 0)` verified in the container: `/proc/1/environ` unreadable from another process of the same UID. Every `python -m paperwoob` command (including the HEALTHCHECK run by `docker exec`) becomes non-dumpable first; the interpreter start-up window is a documented residual risk without Landlock |
| ES-14 | Landlock when available | done | `paperwoob.sandbox.landlock` (ABI 1–8): read-only system/app/module dir, private dir writable, TCP connect limited to 53/80/443 + proxy ports, signal and abstract-socket scoping; `paperwoob_evil` probes all denied on Linux (test + hardened run) |
| ES-15 | Documented limits without Landlock | done | `docs/threat-model.md` |
| ES-16 | Worker network access documented | done | `docs/threat-model.md`, `docs/hardening.md` |

## Web application

| Id | Requirement | Status | Evidence / notes |
|---|---|---|---|
| ES-20 | `local` and `proxy` modes, no unauthenticated mode | partial | Config validated (`proxy` requires trusted proxies); auth in J3 |
| ES-21 | Identity header only from trusted proxies | planned (J3) | |
| ES-22 | Server-side sessions, 256-bit id, cookie flags, expiry | planned (J3) | Schema stores only the SHA-256 of the session id |
| ES-23 | Rate limiting with progressive lockout, uniform errors | planned (J3) | |
| ES-24 | Recent re-authentication for sensitive actions | planned (J3) | |
| ES-25 | CSRF tokens + `Origin`/`Referer` checks | planned (J3) | |
| ES-26 | Strict CSP and security headers, HSTS over HTTPS | done | `paperwoob.web.middleware`, `tests/test_web.py`, checked in the hardened run |
| ES-27 | `Host` validation; `X-Forwarded-*` only from trusted proxies | done | Host middleware (only `/healthz` exempt); uvicorn `forwarded_allow_ips` limited to `PAPERWOOB_TRUSTED_PROXIES` |
| ES-28 | External data untrusted, autoescape, strict icon content types | planned (J3) | |
| ES-29 | Server-side validation, restricted title formatter | partial | Restricted title formatter: only EF-23 variables, no attribute/index access or conversion, safe strftime specs only (injection tests); form validation in J3 |
| ES-30 | Append-only audit log | partial | SQLite triggers reject UPDATE and DELETE of rows younger than 30 days (`tests/test_db.py`); events recorded from J3 |

## Paperless, personal data, network

| Id | Requirement | Status | Evidence / notes |
|---|---|---|---|
| ES-31 | Least-privileged Paperless user, admin-rights warning | partial | `paperless check` (side-effect-free probes when `ui_settings` is not readable), admin detection, step-by-step guide in `docs/hardening.md`; verified against Paperless-ngx 3.5.1 in the e2e test. Daily re-check in J5 |
| ES-32 | TLS always verified, private CA support | done | System trust store + optional CA bundle, no option to disable verification, redirects refused, environment proxies ignored for Paperless, plain-HTTP warning for non-local hosts (tests) |
| ES-40 | Data minimisation in the database | done | Schema has no amount nor content columns; invoice amounts only travel to Paperless custom fields (test) |
| ES-41 | Documents only in tmpfs, never in logs | done | Worker and transit directories in `/tmp`, removed right after upload or failure (tests) |
| ES-42 | Notifications without personal data | planned (J5) | |
| ES-43 | Retention periods applied | partial | Settings validated (audit ≥ 30 days); purge jobs in J5 |
| ES-50 | Only required outbound connections, no telemetry | done | No outbound connection exists yet |
| ES-51 | `HTTP(S)_PROXY`/`NO_PROXY` honoured | done | Passed to workers (woob reads them) and their ports added to the Landlock allow-list |
| ES-52 | TLS verification never disabled | done | No code path disables it; woob's `_ssl_verify` option is refused |
| ES-53 | Unprivileged port; HTTPS + TOTP behind a reverse proxy | partial | Port ≥ 1024 enforced; documentation in `docs/hardening.md` |

## Security process

| Id | Requirement | Status | Evidence / notes |
|---|---|---|---|
| ES-60 | `SECURITY.md`, private vulnerability reporting, advisories | partial | `SECURITY.md` written; enable private reporting when the GitHub repository is created |
| ES-61 | `docs/threat-model.md` and `docs/hardening.md` | done | Kept up to date at each milestone |
| ES-62 | This checklist reviewed before each minor release | done | This file |

## Container

| Id | Requirement | Status | Evidence / notes |
|---|---|---|---|
| CT-01 | Multi-stage, no shell/package manager/compiler, base pinned by digest | done | `Dockerfile`, `scripts/check-image.sh`, ADR 0001 |
| CT-02 | `gpgv` present for signature checks | done | Checked by `scripts/check-image.sh`; startup logs an error if missing |
| CT-03 | Python commands only (`serve`, `healthcheck`, `generate-key`, `rotate-key`), `HEALTHCHECK` | done | All present; `healthcheck` keeps a fast path without application imports (test) |
| CT-04 | Fixed non-root UID 65532, any `user:` works, no `chown`, clear error if `/data` is not writable | done | Hardened run checks the error message |
| CT-05 | Read-only root filesystem; `HOME`/XDG on tmpfs; enforced in CI | done | `docker diff` is empty in the hardened run |
| CT-06 | `cap_drop: [ALL]`, unprivileged port, no setuid/setgid | done | Hardened run and image checks |
| CT-07 | `no-new-privileges`, default seccomp/AppArmor | done | Reference Compose file, hardened run |
| CT-08 | No Docker socket, host network, devices or host PID | done | Reference Compose file and `docs/hardening.md` |
| CT-09 | Memory and PID limits recommended | done | Reference Compose file |
| CT-10 | Python is PID 1, graceful `SIGTERM`, reaps children | done | Graceful stop verified; workers terminated on shutdown; orphan reaper (zombies via `/proc`, never stealing tracked workers) when PID 1 (tests) |
| CT-11 | OCI labels, immutable version tags, digest pinning recommended | partial | Labels set; tags and release workflow in J6 |
| CT-12 | Image size measured and published | partial | ~323 MiB uncompressed at J0 (CHANGELOG); published with releases in J6 |
