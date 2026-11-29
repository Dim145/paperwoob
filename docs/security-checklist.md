# Security checklist

Versioned checklist of every security (`ES-*`) and container (`CT-*`)
requirement (ES-62). It is reviewed before each minor release and its result is
copied into the release notes. Status values: **done**, **partial** (what is
missing is stated), **planned** (milestone).

Last review: milestone J0, 2026-11-29.

## Secrets and encryption

| Id | Requirement | Status | Evidence / notes |
|---|---|---|---|
| ES-01 | AES-256-GCM, HKDF sub-keys per purpose, AAD binding, key id | planned (J1) | Columns `*_enc` exist in the schema |
| ES-02 | Master key never in `/data`, never logged, never sent to workers; `rotate-key` | partial | Key read from env/file only, masked in logs (`tests/test_logging.py`), scrubbed from `os.environ`; `rotate-key` in J1 |
| ES-03 | Decrypt at use time; workers get only their account's secrets via stdin | planned (J1) | |
| ES-04 | argon2id, TOTP secret encrypted, hashed recovery codes and API tokens, constant-time comparisons | planned (J3/J5) | Schema stores hashes only |
| ES-05 | Secrets never sent to the browser nor in URLs | planned (J3) | |
| ES-06 | Log masking: known secrets, sensitive names, token patterns; no locals in tracebacks | partial | `paperwoob.logging_setup`: registered values, `name=value` (quoted or not), JSON pairs, `Cookie`/`Authorization` headers, URL credentials, API tokens; linear-time patterns; unexpected startup errors go through it. Worker stderr and woob logs in J1 |
| ES-07 | No home-made cryptography | done | Only stdlib `secrets`/`hmac` so far; `cryptography` in J1 |

## Isolation of woob modules

| Id | Requirement | Status | Evidence / notes |
|---|---|---|---|
| ES-10 | Module code only in workers | planned (J1) | |
| ES-11 | Minimal worker environment, no inherited fds, private 0700 dir | planned (J1) | |
| ES-12 | Worker resource limits, `RLIMIT_CORE=0` | partial | Main process sets `RLIMIT_CORE=0` (`paperwoob.hardening`); workers in J1 |
| ES-13 | Main process non-dumpable; Python is PID 1 | done | `prctl(PR_SET_DUMPABLE, 0)` verified in the container: `/proc/1/environ` unreadable from another process of the same UID. Every `python -m paperwoob` command (including the HEALTHCHECK run by `docker exec`) becomes non-dumpable first; the interpreter start-up window is a documented residual risk without Landlock |
| ES-14 | Landlock when available | planned (J1) | |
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
| ES-29 | Server-side validation, restricted title formatter | planned (J2/J3) | |
| ES-30 | Append-only audit log | partial | SQLite triggers reject UPDATE and DELETE of rows younger than 30 days (`tests/test_db.py`); events recorded from J3 |

## Paperless, personal data, network

| Id | Requirement | Status | Evidence / notes |
|---|---|---|---|
| ES-31 | Least-privileged Paperless user, admin-rights warning | planned (J2) | |
| ES-32 | TLS always verified, private CA support | partial | `PAPERWOOB_CA_BUNDLE` validated; client in J2 |
| ES-40 | Data minimisation in the database | done | Schema (spec section 9) has no amount nor content columns |
| ES-41 | Documents only in tmpfs, never in logs | planned (J1/J2) | |
| ES-42 | Notifications without personal data | planned (J5) | |
| ES-43 | Retention periods applied | partial | Settings validated (audit ≥ 30 days); purge jobs in J5 |
| ES-50 | Only required outbound connections, no telemetry | done | No outbound connection exists yet |
| ES-51 | `HTTP(S)_PROXY`/`NO_PROXY` honoured | planned (J1) | |
| ES-52 | TLS verification never disabled | done | No code path disables it |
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
| CT-03 | Python commands only (`serve`, `healthcheck`, `generate-key`, `rotate-key`), `HEALTHCHECK` | partial | `rotate-key` in J1 |
| CT-04 | Fixed non-root UID 65532, any `user:` works, no `chown`, clear error if `/data` is not writable | done | Hardened run checks the error message |
| CT-05 | Read-only root filesystem; `HOME`/XDG on tmpfs; enforced in CI | done | `docker diff` is empty in the hardened run |
| CT-06 | `cap_drop: [ALL]`, unprivileged port, no setuid/setgid | done | Hardened run and image checks |
| CT-07 | `no-new-privileges`, default seccomp/AppArmor | done | Reference Compose file, hardened run |
| CT-08 | No Docker socket, host network, devices or host PID | done | Reference Compose file and `docs/hardening.md` |
| CT-09 | Memory and PID limits recommended | done | Reference Compose file |
| CT-10 | Python is PID 1, graceful `SIGTERM`, reaps children | partial | Graceful stop verified (exit 0); child reaping with the workers (J1) |
| CT-11 | OCI labels, immutable version tags, digest pinning recommended | partial | Labels set; tags and release workflow in J6 |
| CT-12 | Image size measured and published | partial | ~323 MiB uncompressed at J0 (CHANGELOG); published with releases in J6 |
