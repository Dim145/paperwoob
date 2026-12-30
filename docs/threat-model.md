# Threat model

This document is kept up to date with every significant change (ES-61). It
describes what paperwoob protects, against whom, and what it deliberately does
not try to protect against.

## Assets, by sensitivity

1. **Account credentials** for customer portals (payroll, telecom operator,
   utilities, possibly banks).
2. **Live website sessions** (cookies, tokens), which are as good as
   credentials until they expire.
3. **The master key**, which decrypts 1 and 2.
4. **The Paperless API token**, which gives access to the document archive
   within the rights of its user.
5. **Documents in transit**: salaries, social security numbers, addresses,
   IBANs.
6. **Access to the web interface**, which leads to everything above.

## Threats in scope

| Threat | Main mitigations |
|---|---|
| Another machine on the LAN, or another container on the NAS, reaches the interface | Mandatory authentication (no anonymous mode), one-time installation token on first start (EF-01), TOTP, rate limiting with progressive lockout (ES-23), host-header validation (ES-27) |
| Interface accidentally exposed on the Internet | Same as above; documentation requires HTTPS and TOTP behind a reverse proxy (ES-53); security warnings in the interface (EF-66) |
| Malicious or compromised woob module (supply chain), or a buggy module that logs too much | Pinned keyring of the official repository (WM-10), signature verification with `gpgv` (CT-02), file integrity manifest (WM-26), module code only in confined workers without the master key or other accounts (ES-10 to ES-14), log masking (ES-06) |
| Compromised Python dependency or base image | Hash-pinned lock file, 7-day cooldown on new releases, digest-pinned base images, pip-audit, Trivy, SBOM, signed images (PK-02 to PK-06) |
| Theft of a `/data` backup | Everything sensitive is encrypted with a key that never lives in `/data` (ES-01, ES-02); no document is ever written to `/data` (ES-41) |
| Spoofed identity header in proxy authentication mode | Header only accepted from `PAPERWOOB_TRUSTED_PROXIES`, otherwise rejected and audited (ES-21) |
| Attacks on the administrator's browser: CSRF, XSS (including through labels returned by websites), DNS rebinding | CSRF tokens plus `Origin`/`Referer` checks (ES-25), strict CSP without inline code (ES-26), autoescaping everywhere and no `safe` filter on external data (ES-28), `Host` validation (ES-27), restricted title formatter (ES-29) |
| Stolen or guessed API token | Tokens of 256 random bits stored as hashes, scope `sync` only (start synchronisations, read run states without personal data), revocable, re-authentication to create or revoke them; refused tokens blocked progressively per address, requests from web pages refused, a budget per token and per minute; creations, revocations, refusals and synchronisations audited (ES-04, ES-23, ES-30) |
| Notification addresses abused to send data away | Notifications carry no personal data (ES-42); addresses stored encrypted, changed only after a re-authentication; Apprise addresses that read a local file or a template, or turn off certificate verification, are refused (the environment variable included), no Apprise plugin directory is ever loaded |

## Out of scope

- An attacker who is **root on the host** or has access to the **Docker
  socket**: they can read the container's memory and environment.
- A compromise of **Paperless-ngx itself**.
- Websites that are themselves compromised and serve malicious documents:
  paperwoob does not open documents, it forwards them to Paperless.

## Residual risks and honest limits

- **Without Landlock** (old kernels, which includes many Synology NAS), worker
  isolation is limited to a separate process under the same user. A malicious
  module could then read files readable by that user, including a key file
  mounted through `PAPERWOOB_SECRET_KEY_FILE`. In that case, provide the key
  through the environment: the main process is non-dumpable (ES-13) and workers
  start with an empty environment, so the key stays out of their reach
  (ES-15). The effective isolation level is shown in the interface.
- **Processes started with `docker exec` inherit the container environment**,
  master key included. This covers the image `HEALTHCHECK`, which Docker runs
  every 30 seconds. paperwoob marks every one of its commands non-dumpable as
  the very first statement of `python -m paperwoob`, but the interpreter
  startup that precedes it (a few tens of milliseconds) leaves a short window
  during which another process of the same user could read
  `/proc/<pid>/environ`. With Landlock, workers cannot read other processes'
  `/proc` entries at all; without Landlock this window is a residual risk.
  Avoid running other commands through `docker exec` on a production
  container.
- **Workers can only reach TCP ports 53, 80 and 443** (plus the ports of
  the configured outbound proxies) when the kernel supports Landlock ABI 4 or
  later: a malicious module cannot talk to Paperless, the web interface or any
  other internal service on another port. A website served on an unusual port
  would therefore be unreachable; report it if you meet one.
- With Landlock ABI 6 or later, workers can neither signal processes outside
  their sandbox (no killing of the main process) nor use abstract UNIX
  sockets.
- **Workers need Internet access** to reach the websites; per-process network
  restrictions are not possible without Linux capabilities. An egress proxy
  with an allow-list is documented in [hardening.md](hardening.md) (ES-16,
  ES-51).
- The primary defence against malicious modules remains the signature chain,
  the pinned keyring and the integrity checks; process isolation is defence in
  depth, not a sandbox for hostile code.

## Unfixed vulnerabilities of the base image (reviewed 2026-11-30)

Trivy reports HIGH vulnerabilities of Debian 13 packages that have no fixed
version yet (CI uses `ignore-unfixed`). Those that touch code paperwoob
relies on were checked against how it is used:

- **CVE-2026-82049** (CPython `tarfile`: a hard link to a symbolic link
  escapes the `data` filter). paperwoob refuses every link and special file
  of a module archive before extracting it, and only extracts archives whose
  signature was verified (`paperwoob.modules.installer.select_members`):
  the vulnerable path is never reached.
- **CVE-2026-19553** (CPython `SSLContext.wrap_bio()` without
  `server_hostname` skips hostname checks). The HTTP clients use
  `wrap_socket` with the host name; the only `wrap_bio` use (httpcore
  TLS-in-TLS through an HTTPS proxy) passes the host name as well.
- **CVE-2026-103995** (CPython `http.client` accepts negative chunk sizes;
  reviewed 2026-12-30, no Debian 13 update planned). It is the counterpart of
  the urllib3 issue fixed in 1.0.2, for code reading a response in pieces
  through `http.client` itself. requests reads chunked responses with
  urllib3's own parser, httpx does not use `http.client`, and paperwoob only
  uses it for the health check of its own server.
- The others (expat, sqlite FTS5 and sessions, ncurses, util-linux, OpenSSL
  QUIC, `html.parser` CPU) concern features paperwoob does not expose to
  untrusted input in the main process (no XML parsing, no FTS5 or session
  extension, no terminal UI, no QUIC); module code that parses untrusted
  HTML runs in confined workers. They are re-checked at every image update.

## Unfixed vulnerabilities of Python dependencies (reviewed 2026-12-30)

Pillow 13.0.0 is a dependency of woob and has two known vulnerabilities
without a fixed release. Both fixes are merged upstream and expected in
Pillow 13.1.0 (planned for 2027-01-02), to be taken once it is older than the
7-day cooldown. The main process never loads Pillow; in the workers, woob and
its official modules (development branch searched on 2026-12-30) use it to
read and compare images such as virtual keyboards and captchas, and to draw a
debugging view of PDF tables.

- **CVE-2026-111497** (out-of-bounds write in the Brotli decoder, critical).
  The Pillow wheels bundle `libbrotlidec` 1.2.0, only for FreeType to
  decompress WOFF2 fonts. Reaching it takes a call to `ImageFont` with a
  WOFF2 file received from a website: neither woob nor any official module
  loads a font, opening an image never does, and Pillow's built-in font is
  TrueType. HTTP responses are not concerned: no Brotli package for Python is
  installed, so urllib3 does not decode `Content-Encoding: br`.
- **CVE-2026-137940** (`ImageMath` division or modulo by -1 stops the
  process, medium). Neither woob nor any official module uses `ImageMath`.
  The worst case is a crashed worker, reported as a failed run. pip-audit
  ignores this identifier only (`ci.yml`, exception validated by the
  maintainer on 2026-12-30), until Pillow 13.1.0 is taken.

A module that reached this code on purpose would be a malicious module, which
already runs arbitrary code in its worker: see the threats in scope above.

pip-audit only knows the second one, because the first belongs to a bundled C
library, and it did not know the urllib3 issues fixed in 1.0.2 when they were
reviewed: the Brotli and negative chunk size reports came from semgrep's
supply-chain rules.
