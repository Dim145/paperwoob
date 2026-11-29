# Hardening guide

The reference deployment ([`deploy/compose.yaml`](../deploy/compose.yaml)) is
already the most restrictive configuration Docker allows without extra
tooling, and it is exercised by CI on every change. This guide explains each
option and the decisions you still have to make.

> Sections marked *(planned)* describe features of later milestones.

## Container options

| Option | Why |
|---|---|
| `user: "65532:65532"` | Non-root. Any other UID works: give it the `./data` directory. paperwoob never `chown`s (that would require capabilities), so there is no `PUID`/`PGID`. |
| `read_only: true` | The root filesystem is immutable. Only `/data` (volume) and `/tmp` (tmpfs) are writable. |
| `cap_drop: [ALL]` | paperwoob needs no Linux capability at all; it listens on 8080. |
| `security_opt: [no-new-privileges:true]` | No privilege escalation through setuid binaries (there are none in the image anyway). |
| `tmpfs: /tmp:rw,noexec,nosuid,nodev,size=256m` | Documents in transit and worker directories live in memory and vanish on restart. |
| `mem_limit`, `pids_limit` | Bound the resources of the whole container; workers have their own limits. |

Keep Docker's default seccomp and AppArmor profiles. **Never** use
`privileged: true`, `seccomp:unconfined`, `apparmor:unconfined`, the host
network, the host PID namespace, devices, or a mounted Docker socket.

Do not set `init: true`: the Python process must be PID 1 so that no other
process in the container holds the environment containing the master key
(ES-13). paperwoob handles `SIGTERM` and reaps its children itself.

## The master key

- Generate it with `docker run --rm ghcr.io/dim145/paperwoob generate-key`.
- Store it in `paperwoob.env` with mode `600`, owned by the user running
  Docker, **and** in a password manager.
- **Never** store it next to the backups of `./data`: a backup is useless
  without the key, which is exactly the point. Losing the key means re-entering
  every credential.
- Prefer the environment variable over `PAPERWOOB_SECRET_KEY_FILE` when your
  kernel lacks Landlock (see [threat-model.md](threat-model.md)).
- Key rotation:
  1. set `PAPERWOOB_SECRET_KEY=<new key>,<old key>` and stop the service;
  2. `docker compose run --rm paperwoob rotate-key` re-encrypts every secret
     in one transaction (nothing changes if a value cannot be decrypted);
  3. remove the old key from the variable and start the service again.

## Exposure

- Publish the port on the LAN address of the NAS (or a VPN), never on all
  interfaces of an Internet-facing host.
- Set `PAPERWOOB_BASE_URL` and `PAPERWOOB_ALLOWED_HOSTS` to the exact names you
  use. Requests with any other `Host` header are rejected (DNS-rebinding
  protection). If you access paperwoob by IP address, add that IP.
- Behind a reverse proxy: HTTPS only, enable TOTP, and list the proxy in
  `PAPERWOOB_TRUSTED_PROXIES` so that `X-Forwarded-*` headers are honoured
  (they are ignored from any other address).

## Paperless user with minimal permissions *(planned, milestone J2)*

Create a dedicated Paperless user for paperwoob and give it only:

- add documents;
- view tasks;
- view correspondents, tags, document types, storage paths and custom fields;
- create correspondents and tags, only if you want paperwoob to offer it.

paperwoob warns permanently if its token has administrator rights.

## Worker isolation

Every synchronisation runs woob module code in a separate, short-lived worker
process that never sees the master key, the database or other accounts. When
the kernel supports Landlock (Linux 5.13+, enabled in most distributions,
allowed by Docker's default seccomp profile), the worker also confines itself:

- read-only access to Python, the application and the one module directory it
  needs; read-write access to its private directory in `/tmp` only;
- TCP connections only to ports 53, 80 and 443 and to the outbound proxy
  ports (Landlock ABI 4+);
- no signals to, nor abstract sockets with, processes outside its sandbox
  (ABI 6+).

The startup logs state the effective level. `PAPERWOOB_WORKER_SANDBOX=required`
refuses to run workers without Landlock; `off` is discouraged.

## Egress proxy

Workers need Internet access to reach the websites. To restrict it further,
route the traffic through an allow-list proxy (for example Squid or
Tinyproxy) and set `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY`: workers inherit
them and their ports are added to the Landlock allow-list. A complete example
will be added with the documentation milestone.
