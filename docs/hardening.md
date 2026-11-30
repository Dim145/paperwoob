# Hardening guide

The reference deployment ([`deploy/compose.yaml`](../deploy/compose.yaml)) is
already the most restrictive configuration Docker allows without extra
tooling, and it is exercised by CI on every change. This guide explains each
option and the decisions you still have to make.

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
- Behind a reverse proxy: HTTPS only, and list the proxy in
  `PAPERWOOB_TRUSTED_PROXIES` so that `X-Forwarded-*` headers are honoured
  (they are ignored from any other address). With the local login, TOTP is
  then mandatory (ES-53): the setup wizard asks for it.
- Never expose paperwoob on the Internet without a VPN or an authenticating
  proxy in front of it: it holds the keys to your customer accounts.

### Behind a reverse proxy

Example with Caddy on the same Docker network (`proxy`), paperwoob reachable
as `https://paperwoob.home.lan`:

```caddyfile
paperwoob.home.lan {
	tls internal          # or your own certificate
	reverse_proxy paperwoob:8080
}
```

```yaml
services:
  caddy:
    # ...
    networks:
      proxy:
        ipv4_address: 172.30.0.2      # a fixed address for the proxy
  paperwoob:
    # ... the reference service, without "ports:" (only the proxy reaches it)
    environment:
      PAPERWOOB_BASE_URL: https://paperwoob.home.lan
      PAPERWOOB_ALLOWED_HOSTS: paperwoob.home.lan
      PAPERWOOB_TRUSTED_PROXIES: 172.30.0.2/32   # the proxy only, not its network
    networks: [paperless, proxy]
networks:
  proxy:
    ipam:
      config: [{subnet: 172.30.0.0/24}]
```

paperwoob then sees the client's address and HTTPS from the proxy's
headers: cookies get the `Secure` flag and the `__Host-` prefix, and HSTS is
sent. Trust the proxy's own address, never a whole network: any container of
a trusted range could forge the forwarded headers (the client address used
by the rate limits and the audit log).

With an authenticating proxy (Authelia, Authentik, oauth2-proxy…), set
`PAPERWOOB_AUTH_MODE=proxy`: paperwoob reads the user from
`PAPERWOOB_PROXY_USER_HEADER` (`Remote-User` by default), only from the
trusted proxies, and leaves the password, the second factor and the
re-authentication to the proxy. A request carrying the header from any other
address is refused and audited. In this mode the trusted addresses must be
**only** the authenticating proxy's, and paperwoob must not publish its
port: whoever can send requests from a trusted address can name any user.

## Paperless user with minimal permissions (ES-31)

Never give paperwoob the token of an administrator. In Paperless-ngx 3.x:

1. *Settings → Users & Groups → Add user* `paperwoob`: active, **not**
   superuser, **not** staff, no group with more rights.
2. Grant only these permissions:
   - Document: *Add* — and *View* (optional: lets paperwoob detect documents
     already in Paperless before uploading them);
   - PaperlessTask: *View*;
   - Correspondent, Tag, DocumentType, StoragePath, CustomField: *View*;
   - Correspondent and Tag: *Add*, only if you want paperwoob to create missing
     correspondents and the `paperwoob` tag itself. Otherwise create them
     yourself, without owner, so that every user sees them.
3. Log in once as `paperwoob` (or use the API) to create its API token, and
   give that token to paperwoob (`PAPERWOOB_PAPERLESS_TOKEN` or
   `paperless configure`).
4. Check the connection in **Settings → Paperless** (or `paperless check`
   from the command line): it lists missing permissions and warns
   permanently if the token has administration rights. paperwoob checks it
   again every day.

**Who sees the imported documents?** Paperless gives every document to the
user who uploaded it: the `paperwoob` user. Superusers see everything; other
users need a Paperless *workflow* — trigger "Consumption started", source "API
upload" — whose action assigns the owner (or view permissions) you want. This
keeps paperwoob's own rights minimal.

Plain HTTP towards Paperless is accepted without warning only for local
destinations (Docker service names, private addresses, `.lan`, `.home.arpa`…);
use HTTPS otherwise. A private CA can be added with `PAPERWOOB_CA_BUNDLE`;
certificate verification can never be disabled.

## Worker isolation

Every synchronisation runs woob module code in a separate, short-lived worker
process that never receives the master key nor other accounts' secrets; with
Landlock it cannot read the database either. When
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
route the traffic through an allow-list proxy and set `HTTP_PROXY`,
`HTTPS_PROXY` and `NO_PROXY`: workers inherit them, their ports are added to
the Landlock allow-list, and the woob repository and the notifications use
them too. Paperless is always reached directly.

This only restricts the workers if the proxy is their **only** way out:
woob honours the proxy variables, but a hostile module could open its own
connections, and Landlock allows ports 53, 80 and 443 to any destination.
Every network paperwoob joins must therefore be internal (no route to the
Internet), including the one it shares with Paperless.

Example with Squid, allowing only the woob repository, the websites of your
accounts and your notification service:

```
# squid.conf
acl allowed dstdomain .woob.tech .bouyguestelecom.fr .payfit.com ntfy.example.org
acl SSL_ports port 443
acl CONNECT method CONNECT
http_access deny CONNECT !SSL_ports
http_access allow allowed
http_access deny all
http_port 3128
```

```yaml
services:
  egress:
    image: ubuntu/squid   # pin it by digest
    volumes: ["./squid.conf:/etc/squid/squid.conf:ro"]
    networks: [egress, outside]
  paperwoob:
    environment:
      PAPERWOOB_PAPERLESS_URL: http://webserver:8000
      HTTP_PROXY: http://egress:3128
      HTTPS_PROXY: http://egress:3128
      NO_PROXY: webserver,localhost
    networks: [to-paperless, egress]   # internal networks only
networks:
  egress:
    internal: true
  to-paperless:
    internal: true     # join Paperless's webserver to it in its own Compose file
  outside: {}
```

Publishing paperwoob's port needs a non-internal network: put a reverse
proxy in front instead (see above), on its own internal network with
paperwoob.

A blocked domain makes the synchronisation fail as "website unavailable".
Some modules call several domains (authentication, content delivery): the
diagnostic mode with its HTTP capture lists every request a module makes, so
you can complete the allow-list as you add accounts.

## Notifications

Notification addresses hold tokens: set them in `PAPERWOOB_APPRISE_URLS`
(or its `_FILE` variant) or in the settings, where they are stored
encrypted and never shown again. Notifications only carry the account name,
the event, counts and a link; never the content of the documents nor the
messages of the websites.

## Updates

- Pin the image by digest in your Compose file and update it on purpose;
  each release is signed and comes with an SBOM and a provenance attestation
  ([verification](verify.md)).
- woob modules update themselves by default, signed and integrity-checked;
  set `PAPERWOOB_WOOB_UPDATE_POLICY=notify` to approve each update, or freeze
  a module from its page.
