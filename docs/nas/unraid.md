# paperwoob on Unraid

> This guide follows the platform's documentation; it has not been checked
> on real hardware by the project yet. Please report what differs.

Two ways: the **Docker Compose Manager** plugin (recommended: the reference
file works as is), or a Docker template with the hardening options in
*Extra Parameters*.

Unraid's kernel is recent; whether it enables Landlock depends on the
release. The startup log and the **Security** page state the isolation level
of the workers; if Landlock is missing, keep the master key in the
environment rather than in a mounted file.

## 1. Data folder

```bash
mkdir -p /mnt/user/appdata/paperwoob/data
chown 65532:65532 /mnt/user/appdata/paperwoob/data
chmod 700 /mnt/user/appdata/paperwoob/data
```

Exclude the master key from the appdata backup (see step 2): a backup of
`data` is useless without it, which is the point.

## 2. Master key

```bash
docker run --rm ghcr.io/dim145/paperwoob generate-key
```

Keep it in your password manager and in an environment file readable only
by root, outside `appdata` and excluded from your backups — not on the USB
flash drive, which Unraid's flash backup saves and whose FAT filesystem
ignores file modes. For example `/mnt/user/system/secrets/paperwoob.env`
(mode 600, share excluded from backups):

```
PAPERWOOB_SECRET_KEY=<the key>
```

## 3a. With Docker Compose Manager

Add a stack, paste [`deploy/compose.yaml`](../../deploy/compose.yaml) and
adapt: the image digest, `./data` → `/mnt/user/appdata/paperwoob/data`,
`env_file` → the environment file of step 2, the published address (the
server's LAN IP), `PAPERWOOB_BASE_URL`, `PAPERWOOB_ALLOWED_HOSTS` and the
Paperless network.

## 3b. With a Docker template

*Add Container*, then:

| Field | Value |
|---|---|
| Repository | `ghcr.io/dim145/paperwoob:<version>@sha256:<digest>` |
| Network type | the custom network of Paperless |
| Port | container 8080 → host 8080 (bound to the LAN address if possible) |
| Path | container `/data` → `/mnt/user/appdata/paperwoob/data` |
| Variables | `PAPERWOOB_SECRET_KEY` (masked), `PAPERWOOB_PAPERLESS_URL`, `PAPERWOOB_BASE_URL`, `PAPERWOOB_ALLOWED_HOSTS`, `TZ` |
| Extra Parameters | `--user 65532:65532 --read-only --cap-drop ALL --security-opt no-new-privileges:true --tmpfs /tmp:rw,noexec,nosuid,nodev,size=256m --memory 512m --pids-limit 128` |

Do not tick *Privileged*, and do not use `PUID`/`PGID`: paperwoob does not
read them.

## 4. First start

The container log shows the installation token; open
`http://<server>:8080` and enter it in the setup wizard.

Behind Unraid's reverse proxy (SWAG, Nginx Proxy Manager…), set
`PAPERWOOB_TRUSTED_PROXIES` to the proxy's address; TOTP becomes mandatory.
Reach it from outside through a VPN (WireGuard, Tailscale), not by opening a
port.
