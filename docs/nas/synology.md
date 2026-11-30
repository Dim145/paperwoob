# paperwoob on a Synology NAS

> This guide follows the platform's documentation; it has not been checked
> on real hardware by the project yet. Please report what differs.

Target: DSM 7.2 with **Container Manager** (Docker Compose "projects"),
whose Compose support accepts the reference hardening options: read-only
filesystem, no capability, `no-new-privileges`, tmpfs, memory and process
limits.

## Before you start

- Paperless-ngx runs as a Container Manager project too; note the name of
  its network (`paperless_default` when the project is called `paperless`).
- Most Synology kernels are older than 5.13: **Landlock is unavailable**,
  so workers are isolated as separate processes only (the startup log and
  the **Security** page state the level). Keep the master key in the
  environment file, not in a `_FILE` mounted next to it (see the
  [threat model](../threat-model.md#residual-risks-and-honest-limits)).

## 1. Folders

Create a shared folder, for example `docker`, then in an SSH session:

```bash
sudo mkdir -p /volume1/docker/paperwoob/data
sudo chown 65532:65532 /volume1/docker/paperwoob/data
sudo chmod 700 /volume1/docker/paperwoob/data
```

paperwoob never changes owners itself (that would need privileges): the data
folder must belong to the container user, `65532`, or to the user you set
with `user:`.

## 2. Master key and environment file

```bash
cd /volume1/docker/paperwoob
sudo docker run --rm ghcr.io/dim145/paperwoob generate-key
sudo sh -c 'umask 077; cat > paperwoob.env' <<'EOF'
PAPERWOOB_SECRET_KEY=<the key>
EOF
```

Keep a copy of the key in your password manager, **not** in Hyper Backup
with the rest of the folder: a backup of `data` is useless without it, which
is the point.

## 3. Project

In Container Manager, **Project → Create**, path `/volume1/docker/paperwoob`,
source "Create docker-compose.yml", and paste
[`deploy/compose.yaml`](../../deploy/compose.yaml), adapted:

- `image:` the release you want, pinned by digest;
- `ports:` the LAN address of the NAS, e.g. `"192.168.1.10:8080:8080"`;
- `PAPERWOOB_BASE_URL` and `PAPERWOOB_ALLOWED_HOSTS`: the name you will use,
  e.g. `http://nas.home.lan:8080` and `nas.home.lan` (add the IP address if
  you browse by IP);
- `networks:` the Paperless network name.

Start the project, open **Container → paperwoob → Log** and copy the
installation token, then open the address in a browser: the setup wizard
asks for it.

## Reverse proxy

DSM's reverse proxy (**Control Panel → Login Portal → Advanced → Reverse
Proxy**) can publish paperwoob over HTTPS. Then set
`PAPERWOOB_TRUSTED_PROXIES` to the address the proxy uses to reach the
container (the Docker gateway of the project's network, e.g.
`172.20.0.1/32`); TOTP becomes mandatory. Do not open it to the Internet:
use Synology's VPN Server or Tailscale instead.

## Updates

Pull the new image digest in the project, then **Build**: the database is
migrated at start-up. woob modules update themselves according to the
policy shown on the **woob modules** page.
