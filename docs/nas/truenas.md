# paperwoob on TrueNAS SCALE

> This guide follows the platform's documentation; it has not been checked
> on real hardware by the project yet. Please report what differs.

TrueNAS SCALE 24.10 and later run apps with Docker. paperwoob installs as a
**custom app from YAML** ("Install via YAML"), which accepts the reference
Compose file with its hardening options.

TrueNAS kernels are recent (6.x); the startup log and the **Security** page
state whether Landlock confines the workers.

## 1. Dataset

Create a dataset, for example `tank/apps/paperwoob`, then in a shell:

```bash
mkdir -p /mnt/tank/apps/paperwoob/data
chown 65532:65532 /mnt/tank/apps/paperwoob/data
chmod 700 /mnt/tank/apps/paperwoob/data
```

Snapshots and replication of this dataset are fine: secrets in it are
encrypted with the master key, which must stay **out** of the dataset.

## 2. Master key

```bash
docker run --rm ghcr.io/dim145/paperwoob generate-key
```

Keep it in your password manager. TrueNAS stores the YAML of a custom app in
its configuration, so prefer an environment file on another dataset, readable
by root only (mode 600), referenced by `env_file:`.

## 3. App

**Apps → Discover Apps → ⋮ → Install via YAML**, name `paperwoob`, and paste
[`deploy/compose.yaml`](../../deploy/compose.yaml) adapted:

- `image:` pinned by digest;
- `volumes:` `/mnt/tank/apps/paperwoob/data:/data`;
- `env_file:` the absolute path of the environment file;
- `ports:` the LAN address of the NAS;
- `PAPERWOOB_BASE_URL`, `PAPERWOOB_ALLOWED_HOSTS`, `TZ`;
- `networks:` the network of the Paperless app, declared `external: true`
  (`docker network ls` lists it).

Keep `read_only`, `cap_drop`, `security_opt`, `tmpfs`, `mem_limit` and
`pids_limit` as they are.

## 4. First start

The app's logs show the installation token; open the address in a browser
and enter it in the setup wizard.

For remote access, use the TrueNAS VPN options or Tailscale rather than
opening a port; behind a reverse proxy, set `PAPERWOOB_TRUSTED_PROXIES` to
its address (TOTP becomes mandatory).
