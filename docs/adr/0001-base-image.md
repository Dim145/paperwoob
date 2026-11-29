# ADR 0001 — Base image: distroless Python on Debian 13

- Status: accepted (milestone J0, 2026-11-29)
- Requirements: CT-01, CT-02, CT-12, PK-01

## Context

The runtime image must contain no shell, no package manager and no compiler,
run on amd64 and arm64, and be pinned by digest. Two candidates were
considered: Google's distroless Python images (Debian) and Chainguard's
Python image (Wolfi).

The choice is constrained by woob:

- woob 3.7 declares `requires-python >= 3.7` and its classifiers stop at 3.11,
  but it uses no module removed from the standard library up to 3.13
  (checked in the 3.7 sources), and the test suite plus the image smoke test
  import it successfully on Python 3.12 and 3.13.
- woob verifies module and keyring signatures by running an external `gpg` or
  `gpgv` binary. **When neither is found, woob silently skips the
  verification** (`woob/core/repositories.py`, `install` and
  `update_repositories`). The image must therefore ship `gpgv` (CT-02).

## Decision

- Runtime: `gcr.io/distroless/python3-debian13:nonroot`, pinned by digest.
  It ships Debian's Python 3.13, glibc, CA certificates and the `nonroot`
  user (65532), for amd64 and arm64.
- Builder: `debian:13-slim`, pinned by digest, **the same Debian release**, so
  that the virtualenv built against `/usr/bin/python3` and the shared
  libraries copied for `gpgv` match the runtime exactly.
- `gpgv` is copied from the builder together with the only two libraries the
  runtime lacks (`libgcrypt`, `libgpg-error`). Nothing else is added.
- Dependencies are installed by `uv` from the hash-pinned lock file into
  `/opt/venv`; the application code is copied to `/app` and byte-compiled. No
  build backend runs in the image.

## Alternatives

- **Chainguard / Wolfi Python**: excellent CVE record and patch cadence, but
  the free tier only offers the `latest` tag, so the Python minor version can
  change under a digest update and break woob without warning. `gpgv` would
  also have to be copied from a Wolfi build stage, with the same complexity.
- **distroless Debian 12**: Python 3.11, the last version woob officially
  lists, but Debian 12 is oldstable; Debian 13 brings a supported Python 3.13
  and newer libraries for the same cost.
- **python:3.13-slim**: contains a shell and a package manager (CT-01).

## Consequences

- Python upgrades follow Debian's stable release (3.13 for Debian 13). Moving
  to the next Debian release is a deliberate change of this ADR.
- Renovate updates both digests together (see `renovate.json`).
- Image size (uncompressed) at J0: about 323 MiB, of which ~151 MiB is the
  virtualenv, mostly woob's dependencies (babel, pycountry, Pillow, lxml).
