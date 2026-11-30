# Verifying a release

Every image published on `ghcr.io/dim145/paperwoob` is built by the
[release workflow](../.github/workflows/release.yml) from a version tag,
after the whole CI passed on that commit (PK-04). It is:

- **signed** with [cosign](https://docs.sigstore.dev/) in keyless mode: the
  certificate binds the signature to that workflow and tag through GitHub's
  OIDC identity, and the signature is recorded in the public Rekor log;
- accompanied by a **provenance attestation** (SLSA, how and from which
  commit it was built) and an **SBOM attestation** (SPDX, every package in
  the image), both signed the same way and pushed next to the image;
- listed in the GitHub release with its digest, its size and the SBOM file.

Use the digest of the release notes (`@sha256:…`) in your Compose file:
tags can be moved, digests cannot.

## Signature

With cosign 3 or later (the signatures use Sigstore's bundle format, stored
next to the image; cosign 2 answers "no signatures found"):

```bash
cosign verify ghcr.io/dim145/paperwoob@sha256:<digest> \
  --certificate-identity-regexp '^https://github\.com/Dim145/paperwoob/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

A successful verification prints the signed payload; any other identity
(a fork, another workflow, a branch) fails.

## Provenance and SBOM

With the GitHub CLI:

```bash
gh attestation verify oci://ghcr.io/dim145/paperwoob@sha256:<digest> \
  --repo Dim145/paperwoob \
  --signer-workflow Dim145/paperwoob/.github/workflows/release.yml
gh attestation verify oci://ghcr.io/dim145/paperwoob@sha256:<digest> \
  --repo Dim145/paperwoob \
  --signer-workflow Dim145/paperwoob/.github/workflows/release.yml \
  --predicate-type https://spdx.dev/Document/v2.3
```

The SBOM itself is attached to the GitHub release (`paperwoob.spdx.json`),
and BuildKit's own SBOM and provenance can be read with:

```bash
docker buildx imagetools inspect ghcr.io/dim145/paperwoob@sha256:<digest> \
  --format '{{ json .SBOM }}'
```

The release workflow runs these same verifications before giving the image
its version tags.

## Vulnerabilities

The published image (both platforms) is scanned before it gets its version
tags: Trivy must find no critical or high vulnerability with a fix
available. Every week the latest release is
scanned again; a finding opens an issue and leads to a patch release.
Vulnerabilities of the base image that have no fix yet are assessed in the
[threat model](threat-model.md#unfixed-vulnerabilities-of-the-base-image-reviewed-2026-11-30).
