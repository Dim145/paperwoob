"""Project-wide constants.

Values here are part of the security posture of the image: changing one of them
must be reviewed like a code change.
"""

from typing import Final

#: Public image reference, used in operator-facing messages.
IMAGE_REF: Final = "ghcr.io/dim145/paperwoob"

#: Prefix shared by every environment variable read by paperwoob.
ENV_PREFIX: Final = "PAPERWOOB_"

#: Official woob module repository. ``%(version)s`` is the woob major version,
#: exactly as in woob's own default ``sources.list``.
OFFICIAL_WOOB_REPOSITORY: Final = "https://updates.woob.tech/%(version)s/main/"

#: SHA-256 of the official repository keyring (``trusted.gpg``), pinned per
#: image (WM-10). Retrieved on 2026-11-29 over HTTPS from
#: https://updates.woob.tech/3/main/trusted.gpg (``key_update = 202103171007``).
#: woob itself displays the SHA-1 of the same file
#: (``b5fc136c2d500b8483696a0ee722865842a4cc45``) when it asks to trust it.
#: Cross-checked on 2026-11-30: the signing key it holds also signs the woob
#: release tags on GitLab (see docs/woob-notes.md, "Keyring trust").
OFFICIAL_WOOB_KEYRING_SHA256: Final = (
    "a1755b379793ff4922a7bfb5f566c019205f805b96f3420aee95938cd0d1634a"
)

#: Default listening port: unprivileged, so the container needs no capability.
DEFAULT_PORT: Final = 8080

#: Default UID/GID of the image user (distroless ``nonroot``).
DEFAULT_UID: Final = 65532
