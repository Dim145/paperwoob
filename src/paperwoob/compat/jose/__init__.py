"""Minimal stand-in for the ``python-jose`` package, for woob modules only.

The official ``bouygues`` module imports ``jose`` only to read the claims of
an OpenID token *without verifying it*. ``python-jose`` 3.5.0 carries an
unfixed critical advisory (CVE-2026-85394) and pulls ``ecdsa`` (unfixed
CVE-2024-23342); neither code path is needed for that use. This package
provides just ``jwt.get_unverified_claims`` / ``jwt.get_unverified_header``.

Anything that would verify or create a signature raises ``JWTError``: a
module needing it fails with an explicit module error instead of silently
using weaker code. This directory is only on the ``PYTHONPATH`` of worker
processes; the main process never imports it.
"""

from . import exceptions, jwt

__all__ = ["exceptions", "jwt"]
__version__ = "0+paperwoob.minimal"
