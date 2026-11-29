"""In-memory package metadata for the worker-only shims.

woob checks a module's ``requirements.txt`` with ``importlib.metadata``
(``ModulesLoader.check_version``). The shims are declared here, in memory, so
that this check passes without a ``.dist-info`` directory on disk: such a
directory would make vulnerability scanners report the real package and its
advisories, which are not shipped.
"""

from __future__ import annotations

import re
import sys
from collections.abc import Iterator
from importlib import metadata
from pathlib import Path
from typing import Any, Final

#: Distribution name -> version announced for the shim (PEP 440 local label).
SHIMS: Final = {"python-jose": "3.5.0+paperwoob.shim"}


def _normalise(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


class _ShimDistribution(metadata.Distribution):
    def __init__(self, name: str, version: str) -> None:
        self._name = name
        self._version = version

    def read_text(self, filename: str) -> str | None:
        if filename == "METADATA":
            return (
                f"Metadata-Version: 2.1\nName: {self._name}\nVersion: {self._version}\n"
                "Summary: minimal stand-in shipped by paperwoob for woob modules\n"
            )
        return None

    def locate_file(self, path: Any) -> Path:
        return Path(__file__).resolve().parent / str(path)


class _ShimFinder(metadata.DistributionFinder):
    def find_distributions(
        self, context: metadata.DistributionFinder.Context | None = None
    ) -> Iterator[metadata.Distribution]:
        wanted = getattr(context, "name", None) if context is not None else None
        for name, version in SHIMS.items():
            if wanted is None or _normalise(wanted) == name:
                yield _ShimDistribution(name, version)

    def find_spec(self, *_args: Any, **_kwargs: Any) -> None:
        return None


def install() -> None:
    """Register the shim metadata (workers only, idempotent)."""
    if not any(isinstance(finder, _ShimFinder) for finder in sys.meta_path):
        sys.meta_path.append(_ShimFinder())
