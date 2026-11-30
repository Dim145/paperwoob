"""Where module code may be loaded from.

Modules installed from signed repositories live in woob's own layout under
``/data/woob/datadir/modules/<woob version>/woob_modules`` (verified in woob
3.7: ``Repositories.MODULES_DIR`` / ``MODULES_SUBDIR``). Local, unsigned
module directories are only accepted when
``PAPERWOOB_ALLOW_UNSIGNED_REPOSITORIES=true`` (WM-13).
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path
from typing import Final

from paperwoob.config import Settings
from paperwoob.storage import WoobPaths

MODULE_NAME_RE: Final = re.compile(r"^[a-z][a-z0-9_]{0,63}\Z")


class ModuleNotInstalledError(LookupError):
    """The module is not installed in any allowed directory."""


class UnsignedModulesRefused(PermissionError):  # noqa: N818
    """A local module directory was given while unsigned repositories are disabled."""


def woob_core_version() -> str:
    from woob import __version__  # noqa: PLC0415 - woob core only, no module code

    return str(__version__)


def installed_modules_dir(settings: Settings) -> Path:
    paths = WoobPaths.under(settings.data_dir)
    return paths.datadir / "modules" / woob_core_version() / "woob_modules"


def validate_module_name(name: str) -> str:
    if not MODULE_NAME_RE.match(name):
        raise ValueError(f"invalid module name {name!r}")
    return name


def module_dirs(settings: Settings, extra: Sequence[Path] = ()) -> list[Path]:
    if extra and not settings.allow_unsigned_repositories:
        raise UnsignedModulesRefused(
            "local module directories are unsigned: set "
            "PAPERWOOB_ALLOW_UNSIGNED_REPOSITORIES=true to use them (development only)"
        )
    return [installed_modules_dir(settings), *(p.resolve() for p in extra)]


def resolve_module_dir(settings: Settings, module: str, extra: Sequence[Path] = ()) -> Path:
    """Return the directory from which ``module`` will be loaded."""
    validate_module_name(module)
    for directory in module_dirs(settings, extra):
        if (directory / module / "__init__.py").is_file() or (directory / f"{module}.py").is_file():
            return directory
    raise ModuleNotInstalledError(f"module {module!r} is not installed")
