"""Worker calls made by the interface (ES-10: module code never runs here).

Reading a module's parameters, validating them with the module's own rules
(including its regular expressions, which are untrusted and therefore never
evaluated in the main process) and testing a login all happen in an
ephemeral, confined worker.
"""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass, field
from pathlib import Path

from paperwoob.config import Settings
from paperwoob.enums import ErrorKind
from paperwoob.module_paths import (
    ModuleNotInstalledError,
    installed_modules_dir,
    validate_module_name,
)
from paperwoob.modules.integrity import ModulesBusyError, ModuleTamperedError, verified_module_dir
from paperwoob.providers.base import ModuleInfo, ProviderError, RemoteSubscription
from paperwoob.sync.engine import worker_options
from paperwoob.worker.client import WorkerSession

logger = logging.getLogger(__name__)


class ModuleUnavailable(Exception):  # noqa: N818
    """The module is not installed or cannot be read; message is safe to show."""


def installed_modules(settings: Settings) -> list[str]:
    """Names of the installed modules (directory listing only, no code loaded)."""
    root = installed_modules_dir(settings)
    if not root.is_dir():
        return []
    names = []
    for entry in sorted(root.iterdir()):
        if entry.name.startswith(("_", ".")):
            continue
        if entry.is_dir() and (entry / "__init__.py").is_file():
            try:
                names.append(validate_module_name(entry.name))
            except ValueError:
                continue
    return names


class ModuleInfoCache:
    """Module descriptions, refreshed when the module directory changes."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._items: dict[str, tuple[float, ModuleInfo]] = {}

    def get(self, settings: Settings, module: str) -> ModuleInfo:
        try:
            directory = verified_module_dir(settings, module, actor="web")
        except (ModuleNotInstalledError, ValueError) as exc:
            raise ModuleUnavailable(f"module {module!r} is not installed") from exc
        except (ModuleTamperedError, ModulesBusyError) as exc:
            raise ModuleUnavailable(str(exc)) from exc
        stamp = (directory / module).stat().st_mtime if (directory / module).exists() else 0.0
        with self._lock:
            cached = self._items.get(module)
        if cached is not None and cached[0] == stamp:
            return cached[1]
        info = _describe(settings, directory, module)
        with self._lock:
            self._items[module] = (stamp, info)
        return info


def _session(settings: Settings, directory: Path, label: str, secrets: list[str]) -> WorkerSession:
    return WorkerSession(
        worker_options(settings), modules_dir=directory, label=label, secrets=secrets
    )


def _describe(settings: Settings, directory: Path, module: str) -> ModuleInfo:
    try:
        with _session(settings, directory, "describe", []) as worker:
            return worker.describe(module)
    except ProviderError as exc:
        raise ModuleUnavailable(exc.message or exc.kind.value) from exc


def validate(settings: Settings, module: str, params: dict[str, str]) -> list[str]:
    """Keys the module refuses (its own rules, evaluated in a worker)."""
    try:
        directory = verified_module_dir(settings, module, actor="web")
    except (ModuleTamperedError, ModulesBusyError) as exc:
        raise ModuleUnavailable(str(exc)) from exc
    secrets = [v for v in params.values() if len(v) >= 6]
    with _session(settings, directory, "validate", secrets) as worker:
        return worker.validate(module, params)


@dataclass(slots=True)
class LoginTest:
    valid: bool
    kind: str = ""
    message: str = ""
    subscriptions: list[RemoteSubscription] = field(default_factory=list)


def test_login(settings: Settings, module: str, backend: str, params: dict[str, str]) -> LoginTest:
    """WM-35: check the credentials and list the subscriptions, non-interactively."""
    try:
        directory = verified_module_dir(settings, module, actor="web")
    except (ModuleTamperedError, ModulesBusyError) as exc:
        return LoginTest(False, ErrorKind.MODULE_TAMPERED.value, str(exc))
    secrets = [v for v in params.values() if len(v) >= 6]
    try:
        with _session(settings, directory, "check", secrets) as worker:
            worker.open(module, backend, params, {}, interactive=False)
            result = worker.check_credentials()
            subscriptions = worker.list_subscriptions() if result.valid else []
            worker.close()
    except ProviderError as exc:
        return LoginTest(False, exc.kind.value, exc.message or "")
    return LoginTest(result.valid, "", result.message or "", subscriptions)
