"""Update policies, freeze, rollback, restoration and removal (WM-22 to WM-27).

Effective update policy of a module: its own policy (``auto``, ``notify``,
``frozen``) or, when it inherits, ``PAPERWOOB_WOOB_UPDATE_POLICY`` (``auto``,
``notify``, ``off``). Automatic checks (:func:`update_modules` with
``honour_policies``) install updates only for ``auto`` modules; ``notify``
ones are reported; ``off`` and ``frozen`` ones are left alone. A frozen
module is never updated, even by hand, until its policy changes.

A rollback reinstalls the previous version from the kept archive, after
checking its signature again with the stored keyring (no network needed),
and freezes the module so that the next automatic check does not bring the
faulty version back.
"""

from __future__ import annotations

import shutil
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from paperwoob import audit, settings_store
from paperwoob.accounts import SECRET_MODE_ASK
from paperwoob.config import Settings, UpdatePolicy
from paperwoob.db.models import Account, Module, Repository
from paperwoob.db.types import utcnow
from paperwoob.enums import (
    AccountStatus,
    ModuleEventKind,
    ModuleStatus,
    ModuleUpdatePolicy,
    RepositoryKind,
)
from paperwoob.module_paths import installed_modules_dir, validate_module_name
from paperwoob.modules.catalogue import (
    ensure_official_repository,
    load_keyring,
    offers,
    refresh_repository,
)
from paperwoob.modules.gpg import GpgvVerifier, SignatureError
from paperwoob.modules.installer import (
    InstallResult,
    ModuleInstallError,
    deploy,
    install_module,
    log_event,
    prune_archives,
    read_archive,
    recover_staging,
    verify_archive,
)
from paperwoob.modules.integrity import (
    ModulesBusyError,
    ModuleTamperedError,
    operation_lock,
    swap_lock,
)
from paperwoob.modules.parameters import review_parameters
from paperwoob.modules.repository import RepositoryClient, RepositoryError, SignatureVerifier
from paperwoob.providers.base import ProviderError
from paperwoob.storage import WoobPaths
from paperwoob.vault import Vault

FROZEN = "frozen"


#: Global policy chosen in the interface when the environment does not set it.
GLOBAL_POLICY_SETTING = "modules.update_policy"


def global_policy(session: Session, settings: Settings) -> UpdatePolicy:
    """``PAPERWOOB_WOOB_UPDATE_POLICY`` when set, else the interface choice (EF-65)."""
    if settings.woob_update_policy_locked:
        return settings.woob_update_policy
    stored = settings_store.get(session, GLOBAL_POLICY_SETTING)
    try:
        return UpdatePolicy(stored) if stored else settings.woob_update_policy
    except ValueError:
        return settings.woob_update_policy


def set_global_policy(
    session: Session, settings: Settings, policy: UpdatePolicy, *, actor: str
) -> None:
    if settings.woob_update_policy_locked:
        raise ModuleInstallError("the update policy is set by PAPERWOOB_WOOB_UPDATE_POLICY")
    settings_store.set_value(session, GLOBAL_POLICY_SETTING, policy.value, actor=actor)
    session.commit()


def effective_policy(module: Module, default: UpdatePolicy) -> str:
    """``auto``, ``notify``, ``off`` or ``frozen``; ``default`` is :func:`global_policy`."""
    if module.update_policy is ModuleUpdatePolicy.INHERIT:
        return default.value
    return module.update_policy.value


def installed_module(session: Session, name: str) -> Module:
    try:
        validate_module_name(name)  # before any path is built from it
    except ValueError as exc:
        raise ModuleInstallError(str(exc)) from None
    module = session.get(Module, name)
    if module is None or module.installed_version is None:
        raise ModuleInstallError(f"module {name!r} is not installed")
    return module


def set_update_policy(
    session: Session, name: str, policy: ModuleUpdatePolicy, *, actor: str
) -> Module:
    module = installed_module(session, name)
    previous = module.update_policy
    module.update_policy = policy
    audit.record(
        session,
        "module.policy",
        actor=actor,
        target=name,
        details={"from": previous.value, "to": policy.value},
    )
    session.commit()
    return module


# --------------------------------------------------------------------------- from archives


def _redeploy(
    session: Session,
    settings: Settings,
    name: str,
    *,
    version_of: Callable[[Module], str | None],
    event: ModuleEventKind,
    actor: str,
    verifier: SignatureVerifier | None,
    apply: Callable[[Module, dict[str, str]], dict[str, object]],
) -> InstallResult:
    checker = verifier or GpgvVerifier.locate(settings.worker_sandbox.value)
    paths = WoobPaths.under(settings.data_dir)
    modules_dir = installed_modules_dir(settings)
    with operation_lock(paths) as staging:
        recover_staging(staging, modules_dir)
        module = installed_module(session, name)
        version = version_of(module)
        if version is None:
            raise ModuleInstallError(f"module {name!r} has no previous version to go back to")
        stored = read_archive(paths, name, version)
        if stored is None:
            raise ModuleInstallError(f"the archive of {name} {version} is not kept")
        repository = session.get(Repository, module.repository_id) if module.repository_id else None
        if repository is None:
            raise ModuleInstallError(f"the repository of module {name!r} is unknown")
        archive, signature = stored
        signers = verify_archive(
            session,
            checker,
            load_keyring(settings, repository),
            name=name,
            version=version,
            archive=archive,
            signature=signature,
            actor=actor,
        )
        from_version = module.installed_version

        def record(manifest: dict[str, str]) -> None:
            details = apply(module, manifest)
            module.integrity_manifest = manifest
            module.installed_at = utcnow()
            module.status = ModuleStatus.UP_TO_DATE
            module.status_message = None
            log_event(
                session,
                name=name,
                event=event,
                from_version=from_version,
                to_version=version,
                actor=actor,
                details={**details, "signers": list(signers), "files": len(manifest)},
            )

        deploy(
            session,
            paths,
            staging,
            modules_dir,
            name=name,
            version=version,
            archive=archive,
            signature=signature,
            record=record,
        )
    keep = {v for v in (module.installed_version, module.previous_version) if v}
    prune_archives(paths, name, keep)
    return InstallResult(
        name=name, event=event, from_version=from_version, to_version=version, signers=signers
    )


def rollback_module(
    session: Session,
    settings: Settings,
    name: str,
    *,
    actor: str,
    verifier: SignatureVerifier | None = None,
) -> InstallResult:
    """Go back to the previous version (WM-24) and freeze the module."""

    def apply(module: Module, _manifest: dict[str, str]) -> dict[str, object]:
        # No "previous version" any more: rolling back again would bring the
        # faulty version back. Unfreezing and updating installs the newest one.
        module.installed_version = module.previous_version
        module.previous_version = None
        module.previous_version_archive = None
        module.update_policy = ModuleUpdatePolicy.FROZEN
        return {"policy": FROZEN}

    return _redeploy(
        session,
        settings,
        name,
        version_of=lambda module: module.previous_version,
        event=ModuleEventKind.ROLLBACK,
        actor=actor,
        verifier=verifier,
        apply=apply,
    )


def restore_module(
    session: Session,
    settings: Settings,
    name: str,
    *,
    actor: str,
    verifier: SignatureVerifier | None = None,
) -> InstallResult:
    """Reinstall the installed version from its kept archive (repair, offline)."""
    return _redeploy(
        session,
        settings,
        name,
        version_of=lambda module: module.installed_version,
        event=ModuleEventKind.INSTALL,
        actor=actor,
        verifier=verifier,
        apply=lambda _module, _manifest: {"restored": True},
    )


def remove_module(session: Session, settings: Settings, name: str, *, actor: str) -> None:
    """Uninstall a module no account uses and no installed module depends on."""
    paths = WoobPaths.under(settings.data_dir)
    modules_dir = installed_modules_dir(settings)
    with operation_lock(paths) as staging:
        recover_staging(staging, modules_dir)
        module = installed_module(session, name)
        users = session.scalars(select(Account.name).where(Account.module == name)).all()
        if users:
            raise ModuleInstallError(f"module {name!r} is used by: {', '.join(sorted(users))}")
        winners = offers(session)
        dependants = sorted(
            other.name
            for other in session.scalars(select(Module).where(Module.name != name))
            if other.installed_version
            and other.name in winners
            and name in winners[other.name].entry.dependencies
        )
        if dependants:
            raise ModuleInstallError(f"module {name!r} is needed by: {', '.join(dependants)}")
        work = Path(tempfile.mkdtemp(prefix=f"{name}.", dir=staging))
        try:
            with swap_lock(paths, exclusive=True):
                target = modules_dir / name
                if target.exists() or target.is_symlink():
                    target.rename(work / "removed")
                log_event(
                    session,
                    name=name,
                    event=ModuleEventKind.REMOVE,
                    from_version=module.installed_version,
                    to_version=None,
                    actor=actor,
                    details={},
                )
                session.delete(module)
                session.commit()
        finally:
            shutil.rmtree(work, ignore_errors=True)
    shutil.rmtree(paths.archives / name, ignore_errors=True)


def accounts_to_relaunch(session: Session, modules: list[str]) -> list[str]:
    """WM-25: accounts whose module failed or was altered, once it changed.

    Accounts asking for a secret at each connection are left out: they can
    only run when somebody types it.
    """
    names = set(modules)
    if not names:
        return []
    found = []
    for account in session.scalars(
        select(Account).where(Account.module.in_(names), Account.enabled.is_(True))
    ):
        asks = any(mode == SECRET_MODE_ASK for mode in (account.secret_modes or {}).values())
        if (
            account.status in {AccountStatus.MODULE_ERROR, AccountStatus.MODULE_TAMPERED}
            and not asks
        ):
            found.append(account.name)
    return sorted(found)


# --------------------------------------------------------------------------- updates


@dataclass
class UpdateReport:
    updated: list[InstallResult] = field(default_factory=list)
    #: ``(module, installed, offered, policy)`` left for a human (notify, off, frozen).
    pending: list[tuple[str, str, str, str]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    #: The update itself succeeded, but its parameters could not be read (WM-34).
    warnings: list[str] = field(default_factory=list)
    #: ``{account: reasons}`` of the accounts moved to ``config_review`` (WM-34).
    reviews: dict[str, list[str]] = field(default_factory=dict)
    #: Accounts to run again because their module was failing (WM-25).
    relaunch: list[str] = field(default_factory=list)
    #: Not updated because workers were using the modules (WM-25): try again.
    busy: list[str] = field(default_factory=list)
    skipped: bool = False


def update_modules(
    session: Session,
    settings: Settings,
    *,
    actor: str,
    honour_policies: bool,
    client: RepositoryClient | None = None,
    verifier: SignatureVerifier | None = None,
    vault: Vault | None = None,
) -> UpdateReport:
    """Refresh the repositories, then update installed modules.

    ``honour_policies`` (automatic checks): only ``auto`` modules are
    updated. Otherwise (an administrator's request): every module with an
    update except frozen ones.
    """
    report = UpdateReport()
    installed = list(session.scalars(select(Module).where(Module.installed_version.is_not(None))))
    default = global_policy(session, settings)
    policies = {module.name: effective_policy(module, default) for module in installed}
    nothing_automatic = all(policy in {"off", FROZEN} for policy in policies.values())
    if honour_policies and default is UpdatePolicy.OFF and nothing_automatic:
        report.skipped = True
        return report
    checker = verifier or GpgvVerifier.locate(settings.worker_sandbox.value)
    ensure_official_repository(session, settings)
    session.commit()
    repositories = session.scalars(
        select(Repository).where(
            Repository.enabled.is_(True), Repository.kind == RepositoryKind.SIGNED
        )
    ).all()
    for repository in repositories:
        try:
            refresh_repository(
                session, settings, repository, actor=actor, client=client, verifier=checker
            )
        except (RepositoryError, SignatureError) as exc:
            report.errors.append(str(exc))
    for module in installed:
        session.refresh(module)
        if module.status is not ModuleStatus.UPDATE_AVAILABLE or not module.available_version:
            continue
        policy = policies[module.name]
        wanted = policy == "auto" if honour_policies else policy != FROZEN
        if not wanted:
            report.pending.append(
                (module.name, module.installed_version or "", module.available_version, policy)
            )
            continue
        try:
            results = install_module(
                session, settings, module.name, actor=actor, client=client, verifier=checker
            )
        except (
            ModuleInstallError,
            RepositoryError,
            SignatureError,
            ModulesBusyError,
            ModuleTamperedError,
        ) as exc:
            # One module that cannot be updated now does not stop the others.
            report.errors.append(f"{module.name}: {exc}")
            if isinstance(exc, ModulesBusyError):
                report.busy.append(module.name)
            continue
        report.updated.extend(results)
        if vault is not None:
            for name in dict.fromkeys(result.name for result in results):
                try:
                    review = review_parameters(session, settings, vault, name, actor=actor)
                except (ProviderError, ModuleTamperedError, ModulesBusyError) as exc:
                    report.warnings.append(f"{name}: parameters could not be read ({exc})")
                    continue
                report.reviews.update(review.accounts)
    report.relaunch = accounts_to_relaunch(session, [result.name for result in report.updated])
    return report
