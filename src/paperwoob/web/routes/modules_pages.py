"""woob modules page (Figma 8:114): catalogue, installation, updates, policies,
rollback, integrity and repositories (WM-10 to WM-34).

Everything that changes the code workers run (installation, update, rollback,
restoration, removal, repositories) needs a re-authentication (ES-24).
Operations run synchronously: an index is a few dozen kilobytes and a module
a few dozen more, verified with ``gpgv`` in a confined process.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import logging
import re
import time
from dataclasses import dataclass
from typing import Annotated, Any, Final

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, select
from starlette.responses import Response

from paperwoob import audit, settings_store
from paperwoob.config import UpdatePolicy
from paperwoob.db.models import Account, CatalogueEntry, Module, ModuleEvent, Repository
from paperwoob.diagnostics import WOOB_TRACKER
from paperwoob.enums import (
    ModuleEventKind,
    ModuleStatus,
    ModuleUpdatePolicy,
    RepositoryKind,
    RunTrigger,
)
from paperwoob.messages import N_
from paperwoob.module_paths import MODULE_NAME_RE, woob_core_version
from paperwoob.modules.catalogue import (
    KEYRING_ALERT,
    Offer,
    ensure_official_repository,
    offers,
    refresh_repository,
    repository_allowed,
    update_module_states,
)
from paperwoob.modules.gpg import SignatureError
from paperwoob.modules.installer import ModuleInstallError, install_module, read_archive
from paperwoob.modules.integrity import (
    IntegrityReport,
    ModulesBusyError,
    ModuleTamperedError,
    verify_installed,
)
from paperwoob.modules.management import (
    FROZEN,
    accounts_to_relaunch,
    effective_policy,
    global_policy,
    remove_module,
    restore_module,
    rollback_module,
    set_global_policy,
    set_update_policy,
    update_modules,
)
from paperwoob.modules.parameters import review_parameters
from paperwoob.modules.repository import (
    KEYRING,
    MAX_KEYRING_BYTES,
    RepositoryClient,
    RepositoryError,
    normalise_repository_url,
    official_repository_url,
)
from paperwoob.providers.base import ProviderError
from paperwoob.storage import WoobPaths, write_private
from paperwoob.web import workers
from paperwoob.web.context import Ctx, page_context, require_reauth, require_user

logger = logging.getLogger(__name__)
router = APIRouter()
CtxDep = Annotated[Ctx, Depends(page_context)]

DOCUMENT_CAPABILITY: Final = "CapDocument"
TABS: Final = ("installed", "catalogue", "repositories")
_HEX64: Final = re.compile(r"^[0-9a-f]{64}\Z")
#: Errors of module operations, shown to the administrator (no secret inside).
OPERATION_ERRORS: Final = (
    ModuleInstallError,
    RepositoryError,
    SignatureError,
    ModulesBusyError,
    ModuleTamperedError,
)

MESSAGES: Final = {
    "checked": N_("Repositories checked and installed modules verified."),
    "policy_saved": N_("Update policy saved."),
    "installed": N_("Module installed. Its signature and its files were verified."),
    "updated": N_("Modules updated. Their signatures and files were verified."),
    "nothing_to_update": N_("Every installed module is up to date."),
    "rolled_back": N_("Previous version restored. The module is frozen."),
    "restored": N_("Module restored from its verified archive."),
    "removed": N_("Module removed."),
    "repository_added": N_("Repository added."),
    "repository_saved": N_("Repository saved."),
    "repository_removed": N_("Repository removed."),
}

FIELD_KINDS: Final = {
    "text": N_("Text"),
    "secret": N_("Secret"),
    "bool": N_("Yes or no"),
    "int": N_("Whole number"),
    "float": N_("Number"),
    "choice": N_("Choice"),
    "date": N_("Date"),
    "unknown": N_("Text"),
}

POLICY_LABELS: Final = {
    "auto": N_("Automatic"),
    "notify": N_("Notify only"),
    "off": N_("Disabled"),
    FROZEN: N_("Frozen"),
}


def format_version(version: str | None) -> str:
    """woob versions are ``YYYYmmddHHMM`` stamps: shown as a date and time."""
    if not version:
        return "—"
    if len(version) == 12 and version.isdigit():
        return f"{version[:4]}-{version[4:6]}-{version[6:8]} {version[8:10]}:{version[10:]}"
    return version


def fingerprint_groups(value: str | None) -> list[str]:
    value = (value or "").upper()
    return [value[i : i + 4] for i in range(0, len(value), 4)]


def catalogue_status(row: InstalledRow | None) -> tuple[str, str] | None:
    """WM-20: (label, badge tone) of an installed module, None otherwise."""
    if row is None:
        return None
    if row.module.status is ModuleStatus.TAMPERED:
        return N_("Altered"), "error"
    if row.module.status is ModuleStatus.ERROR:
        return N_("Error"), "error"
    if row.policy == FROZEN:
        return N_("Frozen"), "info"
    if row.update:
        return N_("Update available"), "attention"
    return N_("Up to date"), "success"


def _newer(available: str | None, installed: str | None) -> bool:
    return bool(
        available
        and installed
        and available.isdigit()
        and installed.isdigit()
        and int(available) > int(installed)
    )


@dataclass(slots=True)
class InstalledRow:
    module: Module
    description: str
    accounts: int
    policy: str
    update: bool
    archived_previous: bool


def _account_counts(ctx: Ctx) -> dict[str, int]:
    rows = ctx.db.execute(select(Account.module, func.count()).group_by(Account.module))
    return {str(name): int(count) for name, count in rows}


def _installed_rows(
    ctx: Ctx, winners: dict[str, Offer], default: UpdatePolicy
) -> list[InstalledRow]:
    counts = _account_counts(ctx)
    paths = WoobPaths.under(ctx.settings.data_dir)
    rows = []
    for module in ctx.db.scalars(
        select(Module).where(Module.installed_version.is_not(None)).order_by(Module.name)
    ):
        offer = winners.get(module.name)
        rows.append(
            InstalledRow(
                module=module,
                description=offer.entry.description if offer else "",
                accounts=counts.get(module.name, 0),
                policy=effective_policy(module, default),
                update=_newer(module.available_version, module.installed_version),
                archived_previous=bool(
                    module.previous_version
                    and read_archive(paths, module.name, module.previous_version) is not None
                ),
            )
        )
    return rows


def _event_text(ctx: Ctx, event: ModuleEvent) -> tuple[str, str]:  # noqa: PLR0911
    """(title, description) of a history line, translated."""
    t = ctx.t
    name, old, new = (
        event.module,
        format_version(event.from_version),
        format_version(event.to_version),
    )
    details: dict[str, Any] = event.details or {}
    by_robot = event.actor in {"auto-update", "startup", "worker-start", "system"}
    if event.event is ModuleEventKind.UPDATE:
        lead = (
            t.gettext("Automatic update.")
            if by_robot
            else t.gettext("Updated by {actor}.", actor=event.actor)
        )
        return f"{name} {old} → {new}", f"{lead} {t.gettext('Signature and integrity verified.')}"
    if event.event is ModuleEventKind.INSTALL:
        if details.get("restored"):
            return (
                t.gettext("{module} {version} restored", module=name, version=new),
                t.gettext("Reinstalled by {actor} from its verified archive.", actor=event.actor),
            )
        return (
            t.gettext("{module} {version} installed", module=name, version=new),
            t.gettext("Installed by {actor}. Signature and integrity verified.", actor=event.actor),
        )
    if event.event is ModuleEventKind.ROLLBACK:
        return (
            t.gettext("{module} back to {version}", module=name, version=new),
            t.gettext(
                "Rollback by {actor} from {version}, then module frozen.",
                actor=event.actor,
                version=old,
            ),
        )
    if event.event is ModuleEventKind.REMOVE:
        return (
            t.gettext("{module} removed", module=name),
            t.gettext("Removed by {actor}.", actor=event.actor),
        )
    if event.event is ModuleEventKind.INTEGRITY_FAILURE:
        return (
            t.gettext("{module} altered", module=name),
            t.gettext(
                "Its files differ from the signed version: it cannot be used until it is "
                "restored, reinstalled or removed."
            ),
        )
    return (
        t.gettext("Repository keyring refused"),
        t.gettext(
            "{repository}: the keyring does not match the pinned fingerprint.",
            repository=str(details.get("repository", "")),
        ),
    )


def _history(ctx: Ctx, module: str | None = None, limit: int = 12) -> list[dict[str, Any]]:
    query = select(ModuleEvent).order_by(ModuleEvent.id.desc()).limit(limit)
    if module is not None:
        query = query.where(ModuleEvent.module == module)
    lines = []
    for event in ctx.db.scalars(query):
        title, text = _event_text(ctx, event)
        tone = (
            "error"
            if event.event in {ModuleEventKind.INTEGRITY_FAILURE, ModuleEventKind.KEYRING_REJECTED}
            else ""
        )
        lines.append({"when": event.created_at, "title": title, "text": text, "tone": tone})
    return lines


def _pending_lines(ctx: Ctx, rows: list[InstalledRow]) -> list[dict[str, Any]]:
    lines = []
    for row in rows:
        if not row.update or row.policy == "auto":
            continue
        title = ctx.t.gettext(
            "{module} {version} available",
            module=row.module.name,
            version=format_version(row.module.available_version),
        )
        text = (
            ctx.t.gettext("Not installed: this module is frozen.")
            if row.policy == FROZEN
            else ctx.t.gettext(
                "Waiting for your approval: this module is set to “{policy}”.",
                policy=ctx.t.gettext(POLICY_LABELS[row.policy]),
            )
        )
        lines.append(
            {"when": row.module.updated_at, "title": title, "text": text, "tone": "attention"}
        )
    return lines


def _page(
    ctx: Ctx,
    *,
    tab: str,
    errors: list[str] | None = None,
    status_code: int = 200,
    preview: dict[str, Any] | None = None,
    typed: dict[str, Any] | None = None,
) -> Response:
    tab = tab if tab in TABS else "installed"
    ensure_official_repository(ctx.db, ctx.settings)
    ctx.db.commit()
    try:
        integrity = verify_installed(ctx.db, ctx.settings, actor="web")
    except ModulesBusyError:
        integrity = IntegrityReport(problems=(), unexpected=())
    winners = offers(ctx.db)
    default = global_policy(ctx.db, ctx.settings)
    rows = _installed_rows(ctx, winners, default)
    official = ctx.db.scalar(select(Repository).where(Repository.url == official_repository_url()))
    repositories = list(
        ctx.db.scalars(select(Repository).order_by(Repository.priority.desc(), Repository.id))
    )
    query = ctx.request.query_params.get("q", "").strip()[:64].lower()
    show_all = ctx.request.query_params.get("all") == "1"
    installed_names = {row.module.name for row in rows}
    catalogue = [
        offer
        for name, offer in sorted(winners.items())
        if (show_all or DOCUMENT_CAPABILITY in offer.entry.capabilities)
        and (not query or query in name or query in offer.entry.description.lower())
    ]
    pending = [row for row in rows if row.update and row.policy != FROZEN]
    modules = {row.module.name: row for row in rows}
    module_counts = {
        int(repository_id): int(count)
        for repository_id, count in ctx.db.execute(
            select(CatalogueEntry.repository_id, func.count()).group_by(
                CatalogueEntry.repository_id
            )
        )
    }
    return ctx.render(
        "modules.html",
        status_code=status_code,
        tab="repositories" if preview else tab,
        preview=preview,
        typed=typed or {"url": "", "priority": 10},
        module_counts=module_counts,
        modules=modules,
        account_counts=_account_counts(ctx),
        catalogue_status=catalogue_status,
        errors=errors or [],
        messages=MESSAGES,
        rows=rows,
        pending=pending,
        awaiting=[row for row in pending if row.policy != "auto"],
        tampered=[p.module for p in integrity.problems],
        unexpected=integrity.unexpected,
        official=official,
        official_fingerprint=fingerprint_groups(ctx.settings.woob_keyring_fingerprint),
        repositories=repositories,
        catalogue=catalogue,
        catalogue_total=len(winners),
        installed_names=installed_names,
        query=query,
        show_all=show_all,
        default_policy=default.value,
        policy_locked=ctx.settings.woob_update_policy_locked,
        policy_labels=POLICY_LABELS,
        policies=[p.value for p in UpdatePolicy],
        history=[*_pending_lines(ctx, rows), *_history(ctx)],
        woob_version=woob_core_version(),
        format_version=format_version,
        fingerprint_groups=fingerprint_groups,
        allow_custom=ctx.settings.allow_custom_repositories,
        allow_unsigned=ctx.settings.allow_unsigned_repositories,
    )


@router.get("/modules")
def modules_page(ctx: CtxDep, tab: str = "installed") -> Response:
    require_user(ctx)
    return _page(ctx, tab=tab)


def _failed(ctx: Ctx, tab: str, exc: Exception) -> Response:
    ctx.db.rollback()
    reason = exc.message if isinstance(exc, ProviderError) else str(exc)
    # %r: addresses and archive names must not write control characters.
    logger.warning("module operation failed: %s: %r", type(exc).__name__, reason)
    return _page(
        ctx,
        tab=tab,
        errors=[ctx.t.gettext("The operation failed: {reason}", reason=reason)],
        status_code=409,
    )


def _relaunch(ctx: Ctx, modules: list[str]) -> None:
    """WM-25: accounts whose module was failing run again after it changed."""
    runner = ctx.services.runner
    if runner is None:
        return
    for name in accounts_to_relaunch(ctx.db, modules):
        runner.submit(name, trigger=RunTrigger.SCHEDULE)


def _after_change(ctx: Ctx, names: list[str]) -> None:
    _review(ctx, names)
    _relaunch(ctx, names)


def _review(ctx: Ctx, names: list[str]) -> list[str]:
    """WM-34 after a version change; returns warnings for the page."""
    warnings = []
    for name in dict.fromkeys(names):
        try:
            review = review_parameters(ctx.db, ctx.settings, ctx.vault, name, actor=ctx.actor)
        except (ProviderError, ModuleTamperedError, ModulesBusyError):
            warnings.append(name)
            continue
        warnings.extend(f"{name}: {account}" for account in review.accounts)
    return warnings


# --------------------------------------------------------------------------- global actions


@router.post("/modules/check")
def check_now(ctx: CtxDep) -> Response:
    require_user(ctx)
    ensure_official_repository(ctx.db, ctx.settings)
    ctx.db.commit()
    errors = []
    for repository in ctx.db.scalars(
        select(Repository).where(
            Repository.enabled.is_(True), Repository.kind == RepositoryKind.SIGNED
        )
    ).all():
        try:
            refresh_repository(ctx.db, ctx.settings, repository, actor=ctx.actor)
        except (RepositoryError, SignatureError) as exc:
            errors.append(ctx.t.gettext("The operation failed: {reason}", reason=str(exc)))
    verify_installed(ctx.db, ctx.settings, actor=ctx.actor)
    if errors:
        return _page(ctx, tab="installed", errors=errors, status_code=502)
    return ctx.redirect("/modules?msg=checked")


@router.post("/modules/policy")
def save_global_policy(ctx: CtxDep) -> Response:
    require_user(ctx)
    try:
        policy = UpdatePolicy(ctx.form.get("policy"))
        set_global_policy(ctx.db, ctx.settings, policy, actor=ctx.actor)
    except ValueError:
        raise HTTPException(status_code=400) from None
    except ModuleInstallError as exc:
        return _failed(ctx, "installed", exc)
    return ctx.redirect("/modules?msg=policy_saved")


@router.post("/modules/update")
def update_all(ctx: CtxDep) -> Response:
    require_reauth(ctx, "/modules")
    try:
        report = update_modules(
            ctx.db, ctx.settings, actor=ctx.actor, honour_policies=False, vault=ctx.vault
        )
    except OPERATION_ERRORS as exc:
        return _failed(ctx, "installed", exc)
    for warning in report.warnings:
        logger.warning("module update: %s", warning)
    _relaunch(ctx, [result.name for result in report.updated])
    if report.errors:
        return _page(
            ctx,
            tab="installed",
            errors=[
                ctx.t.gettext("The operation failed: {reason}", reason=e) for e in report.errors
            ],
            status_code=409,
        )
    return ctx.redirect("/modules?msg=" + ("updated" if report.updated else "nothing_to_update"))


# --------------------------------------------------------------------------- one module


def _name(name: str) -> str:
    if not MODULE_NAME_RE.match(name):
        raise HTTPException(status_code=404)
    return name


@router.get("/modules/{name}")
def module_page(ctx: CtxDep, name: str) -> Response:
    require_user(ctx)
    name = _name(name)
    winners = offers(ctx.db)
    module = ctx.db.get(Module, name)
    offer = winners.get(name)
    if offer is None and (module is None or module.installed_version is None):
        raise HTTPException(status_code=404)
    default = global_policy(ctx.db, ctx.settings)
    installed = module is not None and module.installed_version is not None
    paths = WoobPaths.under(ctx.settings.data_dir)
    accounts = list(
        ctx.db.scalars(select(Account).where(Account.module == name).order_by(Account.name))
    )
    repository = (
        ctx.db.get(Repository, module.repository_id) if module and module.repository_id else None
    )
    info = None
    if installed and module is not None and module.status is not ModuleStatus.TAMPERED:
        # WM-21: document types and parameters, read in a worker (cached).
        with contextlib.suppress(workers.ModuleUnavailable):
            info = ctx.services.modules.get(ctx.settings, name)
    return ctx.render(
        "module.html",
        info=info,
        field_kinds=FIELD_KINDS,
        name=name,
        module=module if installed else None,
        offer=offer,
        repository=repository,
        accounts=accounts,
        policy=effective_policy(module, default) if installed and module else None,
        own_policy=module.update_policy.value if installed and module else "inherit",
        own_policies=[p.value for p in ModuleUpdatePolicy],
        default_policy=default.value,
        policy_labels=POLICY_LABELS,
        update=installed
        and module is not None
        and _newer(module.available_version, module.installed_version),
        rollback=installed
        and module is not None
        and module.previous_version is not None
        and read_archive(paths, name, module.previous_version) is not None,
        history=_history(ctx, name, limit=20),
        format_version=format_version,
        messages=MESSAGES,
        tracker=WOOB_TRACKER,
    )


_PNG_SIGNATURE: Final = b"\x89PNG\r\n\x1a\n"
_MAX_ICON_BYTES: Final = 64 * 1024
_MAX_ICON_SIDE: Final = 512
_ICON_RETRY_SECONDS: Final = 86400


def valid_png(data: bytes) -> bool:
    """ES-28: an unsigned icon is served only if it is a small, plain PNG."""
    if len(data) > _MAX_ICON_BYTES or len(data) < 33 or not data.startswith(_PNG_SIGNATURE):
        return False
    if data[12:16] != b"IHDR":
        return False
    width, height = int.from_bytes(data[16:20], "big"), int.from_bytes(data[20:24], "big")
    return 0 < width <= _MAX_ICON_SIDE and 0 < height <= _MAX_ICON_SIDE


@router.get("/modules/{name}/icon")
def module_icon(ctx: CtxDep, name: str) -> Response:
    """Module icons are not signed by woob: checked, cached under /data, and
    served as ``image/png`` only (never sniffed, never inline)."""
    require_user(ctx)
    name = _name(name)
    cache = WoobPaths.under(ctx.settings.data_dir).root / "icons"
    icon, missing = cache / f"{name}.png", cache / f"{name}.none"
    # "No icon" is remembered for a day only: a network error must not stick.
    if missing.is_file() and time.time() - missing.stat().st_mtime > _ICON_RETRY_SECONDS:
        missing.unlink(missing_ok=True)
    if not icon.is_file() and not missing.is_file():
        offer = offers(ctx.db).get(name)
        if offer is None:
            if ctx.db.get(Module, name) is None:
                raise HTTPException(status_code=404)
            # Installed but offered by no repository (local module): no icon.
            return _icon_response(_NO_ICON, max_age=3600)
        try:
            with RepositoryClient(timeout=10.0) as client:
                data = client.download(
                    f"{offer.repository.url}{name}.png", max_bytes=_MAX_ICON_BYTES
                )
        except RepositoryError:
            data = b""
        if valid_png(data):
            write_private(icon, data)
        else:
            write_private(missing, b"")
    data = icon.read_bytes() if icon.is_file() else b""
    # No icon: a transparent pixel rather than a broken image, kept by the
    # browser for an hour only (a download that failed is retried).
    if valid_png(data):
        return _icon_response(data, max_age=86400)
    return _icon_response(_NO_ICON, max_age=3600)


def _icon_response(data: bytes, *, max_age: int) -> Response:
    return Response(
        data,
        media_type="image/png",
        headers={
            "Cache-Control": f"private, max-age={max_age}",
            "Content-Security-Policy": "default-src 'none'; sandbox",
            "X-Content-Type-Options": "nosniff",
        },
    )


#: A transparent PNG of one pixel.
_NO_ICON: Final = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAAC0lEQVR4nGNgAAIAAAUAAXpeqz8AAAAASUVORK5CYII="
)


def _back(name: str, message: str) -> str:
    return f"/modules/{name}?msg={message}"


@router.post("/modules/{name}/install")
def install(ctx: CtxDep, name: str) -> Response:
    name = _name(name)
    # WM-22: from the account creation, the form comes next.
    follow = f"/accounts/new?module={name}"
    next_page = follow if ctx.form.get("next") == follow else None
    require_reauth(ctx, next_page or f"/modules/{name}")
    try:
        results = install_module(ctx.db, ctx.settings, name, actor=ctx.actor)
    except OPERATION_ERRORS as exc:
        return _failed(ctx, "catalogue", exc)
    _after_change(ctx, [result.name for result in results])
    return ctx.redirect(next_page or _back(name, "installed"))


@router.post("/modules/{name}/update")
def update_one(ctx: CtxDep, name: str) -> Response:
    name = _name(name)
    require_reauth(ctx, f"/modules/{name}")
    try:
        results = install_module(ctx.db, ctx.settings, name, actor=ctx.actor)
    except OPERATION_ERRORS as exc:
        return _failed(ctx, "installed", exc)
    _after_change(ctx, [result.name for result in results])
    return ctx.redirect(_back(name, "updated"))


@router.post("/modules/{name}/policy")
def save_module_policy(ctx: CtxDep, name: str) -> Response:
    require_user(ctx)
    name = _name(name)
    try:
        policy = ModuleUpdatePolicy(ctx.form.get("policy"))
    except ValueError:
        raise HTTPException(status_code=400) from None
    current = ctx.db.get(Module, name)
    if (
        current is not None
        and current.update_policy is ModuleUpdatePolicy.FROZEN
        and policy is not ModuleUpdatePolicy.FROZEN
    ):
        # ES-24: unfreezing lets new module code in.
        require_reauth(ctx, f"/modules/{name}")
    try:
        set_update_policy(ctx.db, name, policy, actor=ctx.actor)
    except ModuleInstallError as exc:
        return _failed(ctx, "installed", exc)
    back = ctx.form.get("back")
    return ctx.redirect(
        "/modules?msg=policy_saved" if back == "list" else _back(name, "policy_saved")
    )


@router.post("/modules/{name}/rollback")
def rollback(ctx: CtxDep, name: str) -> Response:
    name = _name(name)
    require_reauth(ctx, f"/modules/{name}")
    try:
        rollback_module(ctx.db, ctx.settings, name, actor=ctx.actor)
    except OPERATION_ERRORS as exc:
        return _failed(ctx, "installed", exc)
    _after_change(ctx, [name])
    return ctx.redirect(_back(name, "rolled_back"))


@router.post("/modules/{name}/restore")
def restore(ctx: CtxDep, name: str) -> Response:
    name = _name(name)
    require_reauth(ctx, f"/modules/{name}")
    try:
        restore_module(ctx.db, ctx.settings, name, actor=ctx.actor)
    except OPERATION_ERRORS as exc:
        return _failed(ctx, "installed", exc)
    _after_change(ctx, [name])
    return ctx.redirect(_back(name, "restored"))


@router.post("/modules/{name}/remove")
def remove(ctx: CtxDep, name: str) -> Response:
    name = _name(name)
    require_reauth(ctx, f"/modules/{name}")
    try:
        remove_module(ctx.db, ctx.settings, name, actor=ctx.actor)
    except OPERATION_ERRORS as exc:
        return _failed(ctx, "installed", exc)
    return ctx.redirect("/modules?msg=removed")


# --------------------------------------------------------------------------- repositories


@router.post("/modules/repositories")
def add_repository(ctx: CtxDep) -> Response:
    """WM-12 in two steps: the keyring presented by the repository is shown,
    then pinned only once the administrator explicitly confirms it."""
    require_reauth(ctx, "/modules?tab=repositories")
    if not ctx.settings.allow_custom_repositories:
        raise HTTPException(status_code=403)
    errors = []
    try:
        url = normalise_repository_url(ctx.form.get("url"))
    except ValueError:
        url = ""
        errors.append(ctx.t.gettext("Give the https:// address of a woob repository."))
        # The address itself is not logged: it may hold credentials.
        logger.warning(
            "repository not added: not an https:// address without credentials, query or fragment"
        )
    try:
        priority = max(-100, min(int(ctx.form.get("priority") or "10"), 100))
    except ValueError:
        priority = 10
    if url and ctx.db.scalar(select(Repository.id).where(Repository.url == url)):
        errors.append(ctx.t.gettext("This repository is already in the list."))
        logger.warning("repository not added: %r is already in the list", url)
    fingerprint = ctx.form.get("fingerprint").strip().lower()
    confirmed = ctx.form.bool("confirm")
    if not errors and not (_HEX64.match(fingerprint) and confirmed):
        if fingerprint and not confirmed:
            errors.append(ctx.t.gettext("Confirm that you checked the keyring fingerprint."))
        try:
            with RepositoryClient() as client:
                keyring = client.download(url + KEYRING, max_bytes=MAX_KEYRING_BYTES)
        except RepositoryError as exc:
            errors.append(ctx.t.gettext("The operation failed: {reason}", reason=str(exc)))
            logger.warning("repository not added: %r", str(exc))
        else:
            preview = {
                "url": url,
                "priority": priority,
                "sha256": hashlib.sha256(keyring).hexdigest(),
            }
            return _page(ctx, tab="repositories", errors=errors, preview=preview)
    if errors:
        typed = {"url": ctx.form.get("url"), "priority": priority}
        return _page(ctx, tab="repositories", errors=errors, status_code=400, typed=typed)
    repository = Repository(
        url=url,
        kind=RepositoryKind.SIGNED,
        keyring_fingerprint=fingerprint,
        priority=priority,
        enabled=True,
    )
    ctx.db.add(repository)
    audit.record(
        ctx.db,
        "repository.added",
        actor=ctx.actor,
        target=url,
        details={"fingerprint": fingerprint, "priority": priority, "confirmed": True},
    )
    ctx.db.commit()
    try:
        # The keyring is downloaded again and must still match the confirmed pin.
        refresh_repository(ctx.db, ctx.settings, repository, actor=ctx.actor)
    except (RepositoryError, SignatureError) as exc:
        return _failed(ctx, "repositories", exc)
    return ctx.redirect("/modules?tab=repositories&msg=repository_added")


@router.post("/modules/repositories/{repository_id}/priority")
def save_priority(ctx: CtxDep, repository_id: int) -> Response:
    """WM-14: the highest priority wins when several repositories offer a module."""
    require_reauth(ctx, "/modules?tab=repositories")
    repository = _repository(ctx, repository_id)
    if not repository_allowed(repository, ctx.settings):
        raise HTTPException(status_code=403)
    try:
        priority = max(-100, min(int(ctx.form.get("priority")), 100))
    except ValueError:
        raise HTTPException(status_code=400) from None
    previous, repository.priority = repository.priority, priority
    audit.record(
        ctx.db,
        "repository.priority",
        actor=ctx.actor,
        target=repository.url,
        details={"from": previous, "to": priority},
    )
    update_module_states(ctx.db)
    ctx.db.commit()
    return ctx.redirect("/modules?tab=repositories&msg=repository_saved")


def _clear_keyring_alert(ctx: Ctx, url: str) -> None:
    alert = settings_store.get_alert(ctx.db, KEYRING_ALERT)
    if alert and alert.get("kind") == url:
        settings_store.clear_alert(ctx.db, KEYRING_ALERT)


def _repository(ctx: Ctx, repository_id: int) -> Repository:
    repository = ctx.db.get(Repository, repository_id)
    if repository is None:
        raise HTTPException(status_code=404)
    return repository


@router.post("/modules/repositories/{repository_id}/toggle")
def toggle_repository(ctx: CtxDep, repository_id: int) -> Response:
    require_reauth(ctx, "/modules?tab=repositories")
    repository = _repository(ctx, repository_id)
    if not repository.enabled and not repository_allowed(repository, ctx.settings):
        raise HTTPException(status_code=403)
    repository.enabled = not repository.enabled
    if not repository.enabled:
        _clear_keyring_alert(ctx, repository.url)
    audit.record(
        ctx.db,
        "repository.enabled" if repository.enabled else "repository.disabled",
        actor=ctx.actor,
        target=repository.url,
    )
    ctx.db.commit()
    return ctx.redirect("/modules?tab=repositories&msg=repository_saved")


@router.post("/modules/repositories/{repository_id}/remove")
def remove_repository(ctx: CtxDep, repository_id: int) -> Response:
    require_reauth(ctx, "/modules?tab=repositories")
    repository = _repository(ctx, repository_id)
    if repository.url == official_repository_url():
        raise HTTPException(status_code=400)
    audit.record(ctx.db, "repository.removed", actor=ctx.actor, target=repository.url)
    _clear_keyring_alert(ctx, repository.url)
    # Installed modules keep their files; they lose their update source.
    ctx.db.delete(repository)
    ctx.db.commit()
    return ctx.redirect("/modules?tab=repositories&msg=repository_removed")
