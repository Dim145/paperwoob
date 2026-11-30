"""Command-line management of woob modules: catalogue and installation (J4)."""

from __future__ import annotations

import argparse

from sqlalchemy import select
from sqlalchemy.orm import Session

from paperwoob.cli_commands import CliError, Context, context, out
from paperwoob.config import Settings
from paperwoob.db.models import Module
from paperwoob.enums import ModuleUpdatePolicy
from paperwoob.module_paths import woob_core_version
from paperwoob.modules.catalogue import (
    RefreshResult,
    ensure_official_repository,
    offers,
    refresh_repository,
)
from paperwoob.modules.installer import InstallResult, install_module
from paperwoob.modules.integrity import ModulesBusyError, ModuleTamperedError, verify_installed
from paperwoob.modules.management import (
    effective_policy,
    global_policy,
    remove_module,
    restore_module,
    rollback_module,
    set_update_policy,
    update_modules,
)
from paperwoob.modules.parameters import review_parameters
from paperwoob.providers.base import ProviderError

CLI_ACTOR = "cli"
DOCUMENT_CAPABILITY = "CapDocument"


def _refresh_official(session: Session, settings: Settings) -> RefreshResult:
    repository = ensure_official_repository(session, settings)
    session.commit()
    return refresh_repository(session, settings, repository, actor=CLI_ACTOR)


def cmd_module_refresh(_args: argparse.Namespace) -> int:
    with context() as ctx, Session(ctx.engine) as session:
        result = _refresh_official(session, ctx.settings)
    out(
        f"{result.url}: {len(result.parsed.entries)} modules, {result.compatible} compatible "
        f"with woob {woob_core_version()}"
    )
    if result.parsed.skipped:
        out(f"ignored (invalid entries): {', '.join(result.parsed.skipped)}")
    if result.parsed.obsolete:
        out("warning: this repository no longer publishes updates for this woob version")
    return 0


def cmd_module_list(args: argparse.Namespace) -> int:
    with context() as ctx, Session(ctx.engine) as session:
        winners = offers(session)
        installed = {module.name: module for module in session.scalars(select(Module))}
        if not winners and not installed:
            raise CliError("the catalogue is empty: run `paperwoob module refresh` first")
        for name in sorted(set(winners) | set(installed)):
            offer = winners.get(name)
            module = installed.get(name)
            documents = offer is not None and DOCUMENT_CAPABILITY in offer.entry.capabilities
            if not args.all and module is None and not documents:
                continue
            if module is not None and module.installed_version:
                policy = effective_policy(module, global_policy(session, ctx.settings))
                state = f"{module.status.value} ({module.installed_version}, {policy})"
            elif offer is not None and not offer.entry.compatible:
                state = f"needs woob {offer.entry.woob_spec}"
            else:
                state = "not installed"
            description = offer.entry.description if offer else ""
            out(f"{name:24} {state:32} {description}")
    return 0


def cmd_module_install(args: argparse.Namespace) -> int:
    with context() as ctx, Session(ctx.engine) as session:
        if args.module not in offers(session):
            _refresh_official(session, ctx.settings)
        results = install_module(session, ctx.settings, args.module, actor=CLI_ACTOR)
        for result in results:
            _print_result(result)
        _review(session, ctx, [result.name for result in results])
    return 0


def _review(session: Session, ctx: Context, names: list[str]) -> None:
    """WM-34: flag the accounts whose configuration may no longer fit."""
    for name in dict.fromkeys(names):
        try:
            review = review_parameters(session, ctx.settings, ctx.vault, name, actor=CLI_ACTOR)
        except (ProviderError, ModuleTamperedError, ModulesBusyError) as exc:
            out(f"warning: parameters of {name} could not be read ({exc})")
            continue
        for account, reasons in review.accounts.items():
            out(f"review account {account}: {'; '.join(reasons)}")


def _print_result(result: InstallResult) -> None:
    out(
        f"{result.event.value}: {result.name} {result.from_version or '-'} -> "
        f"{result.to_version} (signed by {', '.join(result.signers)})"
    )


def cmd_module_update(_args: argparse.Namespace) -> int:
    with context() as ctx, Session(ctx.engine) as session:
        report = update_modules(session, ctx.settings, actor=CLI_ACTOR, honour_policies=False)
        for result in report.updated:
            _print_result(result)
        _review(session, ctx, [result.name for result in report.updated])
    for name, installed, offered, policy in report.pending:
        out(f"not updated: {name} {installed} -> {offered} ({policy})")
    for warning in report.warnings:
        out(f"warning: {warning}")
    if report.relaunch:
        out(f"synchronise again: {', '.join(report.relaunch)}")
    for error in report.errors:
        out(f"error: {error}")
    if not report.updated and not report.pending and not report.errors:
        out("every installed module is up to date")
    return 1 if report.errors else 0


def cmd_module_policy(args: argparse.Namespace) -> int:
    with context() as ctx, Session(ctx.engine) as session:
        module = set_update_policy(
            session, args.module, ModuleUpdatePolicy(args.policy), actor=CLI_ACTOR
        )
        default = global_policy(session, ctx.settings)
        out(f"{module.name}: update policy {effective_policy(module, default)}")
    return 0


def cmd_module_rollback(args: argparse.Namespace) -> int:
    with context() as ctx, Session(ctx.engine) as session:
        _print_result(rollback_module(session, ctx.settings, args.module, actor=CLI_ACTOR))
        _review(session, ctx, [args.module])
    out(f"{args.module} is now frozen: `module policy {args.module} inherit` to resume updates")
    return 0


def cmd_module_restore(args: argparse.Namespace) -> int:
    with context() as ctx, Session(ctx.engine) as session:
        _print_result(restore_module(session, ctx.settings, args.module, actor=CLI_ACTOR))
        _review(session, ctx, [args.module])
    return 0


def cmd_module_remove(args: argparse.Namespace) -> int:
    if not args.yes and input(f"Remove module {args.module}? [y/N] ").strip().lower() != "y":
        raise CliError("cancelled")
    with context() as ctx, Session(ctx.engine) as session:
        remove_module(session, ctx.settings, args.module, actor=CLI_ACTOR)
    out(f"removed: {args.module}")
    return 0


def cmd_module_verify(_args: argparse.Namespace) -> int:
    with context() as ctx, Session(ctx.engine) as session:
        report = verify_installed(session, ctx.settings, actor=CLI_ACTOR)
    if report.ok:
        out("installed modules match their signed versions")
        return 0
    out(report.summary())
    return 1


def register(module_cmds: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    module_cmds.add_parser(
        "refresh", help="download and verify the official module index"
    ).set_defaults(func=cmd_module_refresh)
    listing = module_cmds.add_parser("list", help="list document modules of the catalogue")
    listing.add_argument("--all", action="store_true", help="include modules without documents")
    listing.set_defaults(func=cmd_module_list)
    install = module_cmds.add_parser(
        "install", help="install or update a signed module and its dependencies"
    )
    install.add_argument("module")
    install.set_defaults(func=cmd_module_install)
    module_cmds.add_parser(
        "update", help="update every installed module except frozen ones"
    ).set_defaults(func=cmd_module_update)
    policy = module_cmds.add_parser("policy", help="set a module's update policy")
    policy.add_argument("module")
    policy.add_argument("policy", choices=[p.value for p in ModuleUpdatePolicy])
    policy.set_defaults(func=cmd_module_policy)
    for name, func, text in (
        ("rollback", cmd_module_rollback, "go back to the previous version and freeze it"),
        ("restore", cmd_module_restore, "reinstall the installed version from its archive"),
    ):
        command = module_cmds.add_parser(name, help=text)
        command.add_argument("module")
        command.set_defaults(func=func)
    remove = module_cmds.add_parser("remove", help="uninstall a module no account uses")
    remove.add_argument("module")
    remove.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    remove.set_defaults(func=cmd_module_remove)
    module_cmds.add_parser(
        "verify", help="compare installed modules with their signed versions"
    ).set_defaults(func=cmd_module_verify)
