"""Command-line management of woob modules: catalogue and installation (J4)."""

from __future__ import annotations

import argparse

from sqlalchemy import select
from sqlalchemy.orm import Session

from paperwoob.cli_commands import CliError, context, out
from paperwoob.config import Settings
from paperwoob.db.models import Module
from paperwoob.module_paths import woob_core_version
from paperwoob.modules.catalogue import (
    RefreshResult,
    ensure_official_repository,
    offers,
    refresh_repository,
)
from paperwoob.modules.installer import install_module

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
                state = f"{module.status.value} ({module.installed_version})"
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
        out(
            f"{result.event.value}: {result.name} {result.from_version or '-'} -> "
            f"{result.to_version} (signed by {', '.join(result.signers)})"
        )
    return 0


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
