"""Command-line administration: accounts, modules, synchronisation, key rotation.

Secrets are never accepted on the command line (visible in ``/proc`` and in
shell history): they are prompted for without echo. Text coming from modules
or websites is stripped of control characters before being printed.
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys
import unicodedata
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from datetime import date
from pathlib import Path

from sqlalchemy import Engine
from sqlalchemy.orm import Session

from paperwoob.accounts import SECRET_MODE_ASK, AccountError, AccountService, backend_name
from paperwoob.config import ConfigError, Settings, load_settings, scrub_secret_environment
from paperwoob.db.engine import create_db_engine
from paperwoob.db.migrate import MigrationError, upgrade_to_head
from paperwoob.enums import InitialImportMode, InteractionKind
from paperwoob.hardening import harden_process
from paperwoob.logging_setup import configure_logging, registry
from paperwoob.module_paths import (
    ModuleNotInstalledError,
    UnsignedModulesRefused,
    validate_module_name,
)
from paperwoob.modules.gpg import SignatureError
from paperwoob.modules.installer import ModuleInstallError
from paperwoob.modules.integrity import ModulesBusyError, ModuleTamperedError, modules_in_use
from paperwoob.modules.repository import RepositoryError
from paperwoob.paperless.client import PaperlessError
from paperwoob.providers.base import ConfigField, FieldKind, ModuleInfo, ProviderError, Question
from paperwoob.storage import StorageError, prepare_data_dir
from paperwoob.sync.engine import SyncBusy, SyncEngine, SyncRefused, worker_options
from paperwoob.sync.sinks import DiagnosticSink, LocalDirectorySink, Sink
from paperwoob.vault import Vault, VaultError
from paperwoob.worker.client import InteractionHandler, WorkerSession


class CliError(Exception):
    """An operator-facing error: printed without traceback, exit code 1."""


def printable(text: object) -> str:
    """Strip control characters (terminal escapes) from untrusted text."""
    return "".join(
        ch if ch in "\n\t" or not unicodedata.category(ch).startswith("C") else "?"
        for ch in str(text)
    )


def out(message: object = "") -> None:
    print(printable(message))  # noqa: T201


@dataclass
class Context:
    settings: Settings
    engine: Engine
    vault: Vault


@contextmanager
def context() -> Iterator[Context]:
    try:
        harden_process()
    except OSError as exc:
        raise CliError(f"process hardening failed ({exc})") from exc
    try:
        settings = load_settings()
    except ConfigError as exc:
        raise CliError(exc.render()) from exc
    scrub_secret_environment()
    configure_logging("WARNING")
    for key in settings.secret_keys:
        registry.register(key.to_base64())
    try:
        prepare_data_dir(settings.data_dir)
        engine = create_db_engine(settings.database_path)
        upgrade_to_head(engine)
    except (StorageError, MigrationError) as exc:
        raise CliError(str(exc)) from exc
    try:
        yield Context(settings, engine, Vault(settings.secret_keys))
    finally:
        engine.dispose()


def _extra_dirs(args: argparse.Namespace) -> list[Path]:
    return [Path(p) for p in (getattr(args, "modules_dir", None) or [])]


@contextmanager
def _worker(
    ctx: Context,
    module: str,
    args: argparse.Namespace,
    label: str,
    *,
    secrets: list[str] | None = None,
    handler: InteractionHandler | None = None,
) -> Iterator[WorkerSession]:
    """A started worker; the modules stay locked against updates meanwhile (WM-25)."""
    with ExitStack() as stack:
        try:
            session = stack.enter_context(Session(ctx.engine))
            modules_dir = stack.enter_context(
                modules_in_use(
                    ctx.settings, module, _extra_dirs(args), session=session, actor="cli"
                )
            )
        except (
            ModuleNotInstalledError,
            UnsignedModulesRefused,
            ModuleTamperedError,
            ModulesBusyError,
        ) as exc:
            raise CliError(str(exc)) from exc
        with WorkerSession(
            worker_options(ctx.settings),
            modules_dir=modules_dir,
            label=label,
            secrets=secrets or [],
            interaction_handler=handler,
        ) as worker:
            yield worker


# --------------------------------------------------------------------------- prompts


def _ask_field(field: ConfigField, *, secret: bool) -> str:
    label = printable(field.label or field.key)
    hint = ""
    if field.choices:
        hint = " [" + ", ".join(printable(c.value) for c in field.choices) + "]"
    elif field.kind is FieldKind.BOOL:
        hint = " [yes/no]"
    if field.default and not secret:
        hint += f" (default: {printable(field.default)})"
    prompt = f"{label}{hint}: "
    value = getpass.getpass(prompt) if secret else input(prompt)
    return value if value or secret else (field.default or "")


def interaction_prompt(question: Question) -> dict[str, str] | None:
    """Terminal version of the 2FA flow (EF-51)."""
    if question.kind is InteractionKind.APP_VALIDATION:
        out(f"The site asks for a validation: {question.prompt}")
        if question.medium_label:
            out(f"  ({question.medium_label})")
        answer = input("Press Enter once validated, or type 'cancel': ")
        return None if answer.strip().lower() == "cancel" else {}
    out(f"The site asks: {question.prompt}")
    answers: dict[str, str] = {}
    for field in question.fields:
        value = _ask_field(field, secret=True)
        if not value:
            return None
        answers[field.key] = value
        registry.register(value)
    return answers


def _parse_params(values: list[str] | None) -> dict[str, str]:
    params: dict[str, str] = {}
    for item in values or []:
        key, sep, value = item.partition("=")
        if not sep or not key:
            raise CliError(f"--param expects KEY=VALUE, got {item!r}")
        params[key.strip()] = value
    return params


def _initial_import(value: str) -> tuple[InitialImportMode, date | None]:
    if value == "all":
        return InitialImportMode.ALL, None
    if value == "new-only":
        return InitialImportMode.NEW_ONLY, None
    if value.startswith("since:"):
        try:
            return InitialImportMode.SINCE, date.fromisoformat(value[6:])
        except ValueError as exc:
            raise CliError("--initial-import since:YYYY-MM-DD expects a date") from exc
    raise CliError("--initial-import must be all, new-only or since:YYYY-MM-DD")


# --------------------------------------------------------------------------- commands


def cmd_module_describe(args: argparse.Namespace) -> int:
    with context() as ctx, _worker(ctx, args.module, args, "describe") as worker:
        info = worker.describe(args.module)
        _print_module(info)
    return 0


def _print_module(info: ModuleInfo) -> None:
    out(f"{info.name}: {info.description}")
    out(f"  document capable: {'yes' if info.document_capable else 'no'}")
    out(f"  document types: {', '.join(info.accepted_document_types) or '-'}")
    for group, advanced in (("essential", False), ("advanced", True)):
        fields = [f for f in info.fields if not f.transient and f.advanced is advanced]
        if fields:
            out(f"  {group} parameters:")
        for field in fields:
            extra = " (secret)" if field.masked else ""
            if field.kind is FieldKind.UNKNOWN:
                extra += f" [unknown type {field.type_name}, shown as text]"
            out(f"    {field.key}: {field.label} [{field.kind.value}]{extra}")


def _check_cli_params(
    module: str, params: dict[str, str], fields: dict[str, ConfigField], modes: dict[str, str]
) -> None:
    for key in params:
        if key.startswith("_"):
            continue
        if key not in fields:
            raise CliError(f"unknown parameter {key!r} for {module}")
        if fields[key].masked:
            raise CliError(
                f"{key!r} is a secret: it is prompted for, never passed on the command line"
            )
    for key in modes:
        if key not in fields or not fields[key].masked:
            raise CliError(f"--ask-secret only applies to secret parameters ({key!r})")


def _prompt_missing(fields: dict[str, ConfigField], params: dict[str, str]) -> None:
    """Ask for essential and secret fields. Secrets in "ask" mode are asked
    too: they are needed for validation, then dropped before storage (WM-33)."""
    for field in fields.values():
        if field.key in params or not (field.masked or not field.advanced):
            continue
        params[field.key] = _ask_field(field, secret=field.masked)
        if field.required and not params[field.key]:
            raise CliError(f"{field.key!r} is required")
        registry.register(params[field.key])


def cmd_account_add(args: argparse.Namespace) -> int:
    params = _parse_params(args.param)
    mode, since = _initial_import(args.initial_import)
    modes = {key: SECRET_MODE_ASK for key in (args.ask_secret or [])}
    with context() as ctx:
        validate_module_name(args.module)
        with _worker(ctx, args.module, args, "describe") as worker:
            info = worker.describe(args.module)
        if not info.document_capable:
            raise CliError(f"{args.module} does not implement CapDocument")
        fields = {f.key: f for f in info.fields if not f.transient}
        _check_cli_params(args.module, params, fields, modes)
        _prompt_missing(fields, params)
        with _worker(ctx, args.module, args, "validate") as worker:
            bad = worker.validate(args.module, params)
        if bad:
            raise CliError("invalid parameters: " + ", ".join(printable(b) for b in bad))
        with Session(ctx.engine) as session:
            account = AccountService(session, ctx.vault).create(
                args.name, args.module, params, modes
            )
            account.initial_import_mode = mode
            account.initial_import_since = since
            session.commit()
        out(f"Account {args.name!r} created.")
    return 0


def cmd_account_list(_args: argparse.Namespace) -> int:
    with context() as ctx, Session(ctx.engine) as session:
        for account in AccountService(session, ctx.vault).all():
            last = (
                account.last_run_at.isoformat(timespec="minutes")
                if account.last_run_at
                else "never"
            )
            out(f"{account.name}\t{account.module}\t{account.status.value}\tlast run: {last}")
    return 0


def cmd_account_remove(args: argparse.Namespace) -> int:
    if (
        not args.yes
        and input(f"Delete account {args.name!r}? Type its name to confirm: ") != args.name
    ):
        raise CliError("not confirmed")
    with context() as ctx, Session(ctx.engine) as session:
        service = AccountService(session, ctx.vault)
        service.delete(service.get(args.name), keep_history=args.keep_history, actor="cli")
        session.commit()
    out(f"Account {args.name!r} deleted.")
    return 0


def cmd_account_forget_session(args: argparse.Namespace) -> int:
    with context() as ctx, Session(ctx.engine) as session:
        service = AccountService(session, ctx.vault)
        service.forget_session(service.get(args.name), actor="cli")
        session.commit()
    out(f"Session of {args.name!r} forgotten.")
    return 0


def _asked_secrets(service: AccountService, name: str) -> dict[str, str]:
    account = service.get(name)
    asked: dict[str, str] = {}
    for key in service.ask_fields(account):
        asked[key] = getpass.getpass(f"{key}: ")
        registry.register(asked[key])
    return asked


def cmd_account_check(args: argparse.Namespace) -> int:
    with context() as ctx:
        with Session(ctx.engine) as session:
            service = AccountService(session, ctx.vault)
            account = service.get(args.name)
            params = {**service.params(account), **_asked_secrets(service, args.name)}
            state = service.session_state(account)
            module, backend = account.module, backend_name(account)
        secrets = [v for v in params.values() if len(v) >= 6]
        with _worker(
            ctx, module, args, "check", secrets=secrets, handler=interaction_prompt
        ) as worker:
            worker.open(module, backend, params, state, interactive=True)
            result = worker.check_credentials()
            worker.close()
    out("Credentials are valid." if result.valid else "Credentials are INVALID.")
    return 0 if result.valid else 1


def _sink(ctx: Context, args: argparse.Namespace, stack: ExitStack) -> Sink:
    """Local directory with --output, Paperless otherwise."""
    if args.output:
        output = Path(args.output)
        output.mkdir(mode=0o700, parents=True, exist_ok=True)
        return LocalDirectorySink(output)
    from paperwoob.cli_paperless import paperless_client  # noqa: PLC0415
    from paperwoob.sync.paperless_sink import PaperlessSink  # noqa: PLC0415

    with Session(ctx.engine) as session:
        client = stack.enter_context(paperless_client(ctx, session))
    return PaperlessSink(client, poll_timeout=args.wait)


def cmd_sync(args: argparse.Namespace) -> int:
    with context() as ctx, ExitStack() as stack:
        with Session(ctx.engine) as session:
            asked = _asked_secrets(AccountService(session, ctx.vault), args.name)
        try:
            engine = SyncEngine(
                ctx.settings,
                ctx.engine,
                ctx.vault,
                _sink(ctx, args, stack),
                extra_module_dirs=_extra_dirs(args),
            )
            report = engine.sync(
                args.name,
                dry_run=args.dry_run,
                interaction_handler=None if args.non_interactive else interaction_prompt,
                asked_secrets=asked,
            )
        except (SyncBusy, SyncRefused, UnsignedModulesRefused) as exc:
            raise CliError(str(exc)) from exc
    sandbox = report.sandbox
    out(
        f"Run #{report.run_id}: {report.status.value} "
        f"(Landlock ABI {sandbox.get('landlock_abi', 0)}, "
        f"filesystem={sandbox.get('filesystem')}, network={sandbox.get('network')})"
    )
    out("  " + ", ".join(f"{k}={v}" for k, v in report.counters.items()))
    for planned in report.planned:
        when, kind = planned.date or "-", planned.type or "?"
        out(f"  would import: [{planned.subscription}] {when} {planned.label} ({kind})")
        for key, value in planned.details.items():
            out(f"      {key}: {value}")
    if report.error is not None:
        out(f"  error: {report.error.kind.value}: {report.error.message}")
        return 1
    return 0


def cmd_account_diagnose(args: argparse.Namespace) -> int:
    """Spec 4.7: a simulation with woob DEBUG logs and a cleaned HTTP capture."""
    output = Path(args.output)
    try:
        fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    except FileExistsError:
        raise CliError(f"{output} already exists") from None
    except OSError as exc:
        raise CliError(f"cannot create {output} ({exc.strerror})") from None
    try:
        with context() as ctx:
            with Session(ctx.engine) as session:
                asked = _asked_secrets(AccountService(session, ctx.vault), args.name)
            try:
                report = SyncEngine(
                    ctx.settings,
                    ctx.engine,
                    ctx.vault,
                    DiagnosticSink(),
                    extra_module_dirs=_extra_dirs(args),
                ).sync(
                    args.name,
                    diagnostic=True,
                    capture_http=args.capture_http,
                    interaction_handler=None if args.non_interactive else interaction_prompt,
                    asked_secrets=asked,
                )
            except (SyncBusy, SyncRefused, UnsignedModulesRefused) as exc:
                raise CliError(str(exc)) from exc
        if report.diagnostic_archive is None:
            raise CliError("the diagnostic archive could not be built (see the service logs)")
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(report.diagnostic_archive)
    except BaseException:
        if fd != -1:
            os.close(fd)
        output.unlink(missing_ok=True)
        raise
    out(f"Run #{report.run_id}: {report.status.value}; archive written to {output}")
    out(
        "It may contain personal data and session tokens: read it before sharing it, "
        "and delete it afterwards."
    )
    return 0


def cmd_rotate_key(_args: argparse.Namespace) -> int:
    from paperwoob.rotation import rotate, stale_ciphertexts  # noqa: PLC0415

    with context() as ctx, Session(ctx.engine) as session:
        try:
            report = rotate(session, ctx.vault, actor="cli")
        except VaultError as exc:
            raise CliError(
                f"nothing was changed: {exc}. Keep every key listed in PAPERWOOB_SECRET_KEY "
                "until rotate-key succeeds."
            ) from exc
        remaining = stale_ciphertexts(session, ctx.vault)
    out(f"Re-encrypted {report.total} value(s) with key {ctx.vault.current_key_id}.")
    for name, count in sorted(report.reencrypted.items()):
        out(f"  {name}: {count}")
    if remaining:
        raise CliError(f"{remaining} value(s) still use an old key")
    if len(ctx.settings.secret_keys) > 1:
        out("You can now remove the old key(s) from PAPERWOOB_SECRET_KEY and restart.")
    return 0


# --------------------------------------------------------------------------- parser


def register(commands: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    modules_dir = argparse.ArgumentParser(add_help=False)
    modules_dir.add_argument(
        "--modules-dir",
        action="append",
        metavar="DIR",
        help="local, unsigned module directory (needs PAPERWOOB_ALLOW_UNSIGNED_REPOSITORIES=true)",
    )

    module = commands.add_parser("module", help="inspect woob modules")
    module_cmds = module.add_subparsers(dest="module_command", required=True)
    describe = module_cmds.add_parser(
        "describe", parents=[modules_dir], help="show a module's parameters"
    )
    describe.add_argument("module")
    describe.set_defaults(func=cmd_module_describe)

    from paperwoob.cli_modules import register as register_modules  # noqa: PLC0415

    register_modules(module_cmds)

    account = commands.add_parser("account", help="manage accounts")
    account_cmds = account.add_subparsers(dest="account_command", required=True)
    add = account_cmds.add_parser("add", parents=[modules_dir], help="create an account")
    add.add_argument("name")
    add.add_argument("--module", required=True)
    add.add_argument("--param", action="append", metavar="KEY=VALUE", help="non-secret parameter")
    add.add_argument(
        "--ask-secret",
        action="append",
        metavar="KEY",
        help="never store this secret (manual sync only)",
    )
    add.add_argument("--initial-import", default="all", metavar="all|new-only|since:YYYY-MM-DD")
    add.set_defaults(func=cmd_account_add)
    account_cmds.add_parser("list", help="list accounts").set_defaults(func=cmd_account_list)
    remove = account_cmds.add_parser("remove", help="delete an account and its secrets")
    remove.add_argument("name")
    remove.add_argument(
        "--keep-history", action="store_true", help="keep document labels and dates"
    )
    remove.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    remove.set_defaults(func=cmd_account_remove)
    forget = account_cmds.add_parser("forget-session", help="drop the stored website session")
    forget.add_argument("name")
    forget.set_defaults(func=cmd_account_forget_session)
    check = account_cmds.add_parser("check", parents=[modules_dir], help="test the credentials")
    check.add_argument("name")
    check.set_defaults(func=cmd_account_check)
    diagnose = account_cmds.add_parser(
        "diagnose",
        parents=[modules_dir],
        help="simulate with woob debug logs (and optionally an HTTP capture) into a ZIP",
    )
    diagnose.add_argument("name")
    diagnose.add_argument(
        "--output", required=True, help="archive to create (mode 600), for example under /tmp"
    )
    diagnose.add_argument(
        "--capture-http",
        action="store_true",
        help="also record the HTTP responses (personal data and session tokens)",
    )
    diagnose.add_argument(
        "--non-interactive", action="store_true", help="fail instead of asking for 2FA"
    )
    diagnose.set_defaults(func=cmd_account_diagnose)

    sync = commands.add_parser(
        "sync", parents=[modules_dir], help="synchronise an account to Paperless (or a directory)"
    )
    sync.add_argument("name")
    sync.add_argument("--output", help="write to this directory instead of Paperless")
    sync.add_argument(
        "--wait", type=float, default=300.0, help="seconds to follow Paperless tasks (default 300)"
    )
    sync.add_argument("--dry-run", action="store_true", help="list what would be imported")
    sync.add_argument(
        "--non-interactive", action="store_true", help="fail instead of asking for 2FA"
    )
    sync.set_defaults(func=cmd_sync)

    commands.add_parser(
        "rotate-key", help="re-encrypt every secret with the first PAPERWOOB_SECRET_KEY"
    ).set_defaults(func=cmd_rotate_key)

    from paperwoob.cli_paperless import register as register_paperless  # noqa: PLC0415

    register_paperless(commands)


def run(func: argparse.Namespace) -> int:
    try:
        result: int = func.func(func)
    except CliError as exc:
        print(printable(f"error: {exc}"), file=sys.stderr)  # noqa: T201
        return 1
    except (AccountError, ProviderError, VaultError, PaperlessError) as exc:
        print(printable(f"error: {exc}"), file=sys.stderr)  # noqa: T201
        return 1
    except (
        RepositoryError,
        SignatureError,
        ModuleInstallError,
        ModuleTamperedError,
        ModulesBusyError,
    ) as exc:
        print(printable(f"error: {exc}"), file=sys.stderr)  # noqa: T201
        return 1
    return result
