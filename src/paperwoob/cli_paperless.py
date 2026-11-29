"""Command-line administration of the Paperless side (EF-20 to EF-27, ES-31).

The web interface (J3) offers the same operations; the CLI lets the
maintainer test real accounts end to end before the interface exists.
"""

from __future__ import annotations

import argparse
import getpass
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from paperwoob import settings_store
from paperwoob.accounts import AccountService
from paperwoob.classification import (
    CUSTOM_FIELD_SOURCES,
    TITLE_VARIABLES,
    Mapping,
    TemplateError,
    validate_template,
)
from paperwoob.cli_commands import CliError, Context, context, out
from paperwoob.config import parse_http_url
from paperwoob.db.models import CustomFieldMapping, Subscription, TypeMapping
from paperwoob.paperless.client import (
    NamedObject,
    ObjectKind,
    PaperlessClient,
    PaperlessError,
    PaperlessRejected,
)
from paperwoob.paperless.target import env_locked, resolve_target
from paperwoob.sync.engine import PAPERLESS_ALERT

#: woob DocumentTypes values (verified in woob 3.7, capabilities/bill.py).
WOOB_DOCUMENT_TYPES = (
    "bill",
    "payslip",
    "statement",
    "contract",
    "certificate",
    "notice",
    "report",
    "RIB",
    "kiid",
    "identity",
    "other",
)
_KINDS: dict[str, ObjectKind] = {
    "correspondents": "correspondents",
    "tags": "tags",
    "document-types": "document_types",
    "storage-paths": "storage_paths",
    "custom-fields": "custom_fields",
}


def paperless_client(ctx: Context, session: Session) -> PaperlessClient:
    target = resolve_target(ctx.settings, session, ctx.vault)
    if target is None:
        raise CliError(
            "Paperless is not configured: set PAPERWOOB_PAPERLESS_URL and "
            "PAPERWOOB_PAPERLESS_TOKEN, or run `paperless configure`"
        )
    return PaperlessClient(target)


def resolve(
    client: PaperlessClient,
    kind: ObjectKind,
    value: str,
    *,
    create: bool = False,
    cache: dict[str, list[NamedObject]] | None = None,
) -> NamedObject:
    """Find a Paperless object by id or (case-insensitive) name; optionally create it."""
    cache = {} if cache is None else cache
    if kind not in cache:
        cache[kind] = client.list_objects(kind)
    objects = cache[kind]
    if value.isdigit():
        for obj in objects:
            if obj.id == int(value):
                return obj
    for obj in objects:
        if obj.name.casefold() == value.casefold():
            return obj
    if create and kind in {"correspondents", "tags"}:
        created = client.create_object(kind, value)
        objects.append(created)
        return created
    hint = " (use --create-missing to create it)" if kind in {"correspondents", "tags"} else ""
    raise CliError(f"no Paperless {kind.replace('_', ' ')[:-1]} named {value!r}{hint}")


# --------------------------------------------------------------------------- paperless


def cmd_configure(args: argparse.Namespace) -> int:
    with context() as ctx, Session(ctx.engine) as session:
        locked = env_locked(ctx.settings)
        if locked["url"] or locked["token"]:
            raise CliError(
                "Paperless is configured by environment variables, which take precedence: "
                "change them instead"
            )
        url = parse_http_url(args.url, name="--url")
        public = parse_http_url(args.public_url, name="--public-url") if args.public_url else None
        token = getpass.getpass("Paperless API token: ").strip()
        if not token:
            raise CliError("a token is required")
        settings_store.set_value(session, settings_store.PAPERLESS_URL, url, actor="cli")
        settings_store.set_value(session, settings_store.PAPERLESS_PUBLIC_URL, public, actor="cli")
        settings_store.set_secret(
            session, ctx.vault, settings_store.PAPERLESS_TOKEN, token, actor="cli"
        )
        session.commit()
    out("Paperless settings saved. Run `paperless check` to verify them.")
    return 0


def cmd_check(_args: argparse.Namespace) -> int:
    with context() as ctx, Session(ctx.engine) as session, paperless_client(ctx, session) as client:
        try:
            report = client.access_report()
        except PaperlessError as error:
            settings_store.raise_alert(session, PAPERLESS_ALERT, error.kind.value, error.message)
            session.commit()
            raise CliError(error.message) from error
        out(f"Connected to Paperless-ngx {report.paperless_version} as {report.username!r}.")
        for warning in report.warnings:
            out(f"  WARNING: {warning}")
        for permission in report.missing:
            out(f"  missing permission (required): {permission}")
        for permission, why in report.optional_missing.items():
            out(f"  missing permission (optional): {permission}: {why}")
        if report.usable:
            settings_store.clear_alert(session, PAPERLESS_ALERT)
            out("The token can be used by paperwoob.")
        session.commit()
    return 0 if report.usable else 1


def cmd_list(args: argparse.Namespace) -> int:
    with context() as ctx, Session(ctx.engine) as session, paperless_client(ctx, session) as client:
        for obj in client.list_objects(_KINDS[args.kind]):
            extra = f"\t{obj.data_type}" if obj.data_type else ""
            out(f"{obj.id}\t{obj.name}{extra}")
    return 0


# --------------------------------------------------------------------------- mappings


def cmd_type_set(args: argparse.Namespace) -> int:
    if args.woob_type not in WOOB_DOCUMENT_TYPES:
        raise CliError(f"unknown woob document type (known: {', '.join(WOOB_DOCUMENT_TYPES)})")
    with context() as ctx, Session(ctx.engine) as session, paperless_client(ctx, session) as client:
        doc_type = resolve(client, "document_types", args.document_type)
        row = session.get(TypeMapping, args.woob_type)
        if row is None:
            session.add(
                TypeMapping(woob_type=args.woob_type, paperless_document_type_id=doc_type.id)
            )
        else:
            row.paperless_document_type_id = doc_type.id
        session.commit()
    out(f"{args.woob_type} -> {doc_type.name} (#{doc_type.id})")
    return 0


def cmd_type_unset(args: argparse.Namespace) -> int:
    with context() as ctx, Session(ctx.engine) as session:
        session.execute(delete(TypeMapping).where(TypeMapping.woob_type == args.woob_type))
        session.commit()
    return 0


def cmd_type_list(_args: argparse.Namespace) -> int:
    with context() as ctx, Session(ctx.engine) as session:
        for row in session.scalars(select(TypeMapping).order_by(TypeMapping.woob_type)):
            out(f"{row.woob_type}\t#{row.paperless_document_type_id}")
    return 0


def cmd_field_set(args: argparse.Namespace) -> int:
    if args.source not in CUSTOM_FIELD_SOURCES:
        raise CliError(f"unknown source (known: {', '.join(CUSTOM_FIELD_SOURCES)})")
    with context() as ctx, Session(ctx.engine) as session, paperless_client(ctx, session) as client:
        field = resolve(client, "custom_fields", args.custom_field)
        account_id = (
            AccountService(session, ctx.vault).get(args.account).id if args.account else None
        )
        session.execute(
            delete(CustomFieldMapping).where(
                CustomFieldMapping.source_field == args.source,
                CustomFieldMapping.account_id.is_(None)
                if account_id is None
                else CustomFieldMapping.account_id == account_id,
            )
        )
        session.add(
            CustomFieldMapping(
                account_id=account_id, source_field=args.source, paperless_custom_field_id=field.id
            )
        )
        session.commit()
    out(f"{args.source} -> {field.name} (#{field.id}, {field.data_type})")
    return 0


def cmd_field_list(_args: argparse.Namespace) -> int:
    with context() as ctx, Session(ctx.engine) as session:
        for row in session.scalars(select(CustomFieldMapping)):
            scope = f"account #{row.account_id}" if row.account_id else "global"
            out(f"{row.source_field}\t#{row.paperless_custom_field_id}\t{scope}")
    return 0


def _updates(client: PaperlessClient, args: argparse.Namespace) -> dict[str, Any]:
    """Resolve the classification options to Paperless ids (EF-21, EF-22)."""
    cache: dict[str, list[NamedObject]] = {}
    updates: dict[str, Any] = {}
    create = bool(args.create_missing)
    try:
        if args.correspondent:
            updates["correspondent"] = resolve(
                client, "correspondents", args.correspondent, create=create, cache=cache
            ).id
        if args.document_type:
            updates["document_type"] = resolve(
                client, "document_types", args.document_type, cache=cache
            ).id
        if args.storage_path:
            updates["storage_path"] = resolve(
                client, "storage_paths", args.storage_path, cache=cache
            ).id
        if args.tag:
            updates["tags"] = [
                resolve(client, "tags", tag, create=create, cache=cache).id for tag in args.tag
            ]
    except PaperlessRejected as error:
        raise CliError(error.message) from error
    if args.no_tags:
        updates["tags"] = []
    if args.title is not None:
        updates["title"] = args.title or None
    return updates


def _import_types(value: str | None) -> list[str] | None:
    if value is None:
        return None
    types = [t for t in value.split(",") if t]
    unknown = [t for t in types if t not in WOOB_DOCUMENT_TYPES]
    if unknown:
        raise CliError(f"unknown document types: {', '.join(unknown)}")
    return types


def cmd_classify(args: argparse.Namespace) -> int:
    if args.title is not None:
        try:
            validate_template(args.title)
        except TemplateError as exc:
            raise CliError(str(exc)) from exc
    types = _import_types(args.import_types)
    with context() as ctx, Session(ctx.engine) as session, paperless_client(ctx, session) as client:
        account = AccountService(session, ctx.vault).get(args.name)
        updates = _updates(client, args)
        target: Any = account
        current = account.mapping or {}
        if args.subscription:
            target = session.scalar(
                select(Subscription).where(
                    Subscription.account_id == account.id,
                    Subscription.remote_id == args.subscription,
                )
            )
            if target is None:
                raise CliError("unknown subscription (run a synchronisation first)")
            current = target.mapping_override or {}
        merged = Mapping.model_validate({**current, **updates}).model_dump(exclude_none=True)
        if args.subscription:
            target.mapping_override = merged
        else:
            target.mapping = merged
        if types is not None:
            target.doc_types = types or None
        session.commit()
    out(f"Classification of {args.name!r} updated.")
    return 0


def cmd_settings(args: argparse.Namespace) -> int:
    with context() as ctx, Session(ctx.engine) as session:
        if args.setting == "system-tag":
            settings_store.set_value(session, settings_store.SYSTEM_TAG, args.value, actor="cli")
        elif args.setting == "year-tag":
            if args.value not in {"on", "off"}:
                raise CliError("year-tag expects on or off")
            settings_store.set_value(
                session,
                settings_store.YEAR_TAG,
                "true" if args.value == "on" else "false",
                actor="cli",
            )
        session.commit()
    return 0


# --------------------------------------------------------------------------- parser


def register(commands: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    paperless = commands.add_parser(
        "paperless", help="configure and check the Paperless connection"
    )
    pl = paperless.add_subparsers(dest="paperless_command", required=True)
    configure = pl.add_parser("configure", help="store the Paperless URL and token (encrypted)")
    configure.add_argument(
        "--url", required=True, help="internal API URL, e.g. http://webserver:8000"
    )
    configure.add_argument("--public-url", help="URL used for links, if different")
    configure.set_defaults(func=cmd_configure)
    pl.add_parser("check", help="verify the token and its permissions").set_defaults(func=cmd_check)
    listing = pl.add_parser("list", help="list Paperless objects")
    listing.add_argument("kind", choices=sorted(_KINDS))
    listing.set_defaults(func=cmd_list)

    mapping = commands.add_parser("mapping", help="global classification tables")
    mp = mapping.add_subparsers(dest="mapping_command", required=True)
    type_set = mp.add_parser("type-set", help="woob document type -> Paperless document type")
    type_set.add_argument("woob_type", choices=WOOB_DOCUMENT_TYPES)
    type_set.add_argument("document_type", help="Paperless document type (name or id)")
    type_set.set_defaults(func=cmd_type_set)
    type_unset = mp.add_parser("type-unset", help="remove a type mapping")
    type_unset.add_argument("woob_type")
    type_unset.set_defaults(func=cmd_type_unset)
    mp.add_parser("type-list", help="show the type table").set_defaults(func=cmd_type_list)
    field_set = mp.add_parser("field-set", help="woob attribute -> Paperless custom field")
    field_set.add_argument("source", choices=CUSTOM_FIELD_SOURCES)
    field_set.add_argument("custom_field", help="Paperless custom field (name or id)")
    field_set.add_argument("--account", help="only for this account")
    field_set.set_defaults(func=cmd_field_set)
    mp.add_parser("field-list", help="show custom field mappings").set_defaults(func=cmd_field_list)

    classify = commands.add_parser(
        "classify",
        help="set an account's classification (title variables: "
        + ", ".join("{" + v + "}" for v in sorted(TITLE_VARIABLES))
        + ")",
    )
    classify.add_argument("name", help="account name")
    classify.add_argument("--subscription", help="override for this subscription id only")
    classify.add_argument("--correspondent")
    classify.add_argument("--document-type")
    classify.add_argument("--storage-path")
    classify.add_argument("--tag", action="append")
    classify.add_argument("--no-tags", action="store_true", help="remove the account tags")
    classify.add_argument("--title", help="title template, e.g. '{account} - {label}'")
    classify.add_argument("--import-types", help="comma-separated woob types to import")
    classify.add_argument(
        "--create-missing", action="store_true", help="create missing correspondents/tags"
    )
    classify.set_defaults(func=cmd_classify)

    settings = commands.add_parser("settings", help="classification settings")
    settings.add_argument("setting", choices=["system-tag", "year-tag"])
    settings.add_argument("value", help="tag name ('' to disable) or on/off")
    settings.set_defaults(func=cmd_settings)
