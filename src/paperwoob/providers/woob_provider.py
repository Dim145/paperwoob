"""woob implementation of the provider interface. Runs inside workers only.

APIs used, as verified in woob 3.7 (see docs/woob-notes.md):

* ``WoobBase(modules_path=...)`` loads modules from one directory, without
  repositories, configuration files nor network access;
* ``build_backend(module, params, storage, name)`` creates a backend whose
  persistent state goes through an injected ``IStorage``;
* interactive mode: a non-``None`` ``request_information`` value lets modules
  raise ``BrowserQuestion``/``AppValidation`` instead of
  ``NeedInteractiveFor2FA``; answers are set in the backend configuration and
  the operation is retried (``resume`` for app validations).
"""

from __future__ import annotations

import copy
import datetime as dt
import json
import os
import re
from collections.abc import Iterator
from decimal import Decimal
from pathlib import Path
from typing import Any, Final

from paperwoob.enums import ErrorKind, InteractionKind
from paperwoob.logging_setup import registry
from paperwoob.providers.base import (
    MAX_ITEMS,
    CheckResult,
    Choice,
    ConfigField,
    DownloadedFile,
    FieldKind,
    InteractionRequired,
    ModuleInfo,
    ProviderError,
    Question,
    RemoteDocument,
    RemoteSubscription,
)
from paperwoob.providers.woob_errors import classify

#: Core-level (private) options a user may set (WM-32). Every other ``_``
#: option is refused: ``_ssl_verify`` could disable TLS checks (ES-52) and
#: ``_debug_dir`` would write raw HTTP responses anywhere (WM-60).
ALLOWED_PRIVATE_OPTIONS: Final = frozenset({"_proxy", "_proxy_ssl"})

_EXT_RE: Final = re.compile(r"^[a-z0-9]{1,8}\Z")


def _text(value: Any, limit: int) -> str:
    return "" if value is None else str(value)[:limit]


def _empty(value: Any) -> bool:
    from woob.capabilities.base import empty  # noqa: PLC0415

    return bool(empty(value))


def _opt(value: Any, limit: int) -> str | None:
    return None if _empty(value) else _text(value, limit)


def _date(value: Any) -> dt.date | None:
    if _empty(value):
        return None
    if isinstance(value, dt.datetime):
        return value.date()
    if isinstance(value, dt.date):
        return value
    return None


def _json_safe(value: Any) -> Any:
    """Session storage must round-trip through JSON (dates, decimals become strings)."""

    def default(obj: Any) -> str:
        if isinstance(obj, dt.date | Decimal):
            return str(obj)
        return repr(obj)

    return json.loads(json.dumps(value, default=default))


class MemoryStorage:
    """In-memory ``IStorage``: the session state is returned to the main process.

    Mirrors the path semantics of woob's ``StandardStorage``/``YamlConfig``.
    """

    def __init__(self, initial: dict[str, Any] | None = None) -> None:
        self.values: dict[str, Any] = copy.deepcopy(initial) if initial else {}

    def load(self, what: str, name: str, default: dict[str, Any] | None = None) -> None:
        existing = self.values.setdefault(what, {}).get(name, {})
        merged = copy.deepcopy(default or {})
        if isinstance(existing, dict):
            merged.update(existing)
        self.values[what][name] = merged

    def save(self, what: str, name: str) -> None:
        """Nothing to do: the state is collected when the session closes."""

    def set(self, what: str, name: str, *args: Any) -> None:
        path = (what, name, *args)
        node = self.values
        for key in path[:-2]:
            node = node.setdefault(key, {})
        node[path[-2]] = path[-1]

    def delete(self, what: str, name: str, *args: Any) -> None:
        path = (what, name, *args)
        node: Any = self.values
        for key in path[:-1]:
            if not isinstance(node, dict) or key not in node:
                return
            node = node[key]
        if isinstance(node, dict):
            node.pop(path[-1], None)

    def get(self, what: str, name: str, *args: Any, **kwargs: Any) -> Any:
        node: Any = self.values
        for key in (what, name, *args[:-1]) if args else (what,):
            if not isinstance(node, dict) or key not in node:
                return kwargs.get("default")
            node = node[key]
        last = args[-1] if args else name
        if not isinstance(node, dict):
            return kwargs.get("default")
        return node.get(last, kwargs.get("default"))


def config_field(key: str, value: Any) -> ConfigField:
    """Describe one woob ``Value`` (WM-30)."""
    from woob.tools.value import (  # noqa: PLC0415
        Value,
        ValueBackendPassword,
        ValueBool,
        ValueDate,
        ValueFloat,
        ValueInt,
        ValueTransient,
    )

    if isinstance(value, ValueBackendPassword):
        kind = FieldKind.SECRET
    elif isinstance(value, ValueBool):
        kind = FieldKind.BOOL
    elif isinstance(value, ValueInt):
        kind = FieldKind.INT
    elif isinstance(value, ValueFloat):
        kind = FieldKind.FLOAT
    elif isinstance(value, ValueDate):
        kind = FieldKind.DATE
    elif value.choices:
        kind = FieldKind.CHOICE
    elif type(value) in {Value, ValueTransient}:
        kind = FieldKind.TEXT
    else:
        kind = FieldKind.UNKNOWN

    choices = None
    if value.choices and kind is not FieldKind.BOOL:
        choices = [
            Choice(value=_text(k, 500), label=_text(v, 500))
            for k, v in list(value.choices.items())[:1000]
        ]
    default = value.default
    default_text = None if default is None or kind is FieldKind.SECRET else _text(default, 4000)
    required = bool(value.required)
    return ConfigField(
        key=_text(key, 255),
        label=_text(value.label or key, 500),
        kind=kind,
        required=required,
        default=default_text,
        regexp=_text(value.regexp, 4000) if value.regexp else None,
        choices=choices,
        masked=bool(value.masked) or kind is FieldKind.SECRET,
        transient=bool(value.transient),
        advanced=not (required or default is None),
        type_name=type(value).__name__[:64],
    )


class WoobProvider:
    """Provider backed by one woob module, loaded from a single directory."""

    def __init__(self, modules_dir: Path) -> None:
        from woob.core.woob import WoobBase  # noqa: PLC0415

        self._woob = WoobBase(modules_path=str(modules_dir))
        self._backend: Any = None
        self._backend_name = ""
        self._storage = MemoryStorage()
        self._subscriptions: dict[str, Any] = {}
        self._documents: dict[tuple[str, str], Any] = {}
        self._pending: Question | None = None
        self._download_index = 0

    # ------------------------------------------------------------------ module metadata

    def _load(self, module: str) -> Any:
        try:
            return self._woob.modules_loader.get_or_load_module(module)
        except Exception as exc:
            raise classify(exc) from exc

    def describe_config(self, module: str) -> ModuleInfo:
        from woob.capabilities.bill import CapDocument  # noqa: PLC0415

        loaded = self._load(module)
        klass = loaded.klass
        fields = [config_field(key, value) for key, value in loaded.config.items()]
        return ModuleInfo(
            name=_text(loaded.name, 255),
            description=_text(loaded.description, 4000),
            maintainer=_text(getattr(klass, "MAINTAINER", ""), 500),
            license=_text(loaded.license, 64),
            website=_text(loaded.website, 500),
            capabilities=[cap.__name__[:64] for cap in loaded.iter_caps()][:100],
            document_capable=bool(loaded.has_caps(CapDocument)),
            accepted_document_types=[
                _text(t, 64) for t in getattr(klass, "accepted_document_types", ())
            ][:100],
            fields=fields[:500],
        )

    @staticmethod
    def _check_params(params: dict[str, str]) -> None:
        refused = sorted(
            k for k in params if k.startswith("_") and k not in ALLOWED_PRIVATE_OPTIONS
        )
        if refused:
            raise ProviderError(
                ErrorKind.CONFIG_REVIEW,
                "unsupported core options: " + ", ".join(refused),
                bad_fields=refused,
            )

    def validate(self, module: str, params: dict[str, str]) -> list[str]:
        """Server-side validation with the module's own rules (WM-30)."""
        self._check_params(params)
        loaded = self._load(module)
        unknown = sorted(k for k in params if not k.startswith("_") and k not in loaded.config)
        if unknown:
            return unknown
        try:
            backend = self._woob.build_backend(module, params, MemoryStorage(), name="validate")
        except Exception as exc:
            error = classify(exc)
            if error.kind is ErrorKind.CONFIG_REVIEW:
                return error.bad_fields or ["?"]
            raise error from exc
        backend.deinit()
        return []

    # ------------------------------------------------------------------ session

    def open(
        self,
        module: str,
        backend_name: str,
        params: dict[str, str],
        session_state: dict[str, Any],
        *,
        interactive: bool,
    ) -> ModuleInfo:
        from woob.capabilities.bill import CapDocument  # noqa: PLC0415

        self._check_params(params)
        info = self.describe_config(module)
        if not info.document_capable:
            raise ProviderError(ErrorKind.MODULE_ERROR, f"{module} does not implement CapDocument")
        # Secret parameters are masked in every log line of this worker.
        for field in info.fields:
            if field.masked and params.get(field.key):
                registry.register(params[field.key])
        self._storage = MemoryStorage(session_state)
        self._backend_name = backend_name
        try:
            self._backend = self._woob.build_backend(
                module, params, self._storage, name=backend_name
            )
        except Exception as exc:
            raise classify(exc) from exc
        if not isinstance(self._backend, CapDocument):
            raise ProviderError(ErrorKind.MODULE_ERROR, f"{module} does not implement CapDocument")
        if interactive and "request_information" in self._backend.config:
            self._backend.config["request_information"].set({})
        return info

    def _require_backend(self) -> Any:
        if self._backend is None:
            raise ProviderError(ErrorKind.WORKER_FAILURE, "no open session")
        return self._backend

    def _call(self, func: Any, *args: Any) -> Any:
        """Run a module call, turning interactions and failures into our types."""
        from woob.exceptions import BrowserQuestion, DecoupledValidation  # noqa: PLC0415

        try:
            return func(*args)
        except BrowserQuestion as question:
            fields = [config_field(f.id or f"field{i}", f) for i, f in enumerate(question.fields)]
            self._pending = Question(
                kind=InteractionKind.FIELDS,
                prompt=_text(" / ".join(f.label for f in fields), 4000),
                fields=fields[:20],
            )
            raise InteractionRequired(self._pending) from None
        except DecoupledValidation as validation:
            self._pending = Question(
                kind=InteractionKind.APP_VALIDATION,
                prompt=_text(validation.message, 4000),
                medium_label=_opt(validation.medium_label, 500),
            )
            raise InteractionRequired(self._pending) from None
        except (ProviderError, InteractionRequired):
            raise
        except Exception as exc:
            raise classify(exc) from exc

    def submit_interaction(self, answers: dict[str, str]) -> None:
        backend = self._require_backend()
        pending, self._pending = self._pending, None
        if pending is None:
            raise ProviderError(ErrorKind.WORKER_FAILURE, "no pending interaction")
        if pending.kind is InteractionKind.APP_VALIDATION:
            if "resume" in backend.config:
                backend.config["resume"].set(True)
            return
        for field in pending.fields:
            value = answers.get(field.key)
            if value is None:
                continue
            registry.register(value)
            try:
                backend.config[field.key].set(value)
            except (KeyError, ValueError) as exc:
                raise ProviderError(
                    ErrorKind.INTERACTION_REQUIRED, "invalid answer", bad_fields=[field.key]
                ) from exc

    # ------------------------------------------------------------------ CapDocument

    def check_credentials(self) -> CheckResult:
        backend = self._require_backend()
        valid = self._call(backend.check_credentials)
        return CheckResult(valid=bool(valid))

    def list_subscriptions(self) -> list[RemoteSubscription]:
        backend = self._require_backend()

        def collect() -> list[Any]:
            items: list[Any] = []
            for sub in backend.iter_subscription():
                items.append(sub)
                if len(items) >= MAX_ITEMS:
                    break
            return items

        subs = self._call(collect)
        result: list[RemoteSubscription] = []
        for sub in subs:
            sub_id = _text(sub.id, 255)
            if not sub_id:
                continue
            self._subscriptions[sub_id] = sub
            result.append(
                RemoteSubscription(
                    id=sub_id,
                    label=_text(_opt(sub.label, 500), 500),
                    subscriber=_opt(sub.subscriber, 500),
                    validity=_date(sub.validity),
                    renew_date=_date(sub.renewdate),
                    is_fake=bool(sub.is_fake) if not _empty(sub.is_fake) else False,
                )
            )
        return result

    def _subscription(self, subscription_id: str) -> Any:
        if subscription_id not in self._subscriptions:
            backend = self._require_backend()
            self._subscriptions[subscription_id] = self._call(
                backend.get_subscription, subscription_id
            )
        return self._subscriptions[subscription_id]

    def list_documents(
        self, subscription_id: str, types: set[str] | None
    ) -> Iterator[RemoteDocument]:
        backend = self._require_backend()
        subscription = self._subscription(subscription_id)

        def collect() -> list[Any]:
            source = (
                backend.iter_documents_by_types(subscription, sorted(types))
                if types
                else backend.iter_documents(subscription)
            )
            items: list[Any] = []
            for doc in source:
                items.append(doc)
                if len(items) >= MAX_ITEMS:
                    break
            return items

        for doc in self._call(collect):
            doc_id = _text(doc.id, 255)
            if not doc_id:
                continue
            self._documents[(subscription_id, doc_id)] = doc
            yield RemoteDocument(
                id=doc_id,
                subscription_id=subscription_id,
                label=_text(_opt(doc.label, 500), 500),
                date=_date(doc.date),
                type=_opt(doc.type, 64),
                format=_opt(doc.format, 64),
                has_file=bool(doc.has_file) if not _empty(doc.has_file) else True,
                number=_opt(getattr(doc, "number", None), 500),
                total_price=_opt(getattr(doc, "total_price", None), 64),
                currency=_opt(getattr(doc, "currency", None), 64),
                due_date=_date(getattr(doc, "duedate", None)),
                start_date=_date(getattr(doc, "startdate", None)),
                finish_date=_date(getattr(doc, "finishdate", None)),
            )

    def download(
        self, subscription_id: str, document_id: str, prefer_pdf: bool, destination: Path
    ) -> DownloadedFile:
        backend = self._require_backend()
        document = self._documents.get((subscription_id, document_id))
        if document is None:
            document = self._call(backend.get_document, document_id)
        fmt = (_opt(document.format, 64) or "bin").lower()
        converted = False
        if prefer_pdf and fmt != "pdf":
            try:
                data = self._call(backend.download_document_pdf, document)
                converted, fmt = True, "pdf"
            except ProviderError as error:
                # woob 3.7 has no converter of its own: NotImplementedError
                # unless the module provides one (WM-43, EF-43).
                if error.exception != "NotImplementedError":
                    raise
                data = self._call(backend.download_document, document)
        else:
            data = self._call(backend.download_document, document)
        if not isinstance(data, bytes | bytearray):
            raise ProviderError(ErrorKind.MODULE_ERROR, "the module returned no file content")
        self._download_index += 1
        ext = fmt if _EXT_RE.match(fmt) else "bin"
        name = f"download-{self._download_index}.{ext}"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(destination / name, flags, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        return DownloadedFile(name=name, format=ext, size=len(data), converted_to_pdf=converted)

    def close(self) -> dict[str, Any]:
        if self._backend is not None:
            try:
                self._backend.deinit()
            except Exception as exc:
                raise classify(exc) from exc
            finally:
                self._backend = None
        return dict(_json_safe(self._storage.values))
