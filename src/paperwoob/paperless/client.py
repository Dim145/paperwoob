"""Paperless-ngx REST client (EF-22, EF-40 to EF-43, ES-31, ES-32).

API facts verified in the Paperless-ngx 3.5.1 sources:

* versioning through ``Accept: application/json; version=N`` (allowed 9, 10;
  paperwoob uses 10); list endpoints are paginated (``count``/``next``/``results``);
* ``POST /api/documents/post_document/`` (multipart) accepts ``title``,
  ``created``, ``correspondent``, ``document_type``, ``storage_path``,
  repeated ``tags`` and ``custom_fields`` as a JSON object ``{id: value}``;
  it needs ``add_document`` and answers with the Celery task id; unsupported
  MIME types are refused with HTTP 400;
* ``GET /api/tasks/?task_id=`` returns ``status`` (pending, started, success,
  failure, revoked) and ``result_data`` (``document_id`` on success,
  ``duplicate_of`` when Paperless rejected a duplicate, ``error_message``);
* Paperless rejects duplicates only when ``CONSUMER_DELETE_DUPLICATES`` is on;
  document checksums are SHA-256 and can be filtered with ``checksum__iexact``;
* ``GET /api/ui_settings/`` returns the user (``is_staff``, ``is_superuser``)
  and its permission codenames.

TLS certificates are always verified (ES-32, ES-52), environment proxies are
ignored for Paperless (ES-51 only covers websites), redirects are refused.
"""

from __future__ import annotations

import ipaddress
import json
import re
import ssl
from dataclasses import dataclass, field
from pathlib import Path
from types import TracebackType
from typing import Any, Final, Literal
from urllib.parse import urlsplit

import httpx
from pydantic import BaseModel, ConfigDict, ValidationError

from paperwoob import __version__
from paperwoob.enums import ErrorKind
from paperwoob.sensitive import Secret

API_VERSION: Final = 10
ACCEPT: Final = f"application/json; version={API_VERSION}"

#: ES-31: the least privileges paperwoob needs.
REQUIRED_PERMISSIONS: Final = (
    "add_document",
    "view_paperlesstask",
    "view_correspondent",
    "view_tag",
    "view_documenttype",
    "view_storagepath",
    "view_customfield",
)
#: Optional permissions and what they enable.
OPTIONAL_PERMISSIONS: Final = {
    "add_correspondent": "create missing correspondents (EF-22)",
    "add_tag": "create missing tags, including the system tag (EF-22, EF-25)",
    "view_document": "detect documents already in Paperless before uploading",
}
#: Any of these means the token has administration rights (ES-31).
ADMIN_PERMISSIONS: Final = frozenset(
    {"view_user", "add_user", "change_user", "delete_user", "add_group", "change_group"}
)

ObjectKind = Literal["correspondents", "tags", "document_types", "storage_paths", "custom_fields"]

_TASK_ID_RE: Final = re.compile(r"^[A-Za-z0-9-]{8,64}\Z")
_PRIVATE_SUFFIXES: Final = (".lan", ".local", ".localdomain", ".home", ".home.arpa", ".internal")
_MAX_PAGES: Final = 1000
_MIME_TYPES: Final = {
    "pdf": "application/pdf",
    "html": "text/html",
    "htm": "text/html",
    "txt": "text/plain",
    "png": "image/png",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "tif": "image/tiff",
    "tiff": "image/tiff",
    "webp": "image/webp",
    "gif": "image/gif",
}


class PaperlessError(Exception):
    """Paperless cannot be used right now. ``kind`` follows spec section 10."""

    def __init__(self, kind: ErrorKind, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.kind = kind
        self.message = message
        self.status = status


class PaperlessRejected(PaperlessError):  # noqa: N818 - reads better at call sites
    """Paperless refused one document (HTTP 400): a document-level failure."""


@dataclass(frozen=True, slots=True)
class Target:
    url: str
    public_url: str
    token: Secret = field(repr=False)
    ca_bundle: Path | None = None


class _Lenient(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)


class NamedObject(_Lenient):
    id: int
    name: str
    data_type: str | None = None  # custom fields only


class _Page(_Lenient):
    count: int = 0
    next: str | None = None
    results: list[dict[str, Any]] = []


class _User(_Lenient):
    id: int
    username: str
    is_staff: bool = False
    is_superuser: bool = False


class _UiSettings(_Lenient):
    user: _User
    permissions: list[str] = []
    settings: dict[str, Any] = {}


class Task(_Lenient):
    task_id: str
    status: str
    result_data: dict[str, Any] | None = None
    related_document_ids: list[int] = []

    @property
    def done(self) -> bool:
        return self.status in {"success", "failure", "revoked"}

    @property
    def document_id(self) -> int | None:
        data = self.result_data or {}
        value = data.get("document_id")
        if isinstance(value, int):
            return value
        if self.status == "success" and self.related_document_ids:
            return self.related_document_ids[0]
        return None

    @property
    def duplicate_of(self) -> int | None:
        value = (self.result_data or {}).get("duplicate_of")
        return value if isinstance(value, int) else None

    @property
    def error(self) -> str:
        data = self.result_data or {}
        return str(data.get("error_message") or data.get("reason") or self.status)[:2000]


@dataclass(slots=True)
class AccessReport:
    """Result of the token check (ES-31) and transport warnings (ES-32)."""

    username: str
    paperless_version: str
    is_admin: bool
    missing: list[str]
    optional_missing: dict[str, str]
    warnings: list[str]

    @property
    def usable(self) -> bool:
        return not self.missing


@dataclass(frozen=True, slots=True)
class UploadMetadata:
    title: str
    created: str | None = None  # ISO date
    correspondent: int | None = None
    document_type: int | None = None
    storage_path: int | None = None
    tags: tuple[int, ...] = ()
    custom_fields: dict[int, Any] = field(default_factory=dict)


def is_private_host(host: str) -> bool:
    """Plain HTTP is only acceptable towards local destinations (ES-32)."""
    name = host.strip("[]").lower()
    try:
        address = ipaddress.ip_address(name)
    except ValueError:
        return "." not in name or name.endswith(_PRIVATE_SUFFIXES)
    return address.is_private or address.is_loopback or address.is_link_local


def transport_warnings(url: str) -> list[str]:
    parts = urlsplit(url)
    if parts.scheme == "http" and not is_private_host(parts.hostname or ""):
        return [
            "Paperless is reached over plain HTTP on a non-local address: the API token "
            "travels in clear text. Use HTTPS."
        ]
    return []


def ssl_context(ca_bundle: Path | None) -> ssl.SSLContext:
    """System trust store, plus an optional private CA. Verification is never disabled."""
    context = ssl.create_default_context()
    if ca_bundle is not None:
        context.load_verify_locations(cafile=str(ca_bundle))
    return context


def mime_type(fmt: str) -> str:
    return _MIME_TYPES.get(fmt.lower(), "application/octet-stream")


class PaperlessClient:
    def __init__(self, target: Target, *, timeout: float = 60.0) -> None:
        self.target = target
        self._http = httpx.Client(
            base_url=target.url,
            headers={
                "Authorization": f"Token {target.token.reveal()}",
                "Accept": ACCEPT,
                "User-Agent": f"paperwoob/{__version__}",
            },
            verify=ssl_context(target.ca_bundle),
            trust_env=False,
            follow_redirects=False,
            timeout=httpx.Timeout(timeout, connect=10.0),
        )

    def __enter__(self) -> PaperlessClient:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        self._http.close()

    # ------------------------------------------------------------------ transport

    def _request(
        self, method: str, path: str, *, allow: frozenset[int] = frozenset(), **kwargs: Any
    ) -> httpx.Response:
        try:
            response = self._http.request(method, path, **kwargs)
        except httpx.TimeoutException:
            raise PaperlessError(ErrorKind.PAPERLESS_UNREACHABLE, "Paperless timed out") from None
        except httpx.HTTPError as exc:
            # The message of transport errors never contains the token.
            raise PaperlessError(
                ErrorKind.PAPERLESS_UNREACHABLE, f"Paperless is unreachable ({type(exc).__name__})"
            ) from None
        status = response.status_code
        if status in allow:
            return response
        if status in {401, 403}:
            raise PaperlessError(
                ErrorKind.PAPERLESS_AUTH, f"Paperless refused the token (HTTP {status})", status
            )
        if status == 406:
            raise PaperlessError(
                ErrorKind.PAPERLESS_UNREACHABLE,
                f"this Paperless-ngx does not support API version {API_VERSION}: "
                "Paperless-ngx 3.x is required",
                status,
            )
        if 300 <= status < 400:
            raise PaperlessError(
                ErrorKind.PAPERLESS_UNREACHABLE,
                f"unexpected redirect (HTTP {status}): check PAPERWOOB_PAPERLESS_URL",
                status,
            )
        if status >= 500:
            raise PaperlessError(
                ErrorKind.PAPERLESS_UNREACHABLE, f"Paperless error (HTTP {status})", status
            )
        return response

    @staticmethod
    def _parse[M: BaseModel](response: httpx.Response, model: type[M]) -> M:
        try:
            return model.model_validate(response.json())
        except (ValueError, ValidationError):
            raise PaperlessError(
                ErrorKind.PAPERLESS_UNREACHABLE, "unexpected answer from Paperless"
            ) from None

    # ------------------------------------------------------------------ account (ES-31)

    def access_report(self) -> AccessReport:
        """Check the token's rights (ES-31) without any side effect.

        ``/api/ui_settings/`` lists every permission, but itself needs
        ``view_uisettings``; without it, each permission is probed: a read
        with ``page_size=1``, or a deliberately invalid write (403 = denied,
        400 = allowed but incomplete, nothing is created).
        """
        response = self._request("GET", "/api/ui_settings/", allow=frozenset({403}))
        version = response.headers.get("X-Version", "?")[:32]
        if response.status_code == 200:
            info = self._parse(response, _UiSettings)
            permissions = set(info.permissions)
            username = info.user.username[:150]
            superuser = info.user.is_superuser
            is_admin = superuser or info.user.is_staff or bool(permissions & ADMIN_PERMISSIONS)
        else:
            username = "(token user)"
            permissions = self._probe_permissions()
            is_admin = self._probe_read("/api/users/")
            superuser = False
        warnings = transport_warnings(self.target.url)
        if is_admin:
            warnings.append(
                "The Paperless token has administration rights: create a dedicated user "
                "with minimal permissions (see docs/hardening.md)."
            )
        return AccessReport(
            username=username,
            paperless_version=version,
            is_admin=is_admin,
            missing=[] if superuser else [p for p in REQUIRED_PERMISSIONS if p not in permissions],
            optional_missing={}
            if superuser
            else {p: why for p, why in OPTIONAL_PERMISSIONS.items() if p not in permissions},
            warnings=warnings,
        )

    def _probe_read(self, path: str) -> bool:
        response = self._request("GET", path, params={"page_size": 1}, allow=frozenset({403}))
        return response.status_code == 200

    def _probe_write(self, path: str, **kwargs: Any) -> bool:
        response = self._request("POST", path, allow=frozenset({400, 403, 415}), **kwargs)
        if response.status_code in {200, 201}:  # pragma: no cover - would mean a bad probe
            raise PaperlessError(ErrorKind.PAPERLESS_REJECTED, f"probe of {path} created an object")
        return response.status_code != 403

    def _probe_permissions(self) -> set[str]:
        reads = {
            "view_paperlesstask": "/api/tasks/",
            "view_correspondent": "/api/correspondents/",
            "view_tag": "/api/tags/",
            "view_documenttype": "/api/document_types/",
            "view_storagepath": "/api/storage_paths/",
            "view_customfield": "/api/custom_fields/",
            "view_document": "/api/documents/",
        }
        granted = {perm for perm, path in reads.items() if self._probe_read(path)}
        # A multipart body without the document: 403 before validation if denied.
        if self._probe_write(
            "/api/documents/post_document/", files={"title": (None, "paperwoob permission probe")}
        ):
            granted.add("add_document")
        for perm, path in (
            ("add_correspondent", "/api/correspondents/"),
            ("add_tag", "/api/tags/"),
        ):
            if self._probe_write(path, json={}):  # no name: always a validation error
                granted.add(perm)
        return granted

    # ------------------------------------------------------------------ metadata objects (EF-22)

    def list_objects(self, kind: ObjectKind) -> list[NamedObject]:
        objects: list[NamedObject] = []
        for page in range(1, _MAX_PAGES + 1):
            data = self._parse(
                self._request("GET", f"/api/{kind}/", params={"page": page, "page_size": 100}),
                _Page,
            )
            for item in data.results:
                try:
                    objects.append(NamedObject.model_validate(item))
                except ValidationError:
                    continue
            if not data.next or len(objects) >= data.count:
                break
        return objects

    def create_object(self, kind: Literal["correspondents", "tags"], name: str) -> NamedObject:
        # MATCH_NONE (0): an object created by paperwoob must not start
        # auto-assigning itself to unrelated documents.
        response = self._request(
            "POST",
            f"/api/{kind}/",
            json={"name": name, "matching_algorithm": 0},
            allow=frozenset({400}),
        )
        if response.status_code == 400:
            raise PaperlessRejected(ErrorKind.PAPERLESS_REJECTED, _error_text(response), 400)
        return self._parse(response, NamedObject)

    # ------------------------------------------------------------------ documents (EF-40)

    def find_by_checksum(self, sha256: str) -> int | None:
        """Existing document with this exact content, if the token may see documents."""
        response = self._request(
            "GET",
            "/api/documents/",
            params={"checksum__iexact": sha256, "page_size": 1, "fields": "id"},
            allow=frozenset({403}),
        )
        if response.status_code == 403:
            return None
        data = self._parse(response, _Page)
        if data.results and isinstance(data.results[0].get("id"), int):
            return int(data.results[0]["id"])
        return None

    def upload(self, path: Path, filename: str, fmt: str, meta: UploadMetadata) -> str:
        form: dict[str, Any] = {"title": meta.title}
        if meta.created:
            form["created"] = meta.created
        for name in ("correspondent", "document_type", "storage_path"):
            value = getattr(meta, name)
            if value is not None:
                form[name] = str(value)
        if meta.tags:
            form["tags"] = [str(tag) for tag in meta.tags]
        if meta.custom_fields:
            form["custom_fields"] = json.dumps({str(k): v for k, v in meta.custom_fields.items()})
        with path.open("rb") as handle:
            response = self._request(
                "POST",
                "/api/documents/post_document/",
                data=form,
                files={"document": (filename, handle, mime_type(fmt))},
                allow=frozenset({400}),
            )
        if response.status_code == 400:
            message = _error_text(response)
            kind = (
                ErrorKind.UNSUPPORTED_FORMAT
                if "not supported" in message.lower()
                else ErrorKind.PAPERLESS_REJECTED
            )
            raise PaperlessRejected(kind, message, 400)
        try:
            task_id = response.json()
        except ValueError:
            task_id = None
        if not isinstance(task_id, str) or not _TASK_ID_RE.match(task_id):
            raise PaperlessError(
                ErrorKind.PAPERLESS_UNREACHABLE, "unexpected answer from Paperless"
            )
        return task_id

    def task(self, task_id: str) -> Task | None:
        data = self._parse(self._request("GET", "/api/tasks/", params={"task_id": task_id}), _Page)
        for item in data.results:
            try:
                task = Task.model_validate(item)
            except ValidationError:
                continue
            if task.task_id == task_id:
                return task
        return None

    def document_url(self, document_id: int) -> str:
        return f"{self.target.public_url}/documents/{document_id}"


def _error_text(response: httpx.Response) -> str:
    """Flatten a DRF validation error into one short line."""
    try:
        payload = response.json()
    except ValueError:
        return response.text[:500]
    parts: list[str] = []

    def walk(value: Any, prefix: str = "") -> None:
        if isinstance(value, dict):
            for key, item in value.items():
                walk(item, f"{prefix}{key}: ")
        elif isinstance(value, list):
            for item in value:
                walk(item, prefix)
        else:
            parts.append(f"{prefix}{value}")

    walk(payload)
    return "; ".join(parts)[:500] or f"HTTP {response.status_code}"
