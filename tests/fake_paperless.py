"""A stateful fake of the Paperless-ngx 3.5 API (v10) on top of respx.

Only what paperwoob uses is implemented, with the response shapes verified in
the Paperless-ngx sources (see paperwoob/paperless/client.py).
"""

from __future__ import annotations

import email.parser
import email.policy
import hashlib
import json
import uuid
from dataclasses import dataclass, field
from typing import Any

import httpx
import respx

BASE = "http://paperless:8000"
TOKEN = "test-token-" + uuid.uuid4().hex


@dataclass
class Upload:
    fields: dict[str, list[str]]
    filename: str
    content: bytes
    task_id: str


@dataclass
class FakePaperless:
    """Behaviour switches let tests simulate every outcome."""

    permissions: list[str] = field(
        default_factory=lambda: [
            "add_document",
            "view_paperlesstask",
            "view_correspondent",
            "view_tag",
            "view_documenttype",
            "view_storagepath",
            "view_customfield",
            "add_tag",
            "add_correspondent",
            "view_document",
        ]
    )
    superuser: bool = False
    down: bool = False
    #: Paperless goes down after this many uploads (criterion 10).
    fail_after: int | None = None
    reject_token: bool = False
    #: Number of task polls answering "started" before the outcome.
    task_delay: int = 0
    duplicate_policy: bool = False  # CONSUMER_DELETE_DUPLICATES
    unsupported_mime: tuple[str, ...] = ("text/html",)
    tags: dict[int, str] = field(default_factory=lambda: {1: "Invoices"})
    correspondents: dict[int, str] = field(default_factory=lambda: {1: "Telecom"})
    document_types: dict[int, str] = field(default_factory=lambda: {1: "Invoice", 2: "Payslip"})
    storage_paths: dict[int, str] = field(default_factory=dict)
    custom_fields: dict[int, tuple[str, str]] = field(
        default_factory=lambda: {
            1: ("Amount", "monetary"),
            2: ("Due", "date"),
            3: ("Source", "string"),
        }
    )
    uploads: list[Upload] = field(default_factory=list)
    documents: dict[int, dict[str, Any]] = field(default_factory=dict)
    tasks: dict[str, dict[str, Any]] = field(default_factory=dict)
    polls: dict[str, int] = field(default_factory=dict)
    created_objects: list[tuple[str, dict[str, Any]]] = field(default_factory=list)

    # ------------------------------------------------------------------ helpers

    def _guard(self, request: httpx.Request) -> httpx.Response | None:
        if self.down:
            raise httpx.ConnectError("connection refused", request=request)
        if request.headers.get("Authorization") != f"Token {TOKEN}" or self.reject_token:
            return httpx.Response(401, json={"detail": "Invalid token."})
        assert request.headers["Accept"] == "application/json; version=10"
        return None

    @staticmethod
    def _page(items: list[dict[str, Any]], request: httpx.Request) -> httpx.Response:
        page = int(request.url.params.get("page", "1"))
        size = int(request.url.params.get("page_size", "25"))
        chunk = items[(page - 1) * size : page * size]
        more = page * size < len(items)
        return httpx.Response(
            200,
            json={
                "count": len(items),
                "next": f"{BASE}/next?page={page + 1}" if more else None,
                "results": chunk,
            },
        )

    def _store(self, kind: str) -> dict[int, Any]:
        return {
            "tags": self.tags,
            "correspondents": self.correspondents,
            "document_types": self.document_types,
            "storage_paths": self.storage_paths,
        }[kind]

    # ------------------------------------------------------------------ handlers

    def _can(self, permission: str) -> bool:
        return self.superuser or permission in self.permissions

    def ui_settings(self, request: httpx.Request) -> httpx.Response:
        if (resp := self._guard(request)) is not None:
            return resp
        if not self._can("view_uisettings"):  # as in Paperless: needs its own permission
            return httpx.Response(403, json={"detail": "forbidden"}, headers={"X-Version": "3.5.1"})
        return httpx.Response(
            200,
            json={
                "user": {
                    "id": 3,
                    "username": "paperwoob",
                    "is_staff": self.superuser,
                    "is_superuser": self.superuser,
                },
                "settings": {"version": "3.5.1"},
                "permissions": self.permissions,
            },
        )

    def list_objects(self, request: httpx.Request, kind: str) -> httpx.Response:
        if (resp := self._guard(request)) is not None:
            return resp
        model = {
            "document_types": "documenttype",
            "storage_paths": "storagepath",
            "custom_fields": "customfield",
        }
        if not self._can(f"view_{model.get(kind, kind[:-1])}"):
            return httpx.Response(403, json={"detail": "forbidden"})
        if kind == "custom_fields":
            items = [
                {"id": i, "name": n, "data_type": t}
                for i, (n, t) in sorted(self.custom_fields.items())
            ]
        else:
            items = [{"id": i, "name": n} for i, n in sorted(self._store(kind).items())]
        return self._page(items, request)

    def create_object(self, request: httpx.Request, kind: str) -> httpx.Response:
        if (resp := self._guard(request)) is not None:
            return resp
        if not self._can(f"add_{kind[:-1]}"):
            return httpx.Response(403, json={"detail": "forbidden"})
        body = json.loads(request.content)
        if not body.get("name"):
            return httpx.Response(400, json={"name": ["This field is required."]})
        store = self._store(kind)
        new_id = max(store, default=0) + 1
        store[new_id] = body["name"]
        self.created_objects.append((kind, body))
        return httpx.Response(201, json={"id": new_id, "name": body["name"]})

    def documents_list(self, request: httpx.Request) -> httpx.Response:
        if (resp := self._guard(request)) is not None:
            return resp
        if not self._can("view_document"):
            return httpx.Response(403, json={"detail": "forbidden"})
        checksum = request.url.params.get("checksum__iexact")
        items = [{"id": i} for i, d in self.documents.items() if d["checksum"] == checksum]
        return self._page(items, request)

    def post_document(self, request: httpx.Request) -> httpx.Response:
        if (resp := self._guard(request)) is not None:
            return resp
        if not self._can("add_document"):
            return httpx.Response(403, text="Insufficient permissions")
        if self.fail_after is not None and len(self.uploads) >= self.fail_after:
            self.down = True
            raise httpx.ConnectError("connection reset", request=request)
        header = f"Content-Type: {request.headers['content-type']}\r\n\r\n".encode()
        message = email.parser.BytesParser(policy=email.policy.HTTP).parsebytes(
            header + request.content
        )
        fields: dict[str, list[str]] = {}
        filename, content, mime = "", b"", ""
        for part in message.iter_parts():
            name = part.get_param("name", header="content-disposition")
            if name == "document":
                filename = part.get_filename()
                content = part.get_payload(decode=True)
                mime = part.get_content_type()
            else:
                fields.setdefault(name, []).append(part.get_payload(decode=True).decode())
        if not filename:
            return httpx.Response(400, json={"document": ["No file was submitted."]})
        if mime in self.unsupported_mime:
            return httpx.Response(400, json={"document": [f"File type {mime} not supported"]})
        task_id = str(uuid.uuid4())
        self.uploads.append(Upload(fields, filename, content, task_id))
        checksum = hashlib.sha256(content).hexdigest()
        duplicate = next((i for i, d in self.documents.items() if d["checksum"] == checksum), None)
        if duplicate is not None and self.duplicate_policy:
            outcome = {
                "status": "failure",
                "result_data": {"duplicate_of": duplicate, "duplicate_in_trash": False},
            }
        else:
            doc_id = max(self.documents, default=100) + 1
            self.documents[doc_id] = {"checksum": checksum, "fields": fields, "filename": filename}
            outcome = {"status": "success", "result_data": {"document_id": doc_id}}
        self.tasks[task_id] = outcome
        return httpx.Response(200, json=task_id)

    def users_list(self, request: httpx.Request) -> httpx.Response:
        if (resp := self._guard(request)) is not None:
            return resp
        if not self._can("view_user"):
            return httpx.Response(403, json={"detail": "forbidden"})
        return self._page([{"id": 1, "username": "admin"}], request)

    def tasks_list(self, request: httpx.Request) -> httpx.Response:
        if (resp := self._guard(request)) is not None:
            return resp
        if not self._can("view_paperlesstask"):
            return httpx.Response(403, json={"detail": "forbidden"})
        task_id = request.url.params.get("task_id")
        outcome = self.tasks.get(task_id or "")
        if outcome is None:
            return self._page([], request)
        polls = self.polls.get(task_id, 0)
        self.polls[task_id] = polls + 1
        status = "started" if polls < self.task_delay else outcome["status"]
        result = outcome["result_data"] if status != "started" else None
        related = [v for v in (result or {}).values() if isinstance(v, int)]
        task = {
            "task_id": task_id,
            "status": status,
            "result_data": result,
            "related_document_ids": related,
        }
        return self._page([task], request)

    # ------------------------------------------------------------------ wiring

    def install(self, router: respx.MockRouter) -> None:
        router.get(f"{BASE}/api/ui_settings/").mock(side_effect=self.ui_settings)
        for kind in ("tags", "correspondents", "document_types", "storage_paths", "custom_fields"):
            router.get(f"{BASE}/api/{kind}/").mock(
                side_effect=lambda r, k=kind: self.list_objects(r, k)
            )
        for kind in ("tags", "correspondents"):
            router.post(f"{BASE}/api/{kind}/").mock(
                side_effect=lambda r, k=kind: self.create_object(r, k)
            )
        router.get(f"{BASE}/api/documents/").mock(side_effect=self.documents_list)
        router.post(f"{BASE}/api/documents/post_document/").mock(side_effect=self.post_document)
        router.get(f"{BASE}/api/tasks/").mock(side_effect=self.tasks_list)
        router.get(f"{BASE}/api/users/").mock(side_effect=self.users_list)
