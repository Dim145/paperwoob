"""Diagnostic archives (spec 4.7, WM-60).

A diagnostic run logs in like a simulation, with woob's DEBUG logs and an
HTTP capture (HAR) of the website exchanges, so that a module problem can be
reported. The archive is built in memory and never written under ``/data``;
the interface hands it out once, after a re-authentication.

The capture is cleaned before it leaves the worker's private directory:

* known secrets (account parameters, typed secrets, session values) are
  masked, including their URL- and JSON-encoded forms;
* cookies, ``Authorization``-like headers and every parameter, header or JSON
  key that looks like a password, token or code are masked;
* binary bodies (PDF, images…) are removed; text bodies are kept, because
  they are what a module developer needs, so **the archive still contains
  personal data shown by the website** (names, addresses, contract numbers).
"""

from __future__ import annotations

import base64
import io
import json
import re
import threading
import time
import zipfile
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any, Final
from urllib.parse import quote, quote_plus, urlsplit, urlunsplit

from paperwoob import __version__
from paperwoob.logging_setup import MASK, redact

#: Largest archive kept in memory.
MAX_ARCHIVE_BYTES: Final = 48 * 1024 * 1024
_MAX_HAR_BYTES: Final = 64 * 1024 * 1024
_MAX_LOG_LINES: Final = 50_000

_SENSITIVE_NAME: Final = re.compile(
    r"(?i)(pass|pwd|secret|token|auth|session|sess_?id|cookie|otp|pin|cvv|csrf|xsrf|"
    r"code|key|signature|credential|nonce|assertion|ticket)"
)
_SENSITIVE_HEADERS: Final = frozenset(
    {"cookie", "set-cookie", "authorization", "proxy-authorization", "x-api-key"}
)
_TEXT_TYPES: Final = ("text/", "json", "xml", "javascript", "x-www-form-urlencoded")

README: Final = """\
paperwoob diagnostic archive
============================

What it contains
  summary.json   versions, module, result of the run, sandbox report
  run.log        the run log
  worker.log     the woob DEBUG log of the worker
  har/           the website exchanges (HTTP Archive), readable with the
                 network panel of a browser or a HAR viewer

What was removed
  Known secrets (account parameters, typed secrets, session values),
  cookies, Authorization headers, and every value whose name looks like a
  password, token or code were replaced with "{mask}". Binary bodies
  (PDF, images) were removed.

What remains
  The text of the pages and API answers of the website: they contain
  personal data (names, addresses, contract or customer numbers, amounts).
  Read the archive before sharing it, and share it only with people you
  trust, for example the maintainer of the woob module.

This archive could be downloaded once. paperwoob keeps no copy.
"""


def secret_variants(values: Iterable[str]) -> list[str]:
    """Secrets as they may appear in captured traffic, longest first."""
    variants: set[str] = set()
    for value in values:
        if not value or len(value) < 4:
            continue
        variants.update(
            {
                value,
                quote(value, safe=""),
                quote_plus(value),
                json.dumps(value)[1:-1],
            }
        )
    return sorted(variants, key=len, reverse=True)


def _clean(text: str, secrets: list[str]) -> str:
    for secret in secrets:
        text = text.replace(secret, MASK)
    return redact(text)


def _clean_url(url: str, secrets: list[str]) -> str:
    parts = urlsplit(url)
    if not parts.query:
        return _clean(url, secrets)
    query = "&".join(
        f"{name}={MASK}" if _SENSITIVE_NAME.search(name) else pair
        for pair in parts.query.split("&")
        for name in [pair.split("=", 1)[0]]
    )
    return _clean(urlunsplit(parts._replace(query=query)), secrets)


def _mask_json(value: Any, secrets: list[str]) -> Any:
    if isinstance(value, dict):
        return {
            key: MASK
            if isinstance(key, str)
            and _SENSITIVE_NAME.search(key)
            and not isinstance(v, dict | list)
            else _mask_json(v, secrets)
            for key, v in value.items()
        }
    if isinstance(value, list):
        return [_mask_json(item, secrets) for item in value]
    if isinstance(value, str):
        return _clean(value, secrets)
    return value


def _clean_text_body(text: str, mime: str, secrets: list[str]) -> str:
    if "json" in mime:
        try:
            return json.dumps(_mask_json(json.loads(text), secrets), ensure_ascii=False)
        except ValueError:
            pass
    if "x-www-form-urlencoded" in mime:
        return "&".join(
            f"{name}={MASK}" if _SENSITIVE_NAME.search(name) else _clean(pair, secrets)
            for pair in text.split("&")
            for name in [pair.split("=", 1)[0]]
        )
    return _clean(text, secrets)


def _clean_pairs(pairs: Any, secrets: list[str], *, all_sensitive: bool = False) -> list[Any]:
    cleaned: list[Any] = []
    for pair in pairs if isinstance(pairs, list) else []:
        if not isinstance(pair, dict):
            continue
        name = str(pair.get("name", ""))
        sensitive = (
            all_sensitive or name.lower() in _SENSITIVE_HEADERS or _SENSITIVE_NAME.search(name)
        )
        value = MASK if sensitive else _clean(str(pair.get("value", "")), secrets)
        cleaned.append({**pair, "value": value})
    return cleaned


def _is_text(mime: str) -> bool:
    return any(marker in mime.lower() for marker in _TEXT_TYPES)


def _clean_content(content: Any, secrets: list[str]) -> dict[str, Any]:
    if not isinstance(content, dict):
        return {}
    mime = str(content.get("mimeType", ""))
    result = {key: value for key, value in content.items() if key not in {"text", "encoding"}}
    text = content.get("text")
    if not isinstance(text, str):
        return result
    if not _is_text(mime):
        result["comment"] = "binary content removed by paperwoob"
        return result
    if content.get("encoding") == "base64":
        try:
            text = base64.b64decode(text, validate=False).decode("utf-8", errors="replace")
        except ValueError:
            result["comment"] = "undecodable content removed by paperwoob"
            return result
    result["text"] = _clean_text_body(text, mime, secrets)
    return result


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def clean_har(data: bytes, secrets: Iterable[str]) -> bytes:
    """A HAR file with secrets masked and binary bodies removed."""
    variants = secret_variants(secrets)
    if len(data) > _MAX_HAR_BYTES:
        return json.dumps({"comment": "capture too large, removed by paperwoob"}).encode()
    try:
        har = json.loads(data.decode("utf-8", errors="replace"))
    except ValueError:
        return json.dumps({"comment": "unreadable capture, removed by paperwoob"}).encode()
    entries = har.get("log", {}).get("entries", []) if isinstance(har, dict) else []
    cleaned_entries = []
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict):
            continue
        request = _as_dict(entry.get("request"))
        response = _as_dict(entry.get("response"))
        new_request = {
            **request,
            "url": _clean_url(str(request.get("url", "")), variants),
            "headers": _clean_pairs(request.get("headers"), variants),
            "queryString": _clean_pairs(request.get("queryString"), variants),
            "cookies": _clean_pairs(request.get("cookies"), variants, all_sensitive=True),
        }
        post = request.get("postData")
        if isinstance(post, dict):
            mime = str(post.get("mimeType", ""))
            text = post.get("text")
            new_request["postData"] = {
                **post,
                "params": _clean_pairs(post.get("params"), variants),
                "text": _clean_text_body(text, mime, variants) if isinstance(text, str) else "",
            }
        new_response = {
            **response,
            "headers": _clean_pairs(response.get("headers"), variants),
            "cookies": _clean_pairs(response.get("cookies"), variants, all_sensitive=True),
            "content": _clean_content(response.get("content"), variants),
            "redirectURL": _clean_url(str(response.get("redirectURL", "")), variants),
        }
        cleaned_entries.append({**entry, "request": new_request, "response": new_response})
    log = har.get("log", {}) if isinstance(har, dict) else {}
    result = {"log": {**(log if isinstance(log, dict) else {}), "entries": cleaned_entries}}
    return json.dumps(result, ensure_ascii=False, indent=1).encode()


def build_archive(
    *,
    summary: dict[str, Any],
    run_log: str,
    worker_log: list[str],
    files: dict[str, bytes],
    secrets: Iterable[str],
) -> bytes:
    """The ZIP handed to the administrator. Every text is cleaned first."""
    variants = secret_variants(secrets)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("README.txt", README.format(mask=MASK))
        archive.writestr(
            "summary.json",
            json.dumps(
                {
                    "paperwoob": __version__,
                    "created_at": datetime.now(UTC).isoformat(timespec="seconds"),
                    **summary,
                },
                indent=2,
                ensure_ascii=False,
                default=str,
            ),
        )
        archive.writestr("run.log", _clean(run_log, variants))
        archive.writestr(
            "worker.log",
            "\n".join(_clean(line, variants) for line in worker_log[-_MAX_LOG_LINES:]),
        )
        for index, (name, data) in enumerate(sorted(files.items())):
            if name.endswith(".har"):
                archive.writestr(f"har/{index:02d}-{_safe(name)}", clean_har(data, variants))
    data = buffer.getvalue()
    if len(data) > MAX_ARCHIVE_BYTES:
        raise ValueError("the diagnostic archive is too large")
    return data


def _safe(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", name)[-100:] or "capture.har"


class DiagnosticStore:
    """Archives waiting for their single download, in memory only.

    One archive per account, kept 15 minutes at most; at most a few archives
    at a time (each is bounded by :data:`MAX_ARCHIVE_BYTES`).
    """

    def __init__(self, ttl: float = 900.0, max_items: int = 2) -> None:
        self.ttl = ttl
        self.max_items = max_items
        self._lock = threading.Lock()
        self._items: dict[str, tuple[float, datetime, bytes]] = {}

    def _purge(self) -> None:
        now = time.monotonic()
        for key in [k for k, (expires, _, _) in self._items.items() if expires <= now]:
            del self._items[key]

    def put(self, account: str, archive: bytes) -> None:
        with self._lock:
            self._purge()
            self._items.pop(account, None)
            while len(self._items) >= self.max_items:
                oldest = min(self._items, key=lambda k: self._items[k][0])
                del self._items[oldest]
            expires_at = datetime.now(UTC) + timedelta(seconds=self.ttl)
            self._items[account] = (time.monotonic() + self.ttl, expires_at, archive)

    def ready(self, account: str) -> datetime | None:
        """Expiry of the archive waiting for ``account``, if any."""
        with self._lock:
            self._purge()
            item = self._items.get(account)
            return item[1] if item else None

    def take(self, account: str) -> bytes | None:
        """The archive, removed at the same time (single download)."""
        with self._lock:
            self._purge()
            item = self._items.pop(account, None)
            return item[2] if item else None

    def discard(self, account: str) -> None:
        with self._lock:
            self._items.pop(account, None)
