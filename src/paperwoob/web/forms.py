"""Bounded ``application/x-www-form-urlencoded`` parsing.

The interface only posts small URL-encoded forms, so the multipart parser
(``python-multipart``) is not needed: one dependency less, and hard limits on
the body size and the number of fields.
"""

from __future__ import annotations

from typing import Final
from urllib.parse import parse_qsl

from starlette.requests import Request

MAX_BODY: Final = 64 * 1024
MAX_FIELDS: Final = 300
MAX_VALUE: Final = 8 * 1024


class FormError(ValueError):
    pass


class FormData:
    """Multi-valued form fields (checkbox groups send several values)."""

    def __init__(self, pairs: list[tuple[str, str]]) -> None:
        self._pairs = pairs

    def get(self, name: str, default: str = "") -> str:
        for key, value in self._pairs:
            if key == name:
                return value
        return default

    def getlist(self, name: str) -> list[str]:
        return [value for key, value in self._pairs if key == name]

    def has(self, name: str) -> bool:
        return any(key == name for key, _ in self._pairs)

    def keys(self) -> list[str]:
        return list(dict.fromkeys(key for key, _ in self._pairs))

    def bool(self, name: str) -> bool:
        return self.get(name) in {"on", "true", "1", "yes"}


async def read_form(request: Request) -> FormData:
    """Parse (once) and return the request's form; raises FormError when invalid."""
    cached = getattr(request.state, "form", None)
    if isinstance(cached, FormData):
        return cached
    content_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
    declared = request.headers.get("content-length")
    if not content_type and declared in {None, "0"}:
        form = FormData([])
        request.state.form = form
        return form
    if content_type != "application/x-www-form-urlencoded":
        raise FormError("unsupported content type")
    if declared is not None and (not declared.isdigit() or int(declared) > MAX_BODY):
        raise FormError("form too large")
    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_BODY:
            raise FormError("form too large")
    try:
        text = body.decode("utf-8")
        pairs = parse_qsl(
            text,
            keep_blank_values=True,
            strict_parsing=False,
            max_num_fields=MAX_FIELDS,
            separator="&",
        )
    except (UnicodeDecodeError, ValueError) as exc:
        raise FormError("malformed form") from exc
    if any(len(value) > MAX_VALUE for _, value in pairs):
        raise FormError("form value too large")
    form = FormData(pairs)
    request.state.form = form
    return form
