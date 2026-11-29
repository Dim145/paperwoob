"""Request-level protections: CSRF (ES-25), origin checks, cookies, redirects.

CSRF tokens are an HMAC of the session token (or, before login, of a random
pre-session cookie) with a key derived from the master key: they are tied to
one browser session, never stored, and useless without the HttpOnly cookie.
Every state-changing request must carry one, in the ``csrf_token`` form
field or the ``X-CSRF-Token`` header (HTMX), and come from our own origin.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from typing import Final
from urllib.parse import urlsplit

from starlette.requests import Request
from starlette.responses import Response

from paperwoob.vault import Vault
from paperwoob.web.middleware import PEER_KEY

SAFE_METHODS: Final = frozenset({"GET", "HEAD", "OPTIONS"})
CSRF_FIELD: Final = "csrf_token"
CSRF_HEADER: Final = "x-csrf-token"
_DEFAULT_PORTS: Final = {"http": "80", "https": "443"}
_PRE_SESSION_MAX_AGE: Final = 3600


def is_https(request: Request) -> bool:
    return request.url.scheme == "https"


def cookie_name(request: Request, base: str) -> str:
    """``__Host-`` prefixed names over HTTPS (bound to this exact host)."""
    return f"__Host-{base}" if is_https(request) else base


def set_cookie(
    request: Request, response: Response, base: str, value: str, *, max_age: int | None
) -> None:
    response.set_cookie(
        cookie_name(request, base),
        value,
        max_age=max_age,
        path="/",
        secure=is_https(request),
        httponly=True,
        samesite="strict",
    )


def delete_cookie(request: Request, response: Response, base: str) -> None:
    response.delete_cookie(
        cookie_name(request, base),
        path="/",
        secure=is_https(request),
        httponly=True,
        samesite="strict",
    )


SESSION_COOKIE: Final = "paperwoob_session"
PRE_SESSION_COOKIE: Final = "paperwoob_pre"


def new_pre_session() -> str:
    return secrets.token_urlsafe(32)


def pre_session_max_age() -> int:
    return _PRE_SESSION_MAX_AGE


def csrf_token(vault: Vault, binding: str) -> str:
    mac = hmac.new(vault.derive_key("csrf"), binding.encode(), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(mac).decode().rstrip("=")


def csrf_valid(vault: Vault, binding: str | None, candidate: str | None) -> bool:
    if not binding or not candidate or len(candidate) > 128:
        return False
    return hmac.compare_digest(csrf_token(vault, binding), candidate)


def _origin_of(url: str) -> str | None:
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme not in _DEFAULT_PORTS or not parts.hostname:
        return None
    host = parts.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    port = str(parts.port) if parts.port else _DEFAULT_PORTS[parts.scheme]
    return f"{parts.scheme}://{host}:{port}"


def expected_origin(request: Request) -> str | None:
    host = request.headers.get("host", "")
    return _origin_of(f"{request.url.scheme}://{host}/")


def same_origin(request: Request) -> bool:
    """The request was sent by one of our own pages (ES-25).

    Our pages use ``Referrer-Policy: no-referrer`` (ES-26), so browsers send
    ``Origin: null`` and no ``Referer`` with their form posts. The
    ``Sec-Fetch-Site`` header, which a page cannot forge, then tells where the
    request comes from. A real ``Origin`` or ``Referer`` must always match.
    """
    fetch_site = request.headers.get("sec-fetch-site")
    if fetch_site is not None and fetch_site != "same-origin":
        return False
    expected = expected_origin(request)
    if expected is None:
        return False
    origin = request.headers.get("origin")
    if origin is not None and origin != "null":
        return _origin_of(origin) == expected
    referer = request.headers.get("referer")
    if referer:
        return _origin_of(referer) == expected
    return fetch_site == "same-origin"


def client_ip(request: Request) -> str | None:
    """The client address (the forwarded one only through a trusted proxy)."""
    return request.client.host[:45] if request.client else None


def peer_ip(request: Request) -> str | None:
    peer = request.scope.get(PEER_KEY)
    return str(peer)[:45] if peer else None


def safe_next(value: str | None, default: str = "/") -> str:
    """Only local absolute paths: no scheme, no host, no protocol-relative URL."""
    if not value or len(value) > 2000 or not value.startswith("/"):
        return default
    if value.startswith(("//", "/\\")) or any(ch in value for ch in "\r\n\t\\"):
        return default
    parts = urlsplit(value)
    if parts.scheme or parts.netloc:
        return default
    return value
