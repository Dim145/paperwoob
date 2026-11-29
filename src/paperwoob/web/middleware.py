"""Pure ASGI middlewares applied to every response (ES-26, ES-27)."""

from __future__ import annotations

from typing import Final

from starlette.types import ASGIApp, Message, Receive, Scope, Send

#: ES-26. No inline script or style is ever allowed.
CONTENT_SECURITY_POLICY: Final = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'; "
    "object-src 'none'"
)

#: Every powerful feature is disabled.
PERMISSIONS_POLICY: Final = (
    "accelerometer=(), autoplay=(), camera=(), display-capture=(), encrypted-media=(), "
    "fullscreen=(), geolocation=(), gyroscope=(), hid=(), idle-detection=(), "
    "magnetometer=(), microphone=(), midi=(), payment=(), picture-in-picture=(), "
    "publickey-credentials-get=(), screen-wake-lock=(), serial=(), usb=(), "
    "web-share=(), xr-spatial-tracking=()"
)

_BASE_HEADERS: Final[tuple[tuple[bytes, bytes], ...]] = (
    (b"content-security-policy", CONTENT_SECURITY_POLICY.encode()),
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"no-referrer"),
    (b"permissions-policy", PERMISSIONS_POLICY.encode()),
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"cross-origin-resource-policy", b"same-origin"),
    (b"x-frame-options", b"DENY"),
)
_HSTS: Final = (b"strict-transport-security", b"max-age=63072000; includeSubDomains")
_NO_STORE: Final = (b"cache-control", b"no-store")


class SecurityHeadersMiddleware:
    """Adds the security headers of ES-26 to every HTTP response.

    HSTS is only sent when the request reached paperwoob over HTTPS (either
    directly or through a trusted proxy, see ES-27). Responses default to
    ``Cache-Control: no-store`` unless the application set its own policy
    (static assets will).
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        is_https = scope.get("scheme") == "https"

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers: list[tuple[bytes, bytes]] = list(message.get("headers", []))
                present = {name.lower() for name, _ in headers}
                for name, value in _BASE_HEADERS:
                    if name not in present:
                        headers.append((name, value))
                if b"cache-control" not in present:
                    headers.append(_NO_STORE)
                if is_https:
                    headers.append(_HSTS)
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, send_with_headers)


class HostCheckMiddleware:
    """Rejects requests whose ``Host`` header is not allowed (ES-27, DNS rebinding).

    Entries are host names without port; ``*.example.org`` matches any
    sub-domain (but not ``example.org`` itself).
    """

    #: ``/healthz`` reveals nothing (EF-80) and is probed by the container's own
    #: HEALTHCHECK with ``Host: localhost``, which an operator may legitimately
    #: leave out of PAPERWOOB_ALLOWED_HOSTS. It is the only exempted path.
    EXEMPT_PATHS: Final = frozenset({"/healthz"})

    def __init__(self, app: ASGIApp, allowed_hosts: tuple[str, ...]) -> None:
        self.app = app
        self.exact = frozenset(h for h in allowed_hosts if not h.startswith("*."))
        self.suffixes = tuple(h[1:] for h in allowed_hosts if h.startswith("*."))

    @staticmethod
    def _strip_port(host: str) -> str | None:
        """Return the host without its port, or None if the header is malformed."""
        if host.startswith("["):  # [IPv6] or [IPv6]:port
            end = host.find("]")
            if end == -1:
                return None
            rest = host[end + 1 :]
            if rest and not (rest.startswith(":") and (rest[1:] == "" or rest[1:].isdigit())):
                return None
            return host[: end + 1]
        name, sep, port = host.partition(":")
        if sep and port and not port.isdigit():  # RFC 3986: port = *DIGIT
            return None
        return name

    def is_allowed(self, host_header: str) -> bool:
        host = self._strip_port(host_header.strip().lower())
        if not host:
            return False
        return host in self.exact or any(host.endswith(s) for s in self.suffixes)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in {"http", "websocket"}:
            await self.app(scope, receive, send)
            return
        if (
            scope["type"] == "http"
            and scope.get("method") in {"GET", "HEAD"}
            and scope.get("path") in self.EXEMPT_PATHS
        ):
            await self.app(scope, receive, send)
            return
        host = ""
        for name, value in scope.get("headers", []):
            if name == b"host":
                host = value.decode("latin-1")
                break
        if self.is_allowed(host):
            await self.app(scope, receive, send)
            return
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return
        # The rejected host is deliberately not echoed back.
        body = b"Invalid Host header. Add this host to PAPERWOOB_ALLOWED_HOSTS.\n"
        await send(
            {
                "type": "http.response.start",
                "status": 400,
                "headers": [
                    (b"content-type", b"text/plain; charset=utf-8"),
                    (b"content-length", str(len(body)).encode()),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})
