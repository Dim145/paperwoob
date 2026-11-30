#!/usr/bin/env python3
"""Create the administrator of a fresh paperwoob through its setup wizard and
print the resulting session cookie (``name=value``), for the authenticated
part of the ZAP baseline scan. Standard library only.

Usage: zap_session.py BASE_URL HOST INSTALL_TOKEN
The password is generated here and never printed.
"""

from __future__ import annotations

import http.cookiejar
import re
import secrets
import sys
import urllib.parse
import urllib.request

CSRF = re.compile(r'name="csrf_token" value="([^"]+)"')


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


def main() -> int:
    base, host, token = sys.argv[1:4]
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), NoRedirect())
    origin = f"http://{host}"

    def call(path: str, data: dict[str, str] | None = None) -> str:
        headers = {"Host": host}
        body = None
        if data is not None:
            headers["Origin"] = origin
            body = urllib.parse.urlencode(data).encode()
        request = urllib.request.Request(base + path, data=body, headers=headers)  # noqa: S310
        try:
            with opener.open(request, timeout=30) as response:  # nosec B310 - local container
                return response.read().decode()
        except urllib.error.HTTPError as exc:
            if exc.code in (302, 303):
                return ""
            raise

    def csrf(page: str) -> str:
        match = CSRF.search(page)
        if match is None:
            raise SystemExit("no CSRF token on the page")
        return match[1]

    page = call("/setup")
    call("/setup", {"csrf_token": csrf(page), "token": token})
    page = call("/setup/admin")
    password = "Zap " + secrets.token_urlsafe(18)
    call(
        "/setup/admin",
        {"csrf_token": csrf(page), "username": "admin", "password": password, "confirm": password},
    )
    call("/setup/done")
    cookies = [c for c in jar if "session" in c.name]
    if not cookies:
        raise SystemExit("no session cookie")
    print(f"{cookies[0].name}={cookies[0].value}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
