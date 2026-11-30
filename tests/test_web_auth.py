"""J3: setup wizard, login, sessions, CSRF, rate limiting, re-authentication."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from conftest import TotpClock
from paperwoob.auth import sessions
from paperwoob.config import Settings, load_settings
from paperwoob.db.models import AuditLog, User, WebSession
from paperwoob.web.app import create_app
from web_helpers import Browser, strong_password

ADMIN = "admin"


@pytest.fixture
def browser(settings: Settings, engine: Engine, totp_clock: TotpClock) -> Browser:
    browser = Browser(create_app(settings, engine))
    browser.totp_code = totp_clock.code
    return browser


@pytest.fixture
def password() -> str:
    return strong_password()


def events(engine: Engine) -> list[str]:
    with Session(engine) as db:
        return [e.event for e in db.scalars(select(AuditLog).order_by(AuditLog.id))]


# ---------------------------------------------------------- setup (EF-01, EF-02)


def test_everything_redirects_to_setup_before_the_admin_exists(browser: Browser) -> None:
    for path in ("/", "/accounts", "/settings", "/security", "/login"):
        response = browser.get(path)
        assert response.status_code == 303
        assert response.headers["location"].startswith("/setup")


def test_setup_requires_the_installation_token(browser: Browser, engine: Engine) -> None:
    page = browser.get("/setup")
    assert page.status_code == 200
    assert "installation token" in page.text
    # Without the token, the administrator form is not reachable.
    assert browser.get("/setup/admin").headers["location"] == "/setup"
    response = browser.post("/setup", {"token": "AAAA-BBBB-CCCC-DDDD"})
    assert response.status_code == 401
    assert "setup.token_rejected" in events(engine)


def test_installation_token_is_single_use(
    browser: Browser, settings: Settings, engine: Engine
) -> None:
    browser.get("/setup")
    token = browser.install_token()
    assert browser.post("/setup", {"token": token}).status_code == 303
    other = Browser(browser.app)
    other.get("/setup")
    # A new token was generated for the other browser; the first one is used up.
    assert other.post("/setup", {"token": token}).status_code == 401


def test_installation_token_attempts_are_rate_limited(browser: Browser) -> None:
    browser.get("/setup")
    for _ in range(5):
        assert browser.post("/setup", {"token": "WRONG"}).status_code == 401
    browser.post("/setup", {"token": "WRONG"})
    response = browser.post("/setup", {"token": browser.install_token()})
    assert response.status_code == 429


def test_weak_passwords_are_refused(browser: Browser) -> None:
    browser.get("/setup")
    browser.post("/setup", {"token": browser.install_token()})
    browser.get("/setup/admin")
    # Deliberately weak examples: too short, common, keyboard walk, repetitive,
    # containing the user name.
    keyboard = "qwertyuiop" + "123"
    weak_examples = ("short", "password1234", keyboard, "a" * 16, ADMIN + "-and-more-2026")
    for weak in weak_examples:
        response = browser.post(
            "/setup/admin", {"username": ADMIN, "password": weak, "confirm": weak}
        )
        assert response.status_code == 400, weak
    good = strong_password()
    response = browser.post(
        "/setup/admin", {"username": ADMIN, "password": good, "confirm": good + "x"}
    )
    assert response.status_code == 400
    assert "different" in response.text


def test_full_setup_flow(browser: Browser, engine: Engine, password: str) -> None:
    browser.setup_admin(ADMIN, password)
    cookie = browser.client.cookies.get("paperwoob_session")
    assert cookie and len(cookie) >= 43
    secret, codes = browser.enable_totp()
    with Session(engine) as db:
        user = db.scalar(select(User))
        assert user is not None
        assert user.totp_enabled
        assert user.password_hash and user.password_hash.startswith("$argon2id$")
        assert user.totp_secret_enc and secret.encode() not in user.totp_secret_enc
        assert user.recovery_codes_hash and all(len(h) == 64 for h in user.recovery_codes_hash)
        assert codes[0] not in str(user.recovery_codes_hash)
    page = browser.get("/setup/paperless")
    assert page.status_code == 200
    assert browser.get("/setup/done").status_code == 200
    assert browser.get("/").status_code == 200
    # The wizard is closed once done.
    assert browser.get("/setup/totp").status_code == 303
    assert {"setup.token_accepted", "auth.admin_created", "auth.totp_enabled"} <= set(
        events(engine)
    )


def test_session_cookie_attributes(browser: Browser, password: str) -> None:
    browser.get("/setup")
    browser.post("/setup", {"token": browser.install_token()})
    browser.get("/setup/admin")
    response = browser.post(
        "/setup/admin", {"username": ADMIN, "password": password, "confirm": password}
    )
    cookies = [v for k, v in response.headers.multi_items() if k == "set-cookie"]
    session = next(c for c in cookies if c.startswith("paperwoob_session="))
    assert "HttpOnly" in session
    assert "SameSite=Strict" in session
    assert "Path=/" in session


def test_secure_host_prefixed_cookies_over_https(
    settings: Settings, engine: Engine, password: str
) -> None:
    browser = Browser(create_app(settings, engine), base_url="https://localhost")
    browser.get("/setup")
    browser.post("/setup", {"token": browser.install_token()})
    browser.get("/setup/admin")
    response = browser.post(
        "/setup/admin", {"username": ADMIN, "password": password, "confirm": password}
    )
    cookies = [v for k, v in response.headers.multi_items() if k == "set-cookie"]
    session = next(c for c in cookies if c.startswith("__Host-paperwoob_session="))
    assert "Secure" in session


# ---------------------------------------------------------- login (ES-20, ES-22, ES-23)


@pytest.fixture
def admin(browser: Browser, password: str) -> tuple[Browser, str, str]:
    browser.setup_admin(ADMIN, password)
    secret, _codes = browser.enable_totp()
    browser.get("/setup/done")
    browser.logout()
    return browser, password, secret


def test_login_with_totp(admin: tuple[Browser, str, str], engine: Engine) -> None:
    browser, password, secret = admin
    assert browser.get("/").headers["location"].startswith("/login")
    browser.get("/login")
    response = browser.post("/login", {"username": ADMIN, "password": password})
    # Not logged in yet: the second factor is pending.
    assert response.headers["location"] == "/login/totp"
    assert browser.get("/").headers["location"].startswith("/login")
    browser.get("/login/totp")
    wrong = browser.post("/login/totp", {"code": "000000"})
    assert wrong.status_code == 401
    ok = browser.post("/login/totp", {"code": browser.totp_code(secret)})
    assert ok.headers["location"] == "/"
    assert browser.get("/").status_code == 200
    assert "auth.login" in events(engine)


def test_totp_code_cannot_be_replayed(admin: tuple[Browser, str, str]) -> None:
    browser, password, secret = admin
    code = browser.totp_code(secret)
    browser.get("/login")
    browser.post("/login", {"username": ADMIN, "password": password})
    browser.get("/login/totp")
    assert browser.post("/login/totp", {"code": code}).status_code == 303
    browser.logout()
    browser.get("/login")
    browser.post("/login", {"username": ADMIN, "password": password})
    browser.get("/login/totp")
    assert browser.post("/login/totp", {"code": code}).status_code == 401


def test_recovery_code_works_once(admin: tuple[Browser, str, str], engine: Engine) -> None:
    browser, password, _secret = admin
    # Regenerate known codes directly through the service to read them.
    from paperwoob.auth import users

    with Session(engine) as db:
        user = db.scalar(select(User))
        assert user is not None
        codes = users.regenerate_recovery_codes(user)
        db.commit()
    for expected in (303, 401):
        browser.logout()
        browser.get("/login")
        browser.post("/login", {"username": ADMIN, "password": password})
        browser.get("/login/totp")
        assert browser.post("/login/totp", {"code": codes[0].lower()}).status_code == expected


def test_login_errors_are_uniform(admin: tuple[Browser, str, str]) -> None:
    browser, password, _secret = admin
    browser.get("/login")
    unknown = browser.post("/login", {"username": "nobody", "password": password})
    wrong = browser.post("/login", {"username": ADMIN, "password": password + "x"})
    assert unknown.status_code == wrong.status_code == 401
    assert "Incorrect user name or password." in unknown.text
    assert "Incorrect user name or password." in wrong.text


def test_login_is_rate_limited(admin: tuple[Browser, str, str]) -> None:
    browser, password, _secret = admin
    browser.get("/login")
    for _ in range(6):
        browser.post("/login", {"username": ADMIN, "password": "wrong password here"})
    response = browser.post("/login", {"username": ADMIN, "password": password})
    assert response.status_code == 401
    assert "Too many attempts" in response.text


def test_session_id_changes_at_login_and_logout_invalidates(
    admin: tuple[Browser, str, str], engine: Engine
) -> None:
    browser, password, secret = admin
    browser.login(ADMIN, password, secret)
    first = browser.client.cookies.get("paperwoob_session")
    browser.logout()
    with Session(engine) as db:
        assert db.get(WebSession, sessions.token_hash(first or "")) is None
    browser.login(ADMIN, password, secret)
    assert browser.client.cookies.get("paperwoob_session") != first


def test_idle_sessions_expire(admin: tuple[Browser, str, str], engine: Engine) -> None:
    browser, password, secret = admin
    browser.login(ADMIN, password, secret)
    with Session(engine) as db:
        for row in db.scalars(select(WebSession)):
            row.last_seen_at = datetime.now(UTC) - timedelta(hours=1)
        db.commit()
    assert browser.get("/").headers["location"].startswith("/login")


def test_sessions_can_be_revoked(admin: tuple[Browser, str, str], engine: Engine) -> None:
    browser, password, secret = admin
    browser.login(ADMIN, password, secret)
    other = Browser(browser.app)
    other.totp_code = browser.totp_code
    other.login(ADMIN, password, secret)
    with Session(engine) as db:
        rows = db.scalars(select(WebSession)).all()
    mine = sessions.token_hash(browser.client.cookies.get("paperwoob_session") or "")
    target = next(r.id_hash for r in rows if r.id_hash != mine)
    browser.get("/security")
    browser.post("/security/sessions/revoke", {"session": target})
    with Session(engine) as db:
        assert db.get(WebSession, target) is None
        assert db.get(WebSession, mine) is not None


# ---------------------------------------------------------- CSRF (ES-25)


def test_post_without_csrf_token_is_refused(admin: tuple[Browser, str, str]) -> None:
    browser, password, secret = admin
    browser.login(ADMIN, password, secret)
    browser.get("/settings")
    response = browser.post("/settings/language", {"language": "fr", "csrf_token": "forged"})
    assert response.status_code == 403
    response = browser.post("/settings/language", {"language": "fr"}, csrf=False)
    assert response.status_code == 403


def test_cross_origin_post_is_refused(admin: tuple[Browser, str, str]) -> None:
    browser, password, secret = admin
    browser.login(ADMIN, password, secret)
    browser.get("/settings")
    for headers in (
        {"Origin": "http://evil.example"},
        {"Origin": "null"},
        {"Sec-Fetch-Site": "cross-site"},
    ):
        response = browser.post("/settings/language", {"language": "fr"}, headers=headers)
        assert response.status_code == 403, headers
    # The same request from our own page works.
    assert browser.post("/settings/language", {"language": "fr"}).status_code == 303
    # With "Referrer-Policy: no-referrer", browsers send "Origin: null": the
    # unforgeable Sec-Fetch-Site header must then say "same-origin".
    browser.get("/settings")
    same = {"Origin": "null", "Sec-Fetch-Site": "same-origin"}
    assert browser.post("/settings/language", {"language": "en"}, headers=same).status_code == 303
    browser.get("/settings")
    response = browser.post("/settings/language", {"language": "en"}, headers={"Origin": "null"})
    assert response.status_code == 403
    response = browser.post(
        "/settings/language",
        {"language": "en"},
        headers={"Origin": "http://evil.example", "Sec-Fetch-Site": "same-origin"},
    )
    assert response.status_code == 403


def test_csrf_token_of_another_session_is_refused(
    admin: tuple[Browser, str, str],
) -> None:
    browser, password, secret = admin
    browser.login(ADMIN, password, secret)
    browser.get("/settings")
    stolen = browser.csrf
    other = Browser(browser.app)
    other.totp_code = browser.totp_code
    other.login(ADMIN, password, secret)
    other.get("/settings")
    response = other.post("/settings/language", {"language": "fr", "csrf_token": stolen})
    assert response.status_code == 403


def test_login_form_needs_csrf(admin: tuple[Browser, str, str]) -> None:
    browser, password, _secret = admin
    response = browser.post("/login", {"username": ADMIN, "password": password}, csrf=False)
    assert response.status_code == 403


def test_htmx_header_token_is_accepted(admin: tuple[Browser, str, str]) -> None:
    browser, password, secret = admin
    browser.login(ADMIN, password, secret)
    browser.get("/settings")
    response = browser.post(
        "/settings/language",
        {"language": "en", "csrf_token": ""},
        headers={"X-CSRF-Token": browser.csrf, "HX-Request": "true"},
    )
    assert response.status_code == 200
    assert response.headers["hx-redirect"].startswith("/settings")


# ---------------------------------------------------------- re-authentication (ES-24)


def test_sensitive_pages_require_a_recent_reauthentication(
    admin: tuple[Browser, str, str], engine: Engine
) -> None:
    browser, password, secret = admin
    browser.login(ADMIN, password, secret)
    with Session(engine) as db:
        for row in db.scalars(select(WebSession)):
            row.reauth_at = datetime.now(UTC) - timedelta(minutes=6)
        db.commit()
    browser.get("/security")
    response = browser.post("/security/totp/disable")
    assert response.headers["location"].startswith("/reauth")
    page = browser.get(response.headers["location"])
    assert page.status_code == 200
    bad = browser.post("/reauth", {"password": password, "code": "000000", "next": "/security"})
    assert bad.status_code == 401
    ok = browser.post(
        "/reauth", {"password": password, "code": browser.totp_code(secret), "next": "/security"}
    )
    assert ok.headers["location"] == "/security"
    browser.get("/security")
    assert browser.post("/security/totp/disable").headers["location"].endswith("totp_disabled")


def test_open_redirects_are_refused(admin: tuple[Browser, str, str]) -> None:
    browser, password, secret = admin
    browser.get("/login?next=//evil.example/")
    response = browser.post(
        "/login", {"username": ADMIN, "password": password, "next": "https://evil.example/"}
    )
    assert response.headers["location"] == "/login/totp"
    browser.get("/login/totp")
    response = browser.post("/login/totp", {"code": browser.totp_code(secret)})
    assert response.headers["location"] == "/"


# ---------------------------------------------------------- proxy mode (ES-21)


def test_proxy_identity_only_from_trusted_proxies(base_env: dict[str, str], engine: Engine) -> None:
    settings = load_settings(
        {
            **base_env,
            "PAPERWOOB_AUTH_MODE": "proxy",
            "PAPERWOOB_TRUSTED_PROXIES": "10.0.0.1",
        }
    )
    app = create_app(settings, engine)
    with Session(engine) as db:
        db.add(User(username="owner", password_hash=None))
        db.commit()
    trusted = Browser(app, client=("10.0.0.1", 1234))
    assert trusted.get("/", headers={"Remote-User": "owner"}).status_code == 200
    # Another identity from the trusted proxy is accepted (the proxy decides).
    assert trusted.get("/", headers={"Remote-User": "family"}).status_code == 200
    untrusted = Browser(app, client=("192.168.1.50", 1234))
    assert untrusted.get("/", headers={"Remote-User": "owner"}).status_code == 403
    assert "auth.proxy_header_rejected" in events(engine)


def test_proxy_identity_cannot_skip_the_installation_token(
    base_env: dict[str, str], engine: Engine
) -> None:
    settings = load_settings(
        {**base_env, "PAPERWOOB_AUTH_MODE": "proxy", "PAPERWOOB_TRUSTED_PROXIES": "10.0.0.1"}
    )
    trusted = Browser(create_app(settings, engine), client=("10.0.0.1", 1234))
    response = trusted.get("/", headers={"Remote-User": "intruder"})
    assert response.headers["location"] == "/setup"
    with Session(engine) as db:
        assert db.scalar(select(User)) is None


# ---------------------------------------------------------- mandatory TOTP (ES-53)


def test_totp_is_enforced_behind_a_reverse_proxy(
    base_env: dict[str, str], engine: Engine, password: str, totp_clock: TotpClock
) -> None:
    """Fresh setup: nothing but the enrolment until TOTP is on."""
    behind = load_settings({**base_env, "PAPERWOOB_TRUSTED_PROXIES": "10.9.9.9/32"})
    browser = Browser(create_app(behind, engine))
    browser.totp_code = totp_clock.code
    browser.setup_admin(ADMIN, password)
    for path in ("/setup/paperless", "/setup/done", "/", "/accounts", "/security", "/modules"):
        response = browser.get(path)
        assert response.status_code == 303, path
        assert response.headers["location"] == "/setup/totp", path
    browser.enable_totp()
    assert browser.get("/setup/paperless").status_code == 200
    assert browser.get("/setup/done").status_code == 200
    assert browser.get("/accounts").status_code == 200


def test_totp_is_enforced_after_moving_behind_a_reverse_proxy(
    settings: Settings,
    base_env: dict[str, str],
    engine: Engine,
    password: str,
    totp_clock: TotpClock,
) -> None:
    """An existing administrator without TOTP: the next request asks for it,
    the existing session included; nothing is locked."""
    before = Browser(create_app(settings, engine))
    before.setup_admin(ADMIN, password)
    assert before.get("/setup/done").status_code == 200
    behind = load_settings({**base_env, "PAPERWOOB_TRUSTED_PROXIES": "10.9.9.9/32"})
    after = Browser(create_app(behind, engine))
    after.totp_code = totp_clock.code
    after.client.cookies = before.client.cookies  # the same browser, after the restart
    response = after.get("/accounts")
    assert response.headers["location"] == "/security/totp?required=1"
    assert after.get("/security/totp?required=1").status_code == 200
    after.enable_totp("/security/totp?required=1")
    assert after.get("/accounts").status_code == 200
