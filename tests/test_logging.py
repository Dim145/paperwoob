from __future__ import annotations

import io
import logging
import secrets
import time

import pytest

from paperwoob.logging_setup import (
    MASK,
    HealthcheckAccessFilter,
    RedactingFormatter,
    is_sensitive_name,
    redact,
    registry,
)

#: Generated per run: no token-shaped literal is ever committed.
FAKE_TOKEN = secrets.token_hex(16)


def test_registered_values_are_masked() -> None:
    registry.register("s3cr3t-value-42")
    assert redact("login failed with s3cr3t-value-42 for user") == (
        f"login failed with {MASK} for user"
    )


def test_short_values_are_not_registered() -> None:
    registry.register("abc")
    assert redact("abc def") == "abc def"


def test_bytes_values_are_registered() -> None:
    registry.register(b"bytes-secret-value")
    assert MASK in redact("got bytes-secret-value")


@pytest.mark.parametrize(
    "line",
    [
        f"Authorization: Token {FAKE_TOKEN}",
        f"header Bearer {FAKE_TOKEN}.{FAKE_TOKEN}",
        f"api token pwb_{FAKE_TOKEN}",
        "password=hunter22",
        "db_password: hunter22",
        f"X-Api-Key={FAKE_TOKEN}",
        f"session_id={FAKE_TOKEN}",
        "otp=123456",
        '{"password": "hunter22", "login": "bob"}',
        "{'client_secret': 'hunter22'}",
        "connecting to https://bob:hunter22@example.org/path",
        "Config(login='bob', password='hunter22')",
        'login="bob" password="hunter22" status=ok',
        "Cookie: JSESSIONID=hunter22; BIGipServer=hunter22",
        "set-cookie: lb=hunter22; Path=/; HttpOnly",
        'Authorization: Digest username="bob", response="hunter22"',
    ],
)
def test_patterns_are_masked(line: str) -> None:
    out = redact(line)
    assert "hunter22" not in out
    assert FAKE_TOKEN not in out
    assert "123456" not in out
    assert MASK in out


@pytest.mark.parametrize(
    "line",
    [
        "mapping=global status=ok",
        "tests passed=3 failed=0",
        "footprint=abc",
        "login=bob",
        "status_code=500",
        'login="bob" label="Invoice 2026"',
    ],
)
def test_harmless_pairs_are_kept(line: str) -> None:
    assert redact(line) == line


@pytest.mark.parametrize(
    ("line", "secret"),
    [
        ("redirected to https://sso.example/cb?code=AbC123xyz&state=s1", "AbC123xyz"),
        ("https://sso.example/cb#code=AbC123xyz&state=s1", "AbC123xyz"),
        ("https://cas.example/login;jsessionid=AbC123xyz?service=x", "AbC123xyz"),
        ("Max retries exceeded with url: /login?ticket=ST-1-AbC123xyz (Caused by x)", "ST-1-AbC"),
        ("https://idp.example/sso?SAMLResponse=AbC123xyz&RelayState=r", "AbC123xyz"),
        ("https://files.example/doc.pdf?sv=1&sig=AbC123xyz", "AbC123xyz"),
        ("https://bucket.example/x?X-Amz-Signature=AbC123xyz", "AbC123xyz"),
    ],
)
def test_credentials_in_addresses_are_masked(line: str, secret: str) -> None:
    out = redact(line)
    assert secret not in out
    assert MASK in out


def test_harmless_address_parameters_are_kept() -> None:
    line = "GET https://shop.example/invoices?page=2&sort=date#state=s1 404"
    assert redact(line) == line


@pytest.mark.parametrize(
    ("name", "sensitive"),
    [
        ("password", True),
        ("PASSWORD", True),
        ("x-auth-token", True),
        ("apikey", True),
        ("pin", True),
        ("card_pin", True),
        ("mapping", False),
        ("spinner", False),
        ("username", False),
    ],
)
def test_is_sensitive_name(name: str, sensitive: bool) -> None:
    assert is_sensitive_name(name) is sensitive


def test_json_keeps_non_sensitive_values() -> None:
    line = '{"login": "bob", "password": "x\\"y"}'
    assert redact(line) == f'{{"login": "bob", "password": "{MASK}"}}'


def test_formatter_masks_exceptions() -> None:
    registry.register("exception-secret-123")
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(RedactingFormatter("%(message)s"))
    logger = logging.getLogger("paperwoob.test.redaction")
    logger.addHandler(handler)
    logger.propagate = False
    try:
        raise RuntimeError("boom exception-secret-123 token=abcdefgh")
    except RuntimeError:
        logger.exception("failure with %s", "exception-secret-123")
    finally:
        logger.removeHandler(handler)
    output = stream.getvalue()
    assert "exception-secret-123" not in output
    assert "abcdefgh" not in output
    assert "RuntimeError" in output


def test_redaction_is_linear_on_hostile_input() -> None:
    # Long runs of name characters without separators must not backtrack.
    hostile = (
        ("a." * 50_000)
        + "="
        + ("b" * 50_000)
        + " "
        + ("x_" * 50_000)
        + ('p="' * 20_000)
        + ("cookie:" * 20_000)
        + ("'k':'" * 20_000)
    )
    start = time.perf_counter()
    redact(hostile)
    assert time.perf_counter() - start < 2.0


def _access_record(path: str, status: int) -> logging.LogRecord:
    return logging.LogRecord(
        "uvicorn.access",
        logging.INFO,
        __file__,
        1,
        '%s - "%s %s HTTP/%s" %d',
        ("127.0.0.1:5000", "GET", path, "1.1", status),
        None,
    )


def test_healthcheck_access_lines_are_dropped() -> None:
    access_filter = HealthcheckAccessFilter()
    assert access_filter.filter(_access_record("/healthz", 200)) is False
    assert access_filter.filter(_access_record("/healthz", 503)) is True
    assert access_filter.filter(_access_record("/accounts", 200)) is True


def test_a_sensitive_pair_inside_a_harmless_value_is_masked() -> None:
    from paperwoob.logging_setup import MASK, redact

    assert redact("DEBUG woob: password=hunter22") == f"DEBUG woob: password={MASK}"
    # Bounded nesting: hostile input cannot exhaust the stack.
    assert redact("a:" * 3000 + "x")


def test_formatter_leaves_the_logger_name_alone() -> None:
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(RedactingFormatter("%(name)s: %(message)s"))
    logger = logging.getLogger("paperwoob.auth.install")
    logger.addHandler(handler)
    logger.propagate = False
    try:
        logger.warning("No administrator yet")
        logger.warning("password: %s", "hunter2-secret")
        logger.warning("stack", stack_info=True)
    finally:
        logger.removeHandler(handler)
    lines = stream.getvalue()
    assert "paperwoob.auth.install: No administrator yet" in lines
    assert "hunter2-secret" not in lines and f"password: {MASK}" in lines
