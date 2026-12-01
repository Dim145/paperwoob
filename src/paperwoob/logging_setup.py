"""Logging configuration with secret masking (ES-06).

Masking happens in the formatter, on the fully rendered line, so it also
covers arguments, exception messages and tracebacks. Three layers:

* exact values of registered secrets (master key, Paperless token, and later
  the secrets of the account being synchronised);
* ``name=value`` / ``"name": "value"`` pairs whose name looks sensitive;
* well-known token shapes (``Authorization`` headers, paperwoob API tokens,
  credentials embedded in URLs).

Log lines may contain text coming from websites (error messages, labels), so
every pattern is written to run in linear time: matches can only start at the
beginning of a run of name characters (negative look-behind) and every
repetition is bounded.

Standard tracebacks never include local variables, and paperwoob never
enables the variants that do.
"""

from __future__ import annotations

import logging
import re
import sys
import threading
from collections.abc import Iterable
from typing import Any, Final

MASK: Final = "[REDACTED]"

#: Values shorter than this are not registered: masking them would corrupt
#: unrelated log text and they are not meaningful secrets anyway.
_MIN_SECRET_LENGTH: Final = 6

#: Substrings that make a field name sensitive wherever they appear.
_SENSITIVE_SUBSTRINGS: Final = re.compile(
    r"password|passwd|passphrase|secret|token|api[_-]?key|authorization|cookie|"
    r"session|credential|private[_-]?key|bearer"
)
#: Short words that are sensitive only as a whole segment of the name
#: (``otp`` but not ``footprint``, ``pin`` but not ``mapping``).
_SENSITIVE_SEGMENTS: Final = frozenset({"pass", "pwd", "otp", "pin", "pincode", "auth"})
_SEGMENT_SPLIT: Final = re.compile(r"[_.\-]+")

_NAME: Final = r"[A-Za-z0-9_.\-]{1,128}"

_KEY_VALUE: Final = re.compile(
    rf"(?<![A-Za-z0-9_.\-])({_NAME})(\s{{0,8}}[=:]\s{{0,8}})(?![\"'{{\[])([^\s,;&]{{1,4096}})"
)
_JSON_PAIR: Final = re.compile(
    rf"([\"'])({_NAME})\1(\s{{0,8}}:\s{{0,8}})([\"'])((?:\\.|(?!\4)[^\\]){{0,4096}})\4"
)
# name="value" / name='value' (keyword arguments, logfmt, reprs).
_QUOTED_KEY_VALUE: Final = re.compile(
    rf"(?<![A-Za-z0-9_.\-\"'])({_NAME})(\s{{0,8}}[=:]\s{{0,8}})([\"'])((?:\\.|(?!\3)[^\\]){{0,4096}})\3"
)
# Whole header lines whose value is a credential in any scheme or format
# (Cookie: a=1; b=2 / Set-Cookie / Authorization: Digest ...).
_CREDENTIAL_HEADER: Final = re.compile(
    r"(?i)(?<![A-Za-z0-9_\-])((?:set-)?cookie|(?:proxy-)?authorization)(\s{0,8}:\s{0,8})[^\r\n]{1,8192}"
)
_AUTH_HEADER: Final = re.compile(r"(?i)\b(Token|Bearer|Basic)\s{1,8}[A-Za-z0-9._~+/=\-]{8,4096}")
_API_TOKEN: Final = re.compile(r"(?<![A-Za-z0-9_])pwb_[A-Za-z0-9_\-]{16,256}")
#: Names of address parameters that carry a credential. Wider than for
#: ``key=value`` text: one-time codes and tickets of OAuth, CAS or SAML logins
#: and signed links travel in addresses, and modules quote addresses in their
#: error messages.
SENSITIVE_PARAMETER_NAME: Final = re.compile(
    r"(?i)(pass|pwd|secret|token|auth|session|sess_?id|cookie|otp|pin|cvv|csrf|xsrf|"
    r"code|key|signature|credential|nonce|assertion|ticket|saml|^sig$)"
)
#: ``name=value`` after ``?``, ``&``, ``#`` or ``;`` (query strings, fragments,
#: matrix parameters, cookies, form bodies).
_URL_PARAMETER: Final = re.compile(r"(?<=[?&#;])([^=&;#\s\"'<>]{1,128})=([^&;#\s\"'<>]*)")
_URL_CREDENTIALS: Final = re.compile(
    r"(?i)(?<![a-z0-9+.\-])([a-z][a-z0-9+.\-]{0,31}://[^/\s:@]{0,256}:)[^/\s@]{1,1024}@"
)


def is_sensitive_name(name: str) -> bool:
    """Whether a field or parameter name designates a secret."""
    lowered = name.lower()
    if _SENSITIVE_SUBSTRINGS.search(lowered):
        return True
    return any(segment in _SENSITIVE_SEGMENTS for segment in _SEGMENT_SPLIT.split(lowered))


def _mask_url_parameter(match: re.Match[str]) -> str:
    name = match.group(1)
    return f"{name}={MASK}" if SENSITIVE_PARAMETER_NAME.search(name) else match.group(0)


def _mask_key_value(match: re.Match[str], depth: int = 0) -> str:
    if is_sensitive_name(match.group(1)):
        return f"{match.group(1)}{match.group(2)}{MASK}"
    # ``logger: password=x``: the value of a harmless key may hold a sensitive
    # pair. Bounded depth: hostile input cannot exhaust the stack.
    value = match.group(3)
    if depth < 4:
        value = _KEY_VALUE.sub(lambda inner: _mask_key_value(inner, depth + 1), value)
    return f"{match.group(1)}{match.group(2)}{value}"


def _mask_json_pair(match: re.Match[str]) -> str:
    quote, name, sep, vquote = match.group(1), match.group(2), match.group(3), match.group(4)
    if is_sensitive_name(name):
        return f"{quote}{name}{quote}{sep}{vquote}{MASK}{vquote}"
    return match.group(0)


def _mask_quoted_key_value(match: re.Match[str]) -> str:
    name, sep, quote = match.group(1), match.group(2), match.group(3)
    if is_sensitive_name(name):
        return f"{name}{sep}{quote}{MASK}{quote}"
    return match.group(0)


class SecretRegistry:
    """Thread-safe set of exact secret values to mask."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._values: set[str] = set()

    def register(self, *values: str | bytes | None) -> None:
        with self._lock:
            for value in values:
                if value is None:
                    continue
                text = value.decode("utf-8", "replace") if isinstance(value, bytes) else value
                if len(text) >= _MIN_SECRET_LENGTH:
                    self._values.add(text)

    def unregister(self, *values: str | None) -> None:
        with self._lock:
            for value in values:
                if value is not None:
                    self._values.discard(value)

    def snapshot(self) -> list[str]:
        with self._lock:
            # Longest first so that a secret containing another is fully masked.
            return sorted(self._values, key=len, reverse=True)


registry = SecretRegistry()


def redact(text: str, extra_secrets: Iterable[str] = ()) -> str:
    """Mask every known secret and sensitive pattern in ``text``."""
    for secret in [*registry.snapshot(), *extra_secrets]:
        if secret:
            text = text.replace(secret, MASK)
    text = _CREDENTIAL_HEADER.sub(rf"\1\2{MASK}", text)
    text = _AUTH_HEADER.sub(rf"\1 {MASK}", text)
    text = _API_TOKEN.sub(MASK, text)
    text = _URL_CREDENTIALS.sub(rf"\1{MASK}@", text)
    text = _URL_PARAMETER.sub(_mask_url_parameter, text)
    text = _JSON_PAIR.sub(_mask_json_pair, text)
    text = _QUOTED_KEY_VALUE.sub(_mask_quoted_key_value, text)
    return _KEY_VALUE.sub(_mask_key_value, text)


class RedactingFormatter(logging.Formatter):
    """A formatter that masks secrets in the message, the exception and the
    stack of each record. The prefix (time, level, logger name) is left
    alone: ``paperwoob.auth.install: No administrator`` would otherwise read
    as a sensitive ``key: value`` pair and lose its first word."""

    def format(self, record: logging.LogRecord) -> str:
        if record.exc_text:
            # Cached by another formatter, maybe without masking.
            record.exc_text = redact(record.exc_text)
        return super().format(record)

    def formatMessage(self, record: logging.LogRecord) -> str:  # noqa: N802 - logging API
        record.message = redact(record.message)
        return super().formatMessage(record)

    def formatException(self, ei: Any) -> str:  # noqa: N802 - logging API
        return redact(super().formatException(ei))

    def formatStack(self, stack_info: str) -> str:  # noqa: N802 - logging API
        return redact(super().formatStack(stack_info))


class HealthcheckAccessFilter(logging.Filter):
    """Drops successful ``/healthz`` lines from the access log (probed every 30 s)."""

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        # uvicorn.access args: (client, method, path, http_version, status_code)
        if isinstance(args, tuple) and len(args) >= 5:
            return not (args[2] == "/healthz" and args[4] == 200)
        return True


#: Loggers whose DEBUG output may contain raw HTTP traffic. They are capped
#: at INFO outside of the diagnostic mode (spec 6.1, WM-60).
_NOISY_LOGGERS: Final = ("woob", "urllib3", "requests", "httpx", "httpcore")


def configure_logging(level: str = "INFO") -> None:
    """Configure the root logger (and uvicorn's) with the masking formatter."""
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(RedactingFormatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s"))
    root = logging.getLogger()
    for existing in list(root.handlers):
        root.removeHandler(existing)
    root.addHandler(handler)
    root.setLevel(level)

    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        uv_logger = logging.getLogger(name)
        uv_logger.handlers.clear()
        uv_logger.propagate = True
    access = logging.getLogger("uvicorn.access")
    access.filters.clear()
    access.addFilter(HealthcheckAccessFilter())

    for name in _NOISY_LOGGERS:
        logging.getLogger(name).setLevel(max(logging.INFO, logging.getLevelName(level)))
    # One INFO line per Paperless request is noise (and lists every document id).
    for name in ("httpx", "httpcore"):
        logging.getLogger(name).setLevel(max(logging.WARNING, logging.getLevelName(level)))
