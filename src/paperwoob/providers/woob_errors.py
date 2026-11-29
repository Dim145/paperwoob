"""Mapping of woob exceptions to internal error kinds (spec section 10).

Exception classes verified in woob 3.7 (``woob/exceptions.py``). Runs inside
workers only: it imports woob.
"""

from __future__ import annotations

import traceback
from typing import Final

from paperwoob.enums import ErrorKind
from paperwoob.logging_setup import redact
from paperwoob.providers.base import ProviderError

_MAX_MESSAGE: Final = 1000
_MAX_TRACEBACK_LINES: Final = 60


def _message(exc: BaseException) -> str:
    """The site/module message, masked and truncated. Displayed escaped later."""
    text = str(exc).strip()
    return redact(text)[:_MAX_MESSAGE]


def filtered_traceback(exc: BaseException) -> list[str]:
    """Traceback without local variables, masked, bounded (for bug reports, WM-61)."""
    lines: list[str] = []
    for chunk in traceback.format_exception(exc, limit=30):
        lines.extend(chunk.rstrip("\n").splitlines())
    return [redact(line)[:500] for line in lines[-_MAX_TRACEBACK_LINES:]]


def classify(exc: BaseException) -> ProviderError:  # noqa: PLR0911 - flat mapping table
    """Convert any exception raised by woob or a module into a ProviderError."""
    from requests.exceptions import ConnectionError as RequestsConnectionError  # noqa: PLC0415
    from requests.exceptions import Timeout  # noqa: PLC0415
    from woob.exceptions import (  # noqa: PLC0415
        ActionNeeded,
        BrowserForbidden,
        BrowserIncorrectPassword,
        BrowserRedirect,
        BrowserUnavailable,
        CaptchaQuestion,
        ModuleLoadError,
        NeedInteractive,
        WrongCaptchaResponse,
    )
    from woob.tools.backend import Module  # noqa: PLC0415

    name = type(exc).__name__
    if isinstance(exc, ProviderError):
        return exc
    if isinstance(exc, BrowserIncorrectPassword):
        return ProviderError(
            ErrorKind.INVALID_CREDENTIALS,
            _message(exc),
            exception=name,
            bad_fields=list(exc.bad_fields or []) or None,
        )
    if isinstance(exc, ActionNeeded):  # includes BrowserPasswordExpired
        return ProviderError(ErrorKind.ACTION_NEEDED, _message(exc), exception=name)
    if isinstance(exc, BrowserForbidden):
        return ProviderError(ErrorKind.ACTION_NEEDED, _message(exc), exception=name)
    if isinstance(exc, BrowserRedirect):
        return ProviderError(
            ErrorKind.ACTION_NEEDED,
            "This site requires a login through an external page, which is not supported.",
            exception=name,
        )
    if isinstance(exc, NeedInteractive):
        return ProviderError(ErrorKind.INTERACTION_REQUIRED, _message(exc), exception=name)
    if isinstance(exc, CaptchaQuestion | WrongCaptchaResponse):
        return ProviderError(
            ErrorKind.CAPTCHA,
            "The site asks for a CAPTCHA, which paperwoob does not solve.",
            exception=name,
        )
    # woob's ServerError (HTTP 5xx) is a BrowserUnavailable.
    if isinstance(exc, BrowserUnavailable | RequestsConnectionError | Timeout):
        return ProviderError(ErrorKind.SITE_UNAVAILABLE, _message(exc), exception=name)
    if isinstance(exc, Module.ConfigError):
        return ProviderError(
            ErrorKind.CONFIG_REVIEW,
            _message(exc),
            exception=name,
            bad_fields=list(getattr(exc, "bad_fields", None) or []) or None,
        )
    if isinstance(exc, ModuleLoadError):
        return ProviderError(ErrorKind.MODULE_ERROR, _message(exc), exception=name)
    return ProviderError(
        ErrorKind.MODULE_ERROR,
        _message(exc),
        exception=name,
        traceback=filtered_traceback(exc),
    )
