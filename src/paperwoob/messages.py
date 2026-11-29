"""Marker for interface messages defined outside a translation call.

``N_("text")`` returns ``text`` unchanged; it only lets the catalog test
(tests/test_i18n.py) find the message ids that the interface translates
later with ``_()``.
"""


def N_(message: str) -> str:  # noqa: N802 - gettext convention
    return message
