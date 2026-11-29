"""Presentation helpers available in every template (badges, labels, links).

Labels are English message ids, translated in the templates with ``_()``;
``N_`` only marks them for the translation catalog test.
"""

from __future__ import annotations

from typing import Any, Final

from paperwoob import __version__
from paperwoob.enums import AccountStatus, DocumentStatus, RunMode, RunStatus
from paperwoob.messages import N_

#: Badge tones of the Figma library: success, attention, error, info, neutral.
ACCOUNT_STATUS: Final[dict[AccountStatus, tuple[str, str]]] = {
    AccountStatus.NEW: (N_("Never synchronised"), "neutral"),
    AccountStatus.OK: (N_("Up to date"), "success"),
    AccountStatus.SYNCING: (N_("Synchronising"), "info"),
    AccountStatus.LOGIN_REQUIRED: (N_("Login required"), "attention"),
    AccountStatus.ACTION_NEEDED: (N_("Action needed on the site"), "attention"),
    AccountStatus.INVALID_CREDENTIALS: (N_("Invalid credentials"), "error"),
    AccountStatus.CONFIG_REVIEW: (N_("Configuration to review"), "attention"),
    AccountStatus.MODULE_ERROR: (N_("Module error"), "error"),
    AccountStatus.MODULE_TAMPERED: (N_("Module altered"), "error"),
    AccountStatus.DISABLED: (N_("Disabled"), "neutral"),
}

DOCUMENT_STATUS: Final[dict[DocumentStatus, tuple[str, str]]] = {
    DocumentStatus.DISCOVERED: (N_("Discovered"), "neutral"),
    DocumentStatus.DOWNLOADED: (N_("Downloaded"), "info"),
    DocumentStatus.UPLOADED: (N_("Processing in Paperless"), "info"),
    DocumentStatus.IMPORTED: (N_("Imported"), "success"),
    DocumentStatus.IMPORTED_DUPLICATE: (N_("Already present"), "neutral"),
    DocumentStatus.UNAVAILABLE: (N_("Unavailable"), "neutral"),
    DocumentStatus.SKIPPED: (N_("Ignored"), "neutral"),
    DocumentStatus.FAILED_TRANSIENT: (N_("Failed, will retry"), "attention"),
    DocumentStatus.FAILED_PERMANENT: (N_("Failed"), "error"),
}

RUN_STATUS: Final[dict[RunStatus, tuple[str, str]]] = {
    RunStatus.QUEUED: (N_("Queued"), "neutral"),
    RunStatus.RUNNING: (N_("Running"), "info"),
    RunStatus.WAITING_INTERACTION: (N_("Waiting for you"), "attention"),
    RunStatus.SUCCEEDED: (N_("Succeeded"), "success"),
    RunStatus.PARTIAL: (N_("Partly failed"), "attention"),
    RunStatus.FAILED: (N_("Failed"), "error"),
    RunStatus.CANCELLED: (N_("Cancelled"), "neutral"),
}

RUN_MODE: Final[dict[RunMode, str]] = {
    RunMode.NORMAL: N_("Synchronisation"),
    RunMode.DRY_RUN: N_("Simulation"),
    RunMode.DIAGNOSTIC: N_("Diagnostic"),
}

#: woob DocumentTypes (EF-20) with readable names.
DOCUMENT_TYPES: Final[dict[str, str]] = {
    "bill": N_("Bills"),
    "payslip": N_("Payslips"),
    "statement": N_("Statements"),
    "contract": N_("Contracts"),
    "certificate": N_("Certificates"),
    "notice": N_("Notices"),
    "report": N_("Reports"),
    "RIB": N_("Bank details (RIB)"),
    "kiid": N_("Key investor documents"),
    "identity": N_("Identity documents"),
    "other": N_("Other documents"),
}

CUSTOM_FIELD_SOURCES: Final[dict[str, str]] = {
    "total_price": N_("Total amount"),
    "due_date": N_("Due date"),
    "number": N_("Document number"),
    "start_date": N_("Period start"),
    "finish_date": N_("Period end"),
    "source_id": N_("Source identifier"),
}


def account_status(status: AccountStatus) -> tuple[str, str]:
    return ACCOUNT_STATUS.get(status, (str(status), "neutral"))


def document_status(status: DocumentStatus) -> tuple[str, str]:
    return DOCUMENT_STATUS.get(status, (str(status), "neutral"))


def run_status(status: RunStatus) -> tuple[str, str]:
    return RUN_STATUS.get(status, (str(status), "neutral"))


def document_type(value: str | None) -> str:
    if not value:
        return N_("Unknown type")
    return DOCUMENT_TYPES.get(value, value)


_BROWSERS: Final = (
    ("Edg/", "Edge"),
    ("OPR/", "Opera"),
    ("Firefox/", "Firefox"),
    ("Chrome/", "Chrome"),
    ("Safari/", "Safari"),
)
_SYSTEMS: Final = (
    ("iPhone", "iPhone"),
    ("iPad", "iPad"),
    ("Android", "Android"),
    ("Windows", "Windows"),
    ("Mac OS X", "macOS"),
    ("Linux", "Linux"),
)


def browser_summary(user_agent: str | None) -> tuple[str, str] | None:
    """("Firefox", "Linux") from a user agent, or None when unknown."""
    if not user_agent:
        return None
    browser = next((name for token, name in _BROWSERS if token in user_agent), None)
    system = next((name for token, name in _SYSTEMS if token in user_agent), None)
    if browser is None or system is None:
        return None
    return browser, system


def static(path: str) -> str:
    """Versioned URL of a static file (cache-busting on upgrade)."""
    return f"/static/{path}?v={__version__}"


GLOBALS: Final[dict[str, Any]] = {
    "account_status": account_status,
    "document_status": document_status,
    "run_status": run_status,
    "document_type": document_type,
    "run_modes": RUN_MODE,
    "document_types": DOCUMENT_TYPES,
    "custom_field_sources": CUSTOM_FIELD_SOURCES,
    "static": static,
    "browser_summary": browser_summary,
}

FILTERS: Final[dict[str, Any]] = {}
