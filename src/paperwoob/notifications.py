"""Notifications through Apprise (EF-70 to EF-72, ES-42).

Verified in Apprise 2.3: ``Apprise(asset=AppriseAsset(...))``, ``add(url)``
(``False`` for an unusable URL), ``len()`` and ``notify(body, title,
notify_type)``. Custom plugin directories (``~/.apprise/plugins``...) are
only scanned by the Apprise command line, never by the library unless
``plugin_paths`` is given: paperwoob gives none. Persistent storage stays in
memory, and secure logging (passwords masked in Apprise's own log lines) is
on. Some services read a local file named in the URL (``?template=``,
``?keyfile=``...): such URLs are refused, so a notification address can
never make the main process send one of its files away.

Events are detected by comparing the database with what was already
notified (setting ``notifications.state``), every minute and after each run:
runs started from the interface, the API, the scheduler or the command line
are all covered, and an unchanged problem is notified once. Nothing is sent
for the state found the very first time.

A notification carries no personal data (ES-42): the account name, the kind
of event, counts and a link built from ``PAPERWOOB_BASE_URL``. Never the
website's messages. URLs contain tokens: they come from
``PAPERWOOB_APPRISE_URLS`` or are stored encrypted, are masked in every log
line and are never sent back to the browser.
"""

from __future__ import annotations

import contextlib
import json
import logging
import threading
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any, Final
from urllib.parse import parse_qsl, unquote, urlsplit

from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from paperwoob import settings_store
from paperwoob.config import Settings
from paperwoob.db.models import Account, Module, Run
from paperwoob.enums import AccountStatus, RunMode
from paperwoob.logging_setup import registry
from paperwoob.messages import N_
from paperwoob.modules.catalogue import KEYRING_ALERT
from paperwoob.modules.integrity import TAMPERED_ALERT
from paperwoob.modules.management import effective_policy, global_policy
from paperwoob.vault import Vault

logger = logging.getLogger(__name__)

URLS_SETTING: Final = "notifications.urls"
EVENTS_SETTING: Final = "notifications.events"
THRESHOLD_SETTING: Final = "notifications.failure_threshold"
STATE_SETTING: Final = "notifications.state"
#: The interface language (``paperwoob.web.context.LANGUAGE_SETTING``).
LANGUAGE_SETTING: Final = "ui_language"
DEFAULT_THRESHOLD: Final = 3
RUN_SETTLE: Final = timedelta(seconds=10)
#: Checks that try again to deliver the same events before giving up.
MAX_ATTEMPTS: Final = 5
MAX_URLS: Final = 10
MAX_URL_LENGTH: Final = 2000
#: Whole-call limit given to Apprise for each service.
SERVICE_TIMEOUT: Final = 30
#: Parameters that make a service read a file or a remote template.
#: Verified in Apprise 2.3: ``template`` (Discord, Slack, Telegram...),
#: ``keyfile`` (FCM, Web Push), ``subfile`` (Web Push, also rewritten),
#: ``pgppub``/``pgpprv`` (e-mail), ``attach`` (ntfy).
_REFUSED_PARAMETERS: Final = frozenset(
    {"template", "keyfile", "subfile", "pgppub", "pgpprv", "pgpkey", "attach", "attachment"}
)
#: Remote paths, not local files.
_PATH_PARAMETERS: Final = frozenset({"path"})
#: Shorter path segments are names (topics, channels), not tokens: masking
#: them would hide ordinary words in every log line.
_MIN_MASKED_SEGMENT: Final = 12


class Event(StrEnum):
    """EF-71, each one enabled separately."""

    LOGIN_REQUIRED = "login_required"
    ACCOUNT_BLOCKED = "account_blocked"
    REPEATED_FAILURES = "repeated_failures"
    MODULE_PROBLEM = "module_problem"
    KEYRING_REFUSED = "keyring_refused"
    MODULE_UPDATES = "module_updates"
    IMPORT_SUMMARY = "import_summary"


EVENT_LABELS: Final = {
    Event.LOGIN_REQUIRED: N_("Login required"),
    Event.ACCOUNT_BLOCKED: N_("Credentials refused or action needed on the website"),
    Event.REPEATED_FAILURES: N_("Several failures in a row"),
    Event.MODULE_PROBLEM: N_("Module failing or altered"),
    Event.KEYRING_REFUSED: N_("Repository keyring refused"),
    Event.MODULE_UPDATES: N_("Module updates waiting for approval"),
    Event.IMPORT_SUMMARY: N_("Documents imported"),
}
#: Everything except the summary of each run.
DEFAULT_EVENTS: Final = frozenset(Event) - {Event.IMPORT_SUMMARY}

_ACCOUNT_EVENTS: Final = {
    AccountStatus.LOGIN_REQUIRED: (
        Event.LOGIN_REQUIRED,
        N_("{account}: login required"),
        N_("The website asks for a verification. Log in from the account page."),
    ),
    AccountStatus.INVALID_CREDENTIALS: (
        Event.ACCOUNT_BLOCKED,
        N_("{account}: credentials refused"),
        N_("The website refused the credentials. The account is no longer synchronised."),
    ),
    AccountStatus.ACTION_NEEDED: (
        Event.ACCOUNT_BLOCKED,
        N_("{account}: action needed on the website"),
        N_("The website asks for an action in its own interface."),
    ),
    AccountStatus.MODULE_ERROR: (
        Event.MODULE_PROBLEM,
        N_("{account}: module failing"),
        N_("The woob module of this account failed. A module update may fix it."),
    ),
    AccountStatus.MODULE_TAMPERED: (
        Event.MODULE_PROBLEM,
        N_("{account}: module altered"),
        N_("The files of this account's module changed on disk. Reinstall the module."),
    ),
}


class NotificationError(ValueError):
    """The notification settings cannot be used."""


@dataclass(frozen=True, slots=True)
class Message:
    event: Event
    title: str
    body: str
    path: str = "/"


Sender = Callable[[list[str], str, str, bool], bool]


# --------------------------------------------------------------------------- settings


def urls_locked(settings: Settings) -> bool:
    return bool(settings.apprise_urls)


def _register(urls: Iterable[str]) -> None:
    """Mask the URLs and their tokens in every log line (ES-06)."""
    for url in urls:
        registry.register(url)
        try:
            parts = urlsplit(url)
            registry.register(parts.password, unquote(parts.password or "") or None)
        except ValueError:
            continue
        values = [unquote(s) for s in parts.path.split("/")]
        host = parts.netloc.rsplit("@", 1)[-1]
        if "." not in host:
            values.append(unquote(host))  # a token in the host part (tgram://, slack://)
        values += [value for _, value in parse_qsl(parts.query)]
        registry.register(*(v for v in values if len(v) >= _MIN_MASKED_SEGMENT))


def configured_urls(session: Session, settings: Settings, vault: Vault) -> list[str]:
    """``PAPERWOOB_APPRISE_URLS`` when set, else the URLs saved in the settings."""
    if settings.apprise_urls:
        urls = [url.reveal() for url in settings.apprise_urls]
    else:
        stored = settings_store.get_secret(session, vault, URLS_SETTING)
        urls = stored.split() if stored else []
    _register(urls)
    return urls


def stored_url_count(session: Session, vault: Vault) -> int:
    stored = settings_store.get_secret(session, vault, URLS_SETTING)
    return len(stored.split()) if stored else 0


def _parameters(url: str) -> list[tuple[str, str]]:
    """The URL's parameters as Python and as Apprise read them: both parsers
    disagree on ``#`` and ``;``, so both readings are checked."""
    from apprise.utils.parse import parse_url  # noqa: PLC0415

    try:
        pairs = parse_qsl(urlsplit(url).query, keep_blank_values=True)
    except ValueError:
        pairs = []
    parsed = parse_url(url, verify_host=False) or {}  # type: ignore[no-untyped-call]
    for section in ("qsd", "qsd+", "qsd-", "qsd:"):
        pairs.extend((str(k), str(v)) for k, v in (parsed.get(section) or {}).items())
    return pairs


def _looks_local(value: str) -> bool:
    text = unquote(value).strip().lower()
    if text.startswith(("/", "~", "\\", ".", "file:")):
        return True
    return "://" not in text and ("/" in text or "\\" in text)


def _reads_local_files(url: str) -> bool:
    for key, value in _parameters(url):
        name = key.strip().lstrip("+-:").lower()
        if name in _REFUSED_PARAMETERS:
            return True
        if name not in _PATH_PARAMETERS and _looks_local(value):
            return True
    return False


def _unsafe_plugin(plugin: Any) -> str | None:
    """What the instantiated service would do that paperwoob refuses."""
    from apprise import AppriseAttachment  # noqa: PLC0415

    if not getattr(plugin, "verify_certificate", True):
        # ES-52: never without TLS verification (``verify=no``).
        return N_(
            "Addresses that turn off the verification of certificates (verify=no) are refused."
        )
    for value in vars(plugin).values():
        if isinstance(value, AppriseAttachment) and len(value):
            return N_(
                "Addresses that read a file or a template (template=, keyfile=...) are refused."
            )
    return None


def _asset() -> Any:
    from apprise import AppriseAsset  # noqa: PLC0415 - heavy, only when used
    from apprise.common import PersistentStoreMode  # noqa: PLC0415

    return AppriseAsset(
        storage_mode=PersistentStoreMode.MEMORY,
        secure_logging=True,
        service_timeout=SERVICE_TIMEOUT,
    )


def validate_urls(text: str) -> list[str]:
    """One URL per line (or separated by spaces); raises NotificationError."""
    urls = text.split()
    if len(urls) > MAX_URLS or len(text) > MAX_URLS * (MAX_URL_LENGTH + 2):
        raise NotificationError(N_("Ten notification addresses at most."))
    _register(urls)
    # The refusal is ours to explain; Apprise's own messages would name the
    # address (possibly before logging is configured, at start-up).
    apprise_logger = logging.getLogger("apprise")
    quiet, apprise_logger.disabled = apprise_logger.disabled, True
    try:
        _check_each(urls)
    finally:
        apprise_logger.disabled = quiet
    return urls


def _check_each(urls: list[str]) -> None:
    import apprise  # noqa: PLC0415

    for url in urls:
        if len(url) > MAX_URL_LENGTH or "://" not in url:
            raise NotificationError(N_("Apprise does not recognise one of these addresses."))
        if _reads_local_files(url):
            raise NotificationError(
                N_("Addresses that read a file or a template (template=, keyfile=...) are refused.")
            )
        checker = apprise.Apprise(asset=_asset())
        if not checker.add(url) or not len(checker):
            raise NotificationError(N_("Apprise does not recognise one of these addresses."))
        for plugin in checker:
            problem = _unsafe_plugin(plugin)
            if problem is not None:
                raise NotificationError(problem)


def save_urls(session: Session, vault: Vault, text: str, *, actor: str) -> int:
    """Replace the stored URLs; returns their number. Does not commit."""
    urls = validate_urls(text)
    if not urls:
        raise NotificationError(N_("Enter at least one address."))
    _register(urls)
    settings_store.set_secret(session, vault, URLS_SETTING, "\n".join(urls), actor=actor)
    return len(urls)


def clear_urls(session: Session, vault: Vault, *, actor: str) -> None:
    settings_store.set_secret(session, vault, URLS_SETTING, None, actor=actor)


def enabled_events(session: Session) -> set[Event]:
    stored = settings_store.get(session, EVENTS_SETTING)
    if stored is None:
        return set(DEFAULT_EVENTS)
    try:
        values = json.loads(stored)
    except ValueError:
        return set(DEFAULT_EVENTS)
    if not isinstance(values, list):
        return set(DEFAULT_EVENTS)
    # Unknown names (an older or newer version) are ignored, not a reason to
    # turn back on the events the administrator turned off.
    known = {event.value for event in Event}
    return {Event(v) for v in values if isinstance(v, str) and v in known}


def failure_threshold(session: Session) -> int:
    stored = settings_store.get(session, THRESHOLD_SETTING)
    return int(stored) if stored and stored.isdigit() else DEFAULT_THRESHOLD


def save_events(session: Session, events: Iterable[Event], threshold: int, *, actor: str) -> None:
    """Does not commit."""
    settings_store.set_value(
        session, EVENTS_SETTING, json.dumps(sorted(e.value for e in events)), actor=actor
    )
    settings_store.set_value(
        session, THRESHOLD_SETTING, str(max(2, min(threshold, 50))), actor=actor
    )


# --------------------------------------------------------------------------- detection


def _translator(session: Session, settings: Settings) -> Any:
    from paperwoob.web.i18n import Translator  # noqa: PLC0415

    return Translator.for_language(settings_store.get(session, LANGUAGE_SETTING), settings.timezone)


def _load_state(session: Session) -> dict[str, Any] | None:
    raw = settings_store.get(session, STATE_SETTING)
    if raw is None:
        return None
    try:
        value = json.loads(raw)
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def _account_events(
    session: Session, t: Any, seen: dict[str, Any], threshold: int
) -> tuple[list[Message], dict[str, Any]]:
    messages: list[Message] = []
    state: dict[str, Any] = {}
    for account in session.scalars(select(Account).order_by(Account.name)):
        key = str(account.id)
        before = seen.get(key) or {}
        if account.status is AccountStatus.SYNCING:
            # Kept until the run ends: the same problem found again by a
            # manual run is not notified twice.
            state[key] = before
            continue
        failing = account.consecutive_failures >= threshold
        state[key] = {"status": account.status.value, "failing": failing}
        path = f"/accounts/{account.id}"
        if account.status in _ACCOUNT_EVENTS and before.get("status") != account.status.value:
            event, title, body = _ACCOUNT_EVENTS[account.status]
            messages.append(
                Message(event, t.gettext(title, account=account.name), t.gettext(body), path)
            )
        if failing and not before.get("failing"):
            title = t.gettext(
                "{account}: {count} failures in a row",
                account=account.name,
                count=account.consecutive_failures,
            )
            body = t.gettext("The last synchronisations of this account failed. Check its history.")
            messages.append(Message(Event.REPEATED_FAILURES, title, body, path))
    return messages, state


_ALERTS: Final = (
    (
        TAMPERED_ALERT,
        Event.MODULE_PROBLEM,
        N_("Altered woob modules"),
        N_(
            "Files of the installed modules changed on disk: no synchronisation starts "
            "until they are restored."
        ),
    ),
    (
        KEYRING_ALERT,
        Event.KEYRING_REFUSED,
        N_("Repository keyring refused"),
        N_("A module repository presented an unexpected signing key: its updates are blocked."),
    ),
)


def _alert_events(
    session: Session, t: Any, seen: dict[str, Any]
) -> tuple[list[Message], dict[str, Any]]:
    messages: list[Message] = []
    state: dict[str, Any] = {}
    for name, event, title, body in _ALERTS:
        alert = settings_store.get_alert(session, name)
        if alert is None:
            continue
        signature = f"{alert.get('kind')}|{alert.get('message')}"
        state[name] = signature
        if seen.get(name) != signature:
            messages.append(Message(event, t.gettext(title), t.gettext(body), "/modules"))
    return messages, state


def _update_events(
    session: Session, settings: Settings, t: Any, seen: list[str]
) -> tuple[list[Message], list[str]]:
    default = global_policy(session, settings)
    waiting = [
        f"{module.name}@{module.available_version}"
        for module in session.scalars(select(Module).order_by(Module.name))
        if module.available_version
        and module.installed_version
        and module.available_version != module.installed_version
        and effective_policy(module, default) == "notify"
    ]
    fresh = [item.split("@", 1)[0] for item in waiting if item not in seen]
    if not fresh:
        return [], waiting
    title = t.ngettext(
        "{count} module update to approve", "{count} module updates to approve", len(fresh)
    )
    return [Message(Event.MODULE_UPDATES, title, ", ".join(fresh), "/modules")], waiting


def _import_events(session: Session, t: Any, since: datetime, now: datetime) -> list[Message]:
    imported: dict[int, int] = {}
    rows = session.execute(
        select(Run.account_id, Run.counters)
        .where(Run.finished_at > since, Run.finished_at <= now, Run.mode == RunMode.NORMAL)
        .order_by(Run.id)
    )
    for account_id, counters in rows:
        count = int((counters or {}).get("imported", 0) or 0)
        if account_id is not None and count > 0:
            imported[account_id] = imported.get(account_id, 0) + count
    messages = []
    for account_id, count in sorted(imported.items()):
        account = session.get(Account, account_id)
        if account is None:
            continue
        title = t.ngettext(
            "{account}: {count} document imported",
            "{account}: {count} documents imported",
            count,
            account=account.name,
        )
        messages.append(
            Message(
                Event.IMPORT_SUMMARY,
                title,
                t.gettext("They are in Paperless."),
                f"/accounts/{account_id}",
            )
        )
    return messages


def _since(state: dict[str, Any], now: datetime) -> datetime:
    try:
        since = datetime.fromisoformat(str(state["since"]))
    except (KeyError, ValueError):
        return now
    return since if since.tzinfo else since.replace(tzinfo=UTC)


def detect(session: Session, settings: Settings, now: datetime | None = None) -> list[Message]:
    """New events since the last call; records what was seen. Does not commit.

    The first call only records the current state.
    """
    messages, state = scan(session, settings, now)
    settings_store.set_internal(session, STATE_SETTING, state)
    return messages


def scan(
    session: Session, settings: Settings, now: datetime | None = None
) -> tuple[list[Message], str]:
    """New events and the state to record once they are delivered (read only)."""
    # Runs are counted once they finished a few seconds ago: one finishing
    # right now may not be committed yet.
    now = (now or datetime.now(UTC)) - RUN_SETTLE
    t = _translator(session, settings)
    loaded = _load_state(session)
    state = loaded or {}
    accounts, account_state = _account_events(
        session, t, state.get("accounts") or {}, failure_threshold(session)
    )
    alerts, alert_state = _alert_events(session, t, state.get("alerts") or {})
    updates, update_state = _update_events(session, settings, t, state.get("updates") or [])
    imports = _import_events(session, t, _since(state, now), now)
    recorded = json.dumps(
        {
            "accounts": account_state,
            "alerts": alert_state,
            "updates": update_state,
            "since": now.isoformat(),
        }
    )
    return ([] if loaded is None else accounts + alerts + updates + imports), recorded


# --------------------------------------------------------------------------- delivery


def deliver(urls: list[str], title: str, body: str, warning: bool = True) -> bool:
    """Send now; True when every service accepted it."""
    import apprise  # noqa: PLC0415

    sender = apprise.Apprise(asset=_asset())
    for url in urls:
        sender.add(url)
    if not len(sender):
        return False
    kind = apprise.NotifyType.WARNING if warning else apprise.NotifyType.INFO
    return bool(sender.notify(body=body, title=title, notify_type=kind))


def compose(messages: list[Message], base_url: str | None, t: Any) -> tuple[str, str]:
    """One notification for a batch of events (title, body)."""

    def link(path: str) -> str:
        return f"{base_url.rstrip('/')}{path}" if base_url else ""

    if len(messages) == 1:
        message = messages[0]
        return message.title, "\n".join(p for p in (message.body, link(message.path)) if p)
    lines = []
    for message in messages:
        target = link(message.path)
        lines.append(f"- {message.title}" + (f" ({target})" if target else ""))
    return t.ngettext(
        "paperwoob: {count} event", "paperwoob: {count} events", len(messages)
    ), "\n".join(lines)


class Notifier:
    """Detects and sends events in its own thread (never blocks a run)."""

    def __init__(
        self,
        settings: Settings,
        engine: Engine,
        vault: Vault,
        *,
        sender: Sender = deliver,
    ) -> None:
        self.settings = settings
        self.engine = engine
        self.vault = vault
        self.sender = sender
        self._pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="notify")
        self._lock = threading.Lock()
        self._queued = False
        self._failures = 0

    def check(self) -> None:
        """Look for new events soon (coalesced: one check waits at most)."""
        with self._lock:
            if self._queued:
                return
            self._queued = True
        with contextlib.suppress(RuntimeError):  # shutting down
            self._pool.submit(self._check)

    def _check(self) -> None:
        with self._lock:
            self._queued = False
        try:
            self.check_now()
        except Exception:
            logger.exception("notification check failed")

    def check_now(self) -> list[Message]:
        """Detect, then send the enabled events; returns what was sent.

        The new state is recorded once the notification is delivered: a
        failed delivery is tried again at the next check, a few times."""
        with Session(self.engine) as session:
            messages, state = scan(session, self.settings)
            wanted = enabled_events(session)
            messages = [m for m in messages if m.event in wanted]
            urls = configured_urls(session, self.settings, self.vault) if messages else []
            t = _translator(session, self.settings)
            session.rollback()  # no write transaction held while sending
        delivered = True
        if messages and urls:
            title, body = compose(messages, self.settings.base_url, t)
            warning = any(m.event is not Event.IMPORT_SUMMARY for m in messages)
            delivered = self.sender(urls, title, body, warning)  # Apprise logs the reason
        if not delivered:
            self._failures += 1
            logger.warning(
                "%d notification(s) not delivered (attempt %d)", len(messages), self._failures
            )
            if self._failures < MAX_ATTEMPTS:
                return []
        self._failures = 0
        with Session(self.engine) as session:
            settings_store.set_internal(session, STATE_SETTING, state)
            session.commit()
        return messages if urls and delivered else []

    def shutdown(self) -> None:
        self._pool.shutdown(wait=False, cancel_futures=True)


def send_test(
    session: Session, settings: Settings, vault: Vault, sender: Sender | None = None
) -> bool:
    """The settings page's test button."""
    urls = configured_urls(session, settings, vault)
    if not urls:
        return False
    t = _translator(session, settings)
    message = Message(
        Event.IMPORT_SUMMARY,
        t.gettext("paperwoob test notification"),
        t.gettext("Notifications work."),
        "/settings",
    )
    title, body = compose([message], settings.base_url, t)
    try:
        return (sender or deliver)(urls, title, body, False)
    except Exception:
        logger.exception("test notification failed")
        return False
