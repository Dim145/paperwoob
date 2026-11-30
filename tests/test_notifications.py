"""J5 step 2: notifications (EF-70 to EF-72, ES-42)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from paperwoob import notifications, settings_store
from paperwoob.accounts import AccountService
from paperwoob.config import Settings, load_settings
from paperwoob.db.models import Account, Module, Run
from paperwoob.enums import (
    AccountStatus,
    ModuleStatus,
    ModuleUpdatePolicy,
    RunMode,
    RunStatus,
    RunTrigger,
)
from paperwoob.logging_setup import redact
from paperwoob.modules.catalogue import KEYRING_ALERT
from paperwoob.modules.integrity import TAMPERED_ALERT
from paperwoob.notifications import Event, Notifier, detect
from paperwoob.vault import Vault

NTFY = "ntfys://ntfy.example.org/paperwoob-alerts-7f3c1a9e"
GOTIFY = "gotifys://gotify.example.org/AbCdEf0123456789xyz"


class Sent:
    def __init__(self, result: bool = True) -> None:
        self.calls: list[tuple[list[str], str, str, bool]] = []
        self.result = result

    def __call__(self, urls: list[str], title: str, body: str, warning: bool) -> bool:
        self.calls.append((urls, title, body, warning))
        return self.result


# ---------------------------------------------------------- addresses


def test_addresses_are_checked_by_apprise() -> None:
    assert notifications.validate_urls(f"{NTFY}\n  {GOTIFY} ") == [NTFY, GOTIFY]
    assert notifications.validate_urls("mailtos://user:secret-pass@mail.example.org") != []
    for bad in ("nonsense://x", "https://", "plain text", "x" * 3000):
        with pytest.raises(notifications.NotificationError, match="recognise"):
            notifications.validate_urls(bad)
    with pytest.raises(notifications.NotificationError, match="at most"):
        notifications.validate_urls(" ".join([NTFY] * 11))


@pytest.mark.parametrize(
    "url",
    [
        "discord://1234/abcd?template=/data/paperwoob.db",
        "discord://1234/abcd?TEMPLATE=https://example.org/t.json",
        "ntfys://ntfy.example.org/topic?attach=file:///etc/passwd",
        "json://example.org/?keyfile=/run/secrets/key",
        "json://example.org/?%2Bheader=%2Fdata%2Fsecret.key",
        "mailtos://user:pass@example.org?pgpkey=~/.gnupg/key.asc",
    ],
)
def test_addresses_reading_local_files_are_refused(url: str) -> None:
    with pytest.raises(notifications.NotificationError, match="file or a template"):
        notifications.validate_urls(url)


def test_addresses_are_stored_encrypted_and_masked(engine: Engine, settings: Settings) -> None:
    vault = Vault(settings.secret_keys)
    with Session(engine) as db:
        assert notifications.configured_urls(db, settings, vault) == []
        assert notifications.save_urls(db, vault, f"{NTFY}\n{GOTIFY}", actor="t") == 2
        db.commit()
        raw = settings_store.get(db, notifications.URLS_SETTING)
        assert raw is None  # encrypted (value_enc), never in clear
        assert notifications.configured_urls(db, settings, vault) == [NTFY, GOTIFY]
        assert notifications.stored_url_count(db, vault) == 2
        line = redact(f"posting to {GOTIFY} with token AbCdEf0123456789xyz")
        assert "AbCdEf0123456789xyz" not in line
        with pytest.raises(notifications.NotificationError):
            notifications.save_urls(db, vault, "  ", actor="t")
        notifications.clear_urls(db, vault, actor="t")
        db.commit()
        assert notifications.configured_urls(db, settings, vault) == []


def test_environment_addresses_win(engine: Engine, base_env: dict[str, str]) -> None:
    env = load_settings({**base_env, "PAPERWOOB_APPRISE_URLS": f"{NTFY} {GOTIFY}"})
    with Session(engine) as db:
        assert notifications.urls_locked(env)
        assert notifications.configured_urls(db, env, Vault(env.secret_keys)) == [NTFY, GOTIFY]


def test_event_choices(engine: Engine) -> None:
    with Session(engine) as db:
        assert notifications.enabled_events(db) == set(notifications.DEFAULT_EVENTS)
        assert Event.IMPORT_SUMMARY not in notifications.enabled_events(db)
        notifications.save_events(db, [Event.IMPORT_SUMMARY], 1, actor="t")
        assert notifications.enabled_events(db) == {Event.IMPORT_SUMMARY}
        assert notifications.failure_threshold(db) == 2  # bounded
        notifications.save_events(db, [], 500, actor="t")
        assert notifications.enabled_events(db) == set()
        assert notifications.failure_threshold(db) == 50


# ---------------------------------------------------------- detection


def _account(db: Session, settings: Settings, name: str) -> Account:
    account = AccountService(db, Vault(settings.secret_keys)).create(
        name, "paperwoob_fake", {"login": name.lower()}
    )
    db.commit()
    return account


def test_events_are_detected_once(engine: Engine, settings: Settings) -> None:
    with Session(engine) as db:
        bank = _account(db, settings, "Bank")
        bank.status = AccountStatus.LOGIN_REQUIRED  # before the first check
        db.commit()
        assert detect(db, settings) == []  # first call: state recorded only

        assert detect(db, settings) == []
        bank.status = AccountStatus.OK
        db.commit()
        assert detect(db, settings) == []
        bank.status = AccountStatus.LOGIN_REQUIRED
        db.commit()
        found = detect(db, settings)
        assert [(m.event, m.title, m.path) for m in found] == [
            (Event.LOGIN_REQUIRED, "Bank: login required", f"/accounts/{bank.id}")
        ]
        # A manual run finding the same problem again: no second message.
        bank.status = AccountStatus.SYNCING
        db.commit()
        assert detect(db, settings) == []
        bank.status = AccountStatus.LOGIN_REQUIRED
        db.commit()
        assert detect(db, settings) == []

        bank.status = AccountStatus.OK
        bank.consecutive_failures = 3
        db.commit()
        assert [m.event for m in detect(db, settings)] == [Event.REPEATED_FAILURES]
        bank.consecutive_failures = 4
        db.commit()
        assert detect(db, settings) == []

        bank.status = AccountStatus.INVALID_CREDENTIALS
        db.commit()
        assert [m.event for m in detect(db, settings)] == [Event.ACCOUNT_BLOCKED]


def test_alerts_updates_and_imports(engine: Engine, settings: Settings) -> None:
    with Session(engine) as db:
        account = _account(db, settings, "Energy")
        detect(db, settings)
        settings_store.raise_alert(db, TAMPERED_ALERT, "module_tampered", "bouygues")
        settings_store.raise_alert(db, KEYRING_ALERT, "https://updates.woob.tech/", "x")
        db.add(
            Module(
                name="ameli",
                installed_version="202611010000",
                available_version="202611200000",
                update_policy=ModuleUpdatePolicy.NOTIFY,
                status=ModuleStatus.UPDATE_AVAILABLE,
            )
        )
        finished = datetime.now(UTC)
        db.add(
            Run(
                account_id=account.id,
                trigger=RunTrigger.SCHEDULE,
                mode=RunMode.NORMAL,
                status=RunStatus.SUCCEEDED,
                finished_at=finished,
                counters={"imported": 3},
            )
        )
        db.commit()
        later = finished + timedelta(seconds=30)
        found = detect(db, settings, now=later)
        assert sorted(m.event for m in found) == sorted(
            [
                Event.MODULE_PROBLEM,
                Event.KEYRING_REFUSED,
                Event.MODULE_UPDATES,
                Event.IMPORT_SUMMARY,
            ]
        )
        summary = next(m for m in found if m.event is Event.IMPORT_SUMMARY)
        assert summary.title == "Energy: 3 documents imported"
        update = next(m for m in found if m.event is Event.MODULE_UPDATES)
        assert update.body == "ameli"
        db.commit()
        assert detect(db, settings, now=later + timedelta(minutes=1)) == []
        # The same alert raised again (daily check): not notified twice.
        settings_store.raise_alert(db, TAMPERED_ALERT, "module_tampered", "bouygues")
        assert detect(db, settings, now=later + timedelta(minutes=2)) == []


def test_notifier_sends_enabled_events_without_personal_data(
    engine: Engine, base_env: dict[str, str]
) -> None:
    settings = load_settings({**base_env, "PAPERWOOB_BASE_URL": "https://pw.example.org"})
    vault = Vault(settings.secret_keys)
    sent = Sent()
    notifier = Notifier(settings, engine, vault, sender=sent)
    with Session(engine) as db:
        account = _account(db, settings, "Phone")
        notifier.check_now()
        account.status = AccountStatus.ACTION_NEEDED
        account.status_message = "Dear Jane Doe, please accept the new terms (IBAN FR76...)"
        db.commit()
        assert notifier.check_now() == []  # no address: nothing sent
        assert sent.calls == []

        account.status = AccountStatus.OK
        db.commit()
        notifier.check_now()
        notifications.save_urls(db, vault, NTFY, actor="t")
        account.status = AccountStatus.ACTION_NEEDED
        db.commit()
        assert [m.event for m in notifier.check_now()] == [Event.ACCOUNT_BLOCKED]
        urls, title, body, warning = sent.calls[-1]
        assert urls == [NTFY] and warning
        assert title == "Phone: action needed on the website"
        assert f"https://pw.example.org/accounts/{account.id}" in body
        assert "Jane" not in title + body and "IBAN" not in title + body

        # Disabled event: recorded, not sent.
        notifications.save_events(db, [Event.LOGIN_REQUIRED], 3, actor="t")
        account.status = AccountStatus.MODULE_ERROR
        db.commit()
        assert notifier.check_now() == []
        assert len(sent.calls) == 1

        # Several events: one notification, in the interface language.
        settings_store.set_value(db, notifications.LANGUAGE_SETTING, "fr")
        notifications.save_events(db, notifications.DEFAULT_EVENTS, 3, actor="t")
        other = _account(db, settings, "Water")
        account.status = AccountStatus.LOGIN_REQUIRED
        other.status = AccountStatus.LOGIN_REQUIRED
        db.commit()
        assert len(notifier.check_now()) == 2
        _, title, body, _ = sent.calls[-1]
        assert title == "paperwoob : 2 événements"
        assert "Phone : connexion requise" in body and "Water : connexion requise" in body
    notifier.shutdown()


def test_test_notification(engine: Engine, settings: Settings) -> None:
    vault = Vault(settings.secret_keys)
    with Session(engine) as db:
        assert not notifications.send_test(db, settings, vault, Sent())
        notifications.save_urls(db, vault, NTFY, actor="t")
        sent = Sent()
        assert notifications.send_test(db, settings, vault, sent)
        assert sent.calls[0][1] == "paperwoob test notification"
        assert not notifications.send_test(db, settings, vault, Sent(result=False))

        def broken(*_: object) -> bool:
            raise RuntimeError("network down")

        assert not notifications.send_test(db, settings, vault, broken)


@pytest.mark.parametrize(
    "url",
    [
        # Python and Apprise disagree on '#' and ';': both readings are checked.
        "discord://1234567/abcdefghijk#x?template=/etc/hosts",
        "discord://1234567/abcdefghijk?avatar=no;template=/etc/hosts",
        "vapid://user@example.com/x?subfile=data/subs.json",
        "mailtos://u:p@mail.example.org?pgppub=key.asc",
    ],
)
def test_file_reading_addresses_are_refused_as_apprise_reads_them(url: str) -> None:
    with pytest.raises(notifications.NotificationError, match="file or a template"):
        notifications.validate_urls(url)


@pytest.mark.parametrize(
    "url",
    [
        "gotifys://gotify.example.org/AbCdEf0123456789xyz?verify=no",
        "ntfys://ntfy.example.org/topic?verify=False",
        "jsons://hooks.example.org/?verify=0",
    ],
)
def test_addresses_without_tls_verification_are_refused(url: str) -> None:
    with pytest.raises(notifications.NotificationError, match="verify=no"):
        notifications.validate_urls(url)


def test_environment_addresses_follow_the_same_rules(base_env: dict[str, str]) -> None:
    from paperwoob.config import ConfigError
    from paperwoob.server import _check_notification_urls

    good = load_settings({**base_env, "PAPERWOOB_APPRISE_URLS": NTFY})
    _check_notification_urls(good)
    bad = load_settings({**base_env, "PAPERWOOB_APPRISE_URLS": f"{GOTIFY}?verify=no"})
    with pytest.raises(ConfigError, match="PAPERWOOB_APPRISE_URLS") as refused:
        _check_notification_urls(bad)
    assert "AbCdEf0123456789xyz" not in str(refused.value)


def test_unknown_stored_events_are_ignored(engine: Engine) -> None:
    with Session(engine) as db:
        settings_store.set_value(
            db, notifications.EVENTS_SETTING, '["login_required", "from_a_newer_version"]'
        )
        assert notifications.enabled_events(db) == {Event.LOGIN_REQUIRED}


def test_failed_deliveries_are_tried_again(engine: Engine, settings: Settings) -> None:
    vault = Vault(settings.secret_keys)
    down = Sent(result=False)
    notifier = Notifier(settings, engine, vault, sender=down)
    with Session(engine) as db:
        account = _account(db, settings, "Phone")
        account_id = account.id
        notifications.save_urls(db, vault, NTFY, actor="t")
        db.commit()
        notifier.check_now()
        account.status = AccountStatus.LOGIN_REQUIRED
        db.commit()
    assert notifier.check_now() == [] and len(down.calls) == 1
    assert notifier.check_now() == [] and len(down.calls) == 2  # same event again
    notifier.sender = Sent()
    assert [m.event for m in notifier.check_now()] == [Event.LOGIN_REQUIRED]
    assert notifier.check_now() == []
    # A service down for good: given up after a few attempts.
    with Session(engine) as db:
        stored = db.get(Account, account_id)
        assert stored is not None
        stored.status = AccountStatus.INVALID_CREDENTIALS
        db.commit()
    notifier.sender = down
    for _ in range(notifications.MAX_ATTEMPTS):
        notifier.check_now()
    calls = len(down.calls)
    notifier.check_now()
    assert len(down.calls) == calls  # recorded: not sent again
    notifier.shutdown()
