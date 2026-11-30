"""J3: interface pages, generated account form, background synchronisation,
history, escaping of external data and translations."""

from __future__ import annotations

import re
import shutil
import sys
import time
from collections.abc import Iterator
from contextlib import ExitStack
from pathlib import Path

import pytest
import respx
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from conftest import FAKE_MODULES, TotpClock
from fake_paperless import BASE, TOKEN, FakePaperless
from paperwoob.accounts import AccountService
from paperwoob.config import Settings, load_settings
from paperwoob.db.models import (
    Account,
    AuditLog,
    Document,
    Module,
    PendingInteraction,
    Run,
    WebSession,
)
from paperwoob.enums import AccountStatus, DocumentStatus, ModuleStatus, RunStatus
from paperwoob.module_paths import installed_modules_dir
from paperwoob.modules.integrity import integrity_manifest
from paperwoob.paperless.client import PaperlessClient
from paperwoob.paperless.target import resolve_target
from paperwoob.sync.paperless_sink import PaperlessSink
from paperwoob.sync.runner import SyncRunner
from paperwoob.sync.sinks import Sink
from paperwoob.vault import Vault
from paperwoob.web.app import create_app
from web_helpers import Browser, strong_password

PAGES = (
    "/",
    "/accounts",
    "/accounts/new",
    "/history",
    "/runs",
    "/modules",
    "/settings",
    "/security",
    "/security/audit",
    "/security/password",
)


@pytest.fixture
def paperless() -> Iterator[FakePaperless]:
    fake = FakePaperless()
    with respx.mock(assert_all_called=False) as router:
        fake.install(router)
        yield fake


@pytest.fixture
def web_settings(base_env: dict[str, str]) -> Settings:
    return load_settings(
        {**base_env, "PAPERWOOB_PAPERLESS_URL": BASE, "PAPERWOOB_PAPERLESS_TOKEN": TOKEN}
    )


@pytest.fixture
def web_engine(web_settings: Settings) -> Iterator[Engine]:
    from paperwoob.db.engine import create_db_engine
    from paperwoob.db.migrate import upgrade_to_head

    engine = create_db_engine(web_settings.database_path)
    upgrade_to_head(engine)
    yield engine
    engine.dispose()


@pytest.fixture
def installed(web_settings: Settings, web_engine: Engine) -> Path:
    """The fake module, installed (with its manifest) where the interface looks."""
    target = installed_modules_dir(web_settings) / "paperwoob_fake"
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(
        FAKE_MODULES / "paperwoob_fake", target, ignore=shutil.ignore_patterns("__pycache__")
    )
    with Session(web_engine) as db:
        db.add(
            Module(
                name="paperwoob_fake",
                installed_version="202611300000",
                integrity_manifest=integrity_manifest(target),
                status=ModuleStatus.UP_TO_DATE,
            )
        )
        db.commit()
    return target


@pytest.fixture
def runner(web_settings: Settings, web_engine: Engine) -> Iterator[SyncRunner]:
    vault = Vault(web_settings.secret_keys)

    def sink(stack: ExitStack) -> Sink:
        with Session(web_engine) as db:
            target = resolve_target(web_settings, db, vault)
        assert target is not None
        client = stack.enter_context(PaperlessClient(target))
        return PaperlessSink(client, sleep=lambda _s: None)

    value = SyncRunner(web_settings, web_engine, vault, sink_factory=sink)
    yield value
    value.shutdown()


@pytest.fixture
def ui(
    web_settings: Settings,
    web_engine: Engine,
    runner: SyncRunner,
    paperless: FakePaperless,
    installed: Path,
    totp_clock: TotpClock,
) -> Iterator[Browser]:
    browser = Browser(create_app(web_settings, web_engine, runner=runner))
    browser.totp_code = totp_clock.code
    browser.password = strong_password()  # type: ignore[attr-defined]
    browser.setup_admin("admin", browser.password)  # type: ignore[attr-defined]
    browser.get("/setup/done")
    yield browser
    # A failed test must not leave a run waiting ten minutes for an answer.
    browser.services.interactions.cancel_all()


def _account(engine: Engine, settings: Settings, name: str, login: str) -> int:
    with Session(engine) as db:
        account = AccountService(db, Vault(settings.secret_keys)).create(
            name, "paperwoob_fake", {"login": login, "password": "pw-" + login}
        )
        db.commit()
        return account.id


# ---------------------------------------------------------- pages


def test_every_page_renders(ui: Browser) -> None:
    for path in PAGES:
        response = ui.get(path)
        assert response.status_code == 200, path
        assert response.headers["content-type"].startswith("text/html")
        # ES-26: no inline script or style anywhere.
        assert "<script>" not in response.text
        assert " style=" not in response.text
        assert "<style" not in response.text
        assert 'aria-current="page"' in response.text or path == "/accounts/new"


def test_static_assets_are_served_with_their_type(ui: Browser) -> None:
    css = ui.get("/static/css/app.css?v=1")
    assert css.status_code == 200
    assert css.headers["content-type"].startswith("text/css")
    assert "max-age" in css.headers["cache-control"]
    js = ui.get("/static/vendor/htmx-2.0.11.min.js")
    assert js.headers["content-type"].startswith(("text/javascript", "application/javascript"))
    font = ui.get("/static/fonts/atkinson-hyperlegible-next-latin-wght-normal.woff2")
    assert font.status_code == 200
    assert ui.get("/static/../app.py").status_code == 404


def test_vendored_htmx_is_the_verified_release() -> None:
    import hashlib

    path = Path(__file__).resolve().parents[1] / "src/paperwoob/web/static/vendor"
    digest = hashlib.sha256((path / "htmx-2.0.11.min.js").read_bytes()).hexdigest()
    # Checked against the npm registry integrity of htmx.org 2.0.11 (see CHANGELOG).
    assert digest == "d6fdc75f204e6bdefa99b69bf1e6d4ac69b8a364f77929f45c13476b4000f717"


def test_unknown_page_is_a_404_page(ui: Browser) -> None:
    response = ui.get("/does-not-exist")
    assert response.status_code == 404
    assert "Page not found." in response.text


# ---------------------------------------------------------- account creation (EF-10, WM-30..35)


def test_generated_form_follows_the_module(ui: Browser) -> None:
    page = ui.get("/accounts/new")
    assert "paperwoob_fake" in page.text
    form = ui.get("/accounts/new?module=paperwoob_fake")
    assert form.status_code == 200
    text = form.text
    assert 'name="p-login"' in text and 'name="p-password"' in text
    assert 'type="password"' in text
    # WM-31: transient values never appear.
    assert "p-otp" not in text and "p-request_information" not in text
    # WM-32: optional parameters are folded in the advanced section.
    advanced = text.split('<details class="disclosure">', 1)[1]
    assert 'name="p-delay"' in advanced
    # WM-33: the secret offers both storage modes.
    assert 'name="mode-password" value="ask"' in text


def test_add_account_test_then_save(ui: Browser, web_engine: Engine, fake_login: str) -> None:
    ui.get("/accounts/new?module=paperwoob_fake")
    base = {
        "module": "paperwoob_fake",
        "name": "Fake <b>operator</b>",
        "p-login": fake_login,
        "mode-password": "stored",
        "doc_types": ["bill", "payslip"],
        "initial_import": "all",
    }
    bad = ui.post("/accounts/new", {**base, "p-password": "wrong-password", "action": "test"})
    assert bad.status_code == 200
    assert "Login failed" in bad.text
    good = ui.post("/accounts/new", {**base, "p-password": "pw-" + fake_login, "action": "test"})
    assert "Login succeeded" in good.text
    # EF-11: the secret is never sent back to the browser.
    assert "pw-" + fake_login not in good.text
    draft = re.search(r'name="draft" value="([^"]+)"', good.text)
    assert draft
    # Saving reuses the secret typed before the test, without retyping it.
    saved = ui.post(
        "/accounts/new", {**base, "p-password": "", "draft": draft.group(1), "action": "save"}
    )
    assert saved.status_code == 303, saved.text[:2000]
    with Session(web_engine) as db:
        account = db.scalar(select(Account))
        assert account is not None
        assert account.doc_types == ["bill", "payslip"]
        assert account.config_enc and ("pw-" + fake_login).encode() not in account.config_enc
        assert db.scalar(select(AuditLog).where(AuditLog.event == "account.created"))
    detail = ui.get(saved.headers["location"])
    assert detail.status_code == 200
    # ES-28: external and user data is escaped.
    assert "Fake &lt;b&gt;operator&lt;/b&gt;" in detail.text
    assert "<b>operator</b>" not in detail.text


def test_required_and_module_rules_are_enforced(ui: Browser) -> None:
    ui.get("/accounts/new?module=paperwoob_fake")
    base = {
        "module": "paperwoob_fake",
        "name": "X",
        "mode-password": "stored",
        "doc_types": ["bill"],
        "action": "save",
    }
    missing = ui.post("/accounts/new", {**base, "p-login": "", "p-password": ""})
    assert missing.status_code == 400
    assert "This field is required." in missing.text
    # The module's regular expression is evaluated in a worker, not here.
    refused = ui.post("/accounts/new", {**base, "p-login": "a b", "p-password": "secret-value"})
    assert refused.status_code == 400
    assert "The module refuses this value." in refused.text
    number = ui.post(
        "/accounts/new", {**base, "p-login": "abc", "p-password": "x" * 8, "p-documents": "many"}
    )
    assert "Enter a whole number." in number.text


# ---------------------------------------------------------- synchronisation (EF-31, EF-34)


def test_sync_now_runs_in_the_background(
    ui: Browser,
    web_engine: Engine,
    web_settings: Settings,
    runner: SyncRunner,
    paperless: FakePaperless,
    fake_login: str,
) -> None:
    account_id = _account(web_engine, web_settings, "Operator", fake_login)
    ui.get(f"/accounts/{account_id}")
    response = ui.post(f"/accounts/{account_id}/sync")
    assert response.headers["location"].endswith("msg=sync_started")
    assert runner.wait_idle(60)
    with Session(web_engine) as db:
        account = db.get(Account, account_id)
        assert account is not None and account.status is AccountStatus.OK
        statuses = {d.status for d in db.scalars(select(Document))}
        assert statuses == {DocumentStatus.IMPORTED}
        run_id = db.scalar(select(Run.id))
    assert paperless.uploads
    page = ui.get(f"/accounts/{account_id}")
    assert "Imported" in page.text
    assert f"{BASE}/documents/" in page.text
    history = ui.get(f"/history?account={account_id}&status=imported")
    assert history.status_code == 200
    assert history.text.count('class="badge badge-success"') >= 3
    assert ui.get(f"/runs/{run_id}").status_code == 200
    assert ui.get("/").status_code == 200


def test_simulation_writes_its_plan_in_the_log(
    ui: Browser,
    web_engine: Engine,
    web_settings: Settings,
    runner: SyncRunner,
    paperless: FakePaperless,
    fake_login: str,
) -> None:
    account_id = _account(web_engine, web_settings, "Operator", fake_login)
    ui.get(f"/accounts/{account_id}")
    assert ui.post(f"/accounts/{account_id}/simulate").status_code == 303
    assert runner.wait_idle(60)
    assert not paperless.uploads
    with Session(web_engine) as db:
        run = db.scalar(select(Run))
        assert run is not None
        assert "would import:" in (run.log or "")
    page = ui.get(f"/runs/{run.id}")
    assert "would import:" in page.text


def test_secrets_asked_at_each_connection(
    ui: Browser,
    web_engine: Engine,
    web_settings: Settings,
    runner: SyncRunner,
    fake_login: str,
) -> None:
    with Session(web_engine) as db:
        account = AccountService(db, Vault(web_settings.secret_keys)).create(
            "Asked", "paperwoob_fake", {"login": fake_login}, {"password": "ask"}
        )
        db.commit()
        account_id = account.id
    ui.get(f"/accounts/{account_id}")
    response = ui.post(f"/accounts/{account_id}/sync")
    assert response.headers["location"] == f"/accounts/{account_id}/sync"
    ui.get(response.headers["location"])
    started = ui.post(f"/accounts/{account_id}/sync", {"secret-password": "pw-" + fake_login})
    assert started.headers["location"].endswith("msg=sync_started")
    assert runner.wait_idle(60)
    with Session(web_engine) as db:
        assert db.get(Account, account_id).status is AccountStatus.OK  # type: ignore[union-attr]


# ---------------------------------------------------------- classification (EF-21..23)


def test_title_preview_and_classification(
    ui: Browser,
    web_engine: Engine,
    web_settings: Settings,
    paperless: FakePaperless,
    fake_login: str,
) -> None:
    account_id = _account(web_engine, web_settings, "Operator", fake_login)
    page = ui.get(f"/accounts/{account_id}")
    assert "Telecom" in page.text  # live Paperless list (EF-22)
    preview = ui.post(
        f"/accounts/{account_id}/preview",
        {"title": "{account} {label.__class__}"},
        headers={"HX-Request": "true"},
    )
    assert preview.status_code == 200
    assert 'id="title-preview"' in preview.text
    assert "__class__" not in preview.text.split("field-error", 1)[0]
    ok = ui.post(f"/accounts/{account_id}/preview", {"title": "{account} – {date:%Y}"})
    assert "Operator" in ok.text
    saved = ui.post(
        f"/accounts/{account_id}/classification",
        {
            "correspondent": "1",
            "document_type": "2",
            "tags": ["1"],
            "title": "{account}",
            "new_tags": "Fresh tag",
        },
    )
    assert saved.status_code == 303
    assert ("tags", {"name": "Fresh tag", "matching_algorithm": 0}) in paperless.created_objects
    with Session(web_engine) as db:
        mapping = db.get(Account, account_id).mapping  # type: ignore[union-attr]
    assert mapping["correspondent"] == 1 and mapping["document_type"] == 2
    assert len(mapping["tags"]) == 2 and mapping["title"] == "{account}"
    bad = ui.post(f"/accounts/{account_id}/classification", {"title": "{label.__class__}"})
    assert bad.status_code == 400


# ---------------------------------------------------------- history (EF-62)


def test_retry_and_ignore(
    ui: Browser, web_engine: Engine, web_settings: Settings, fake_login: str
) -> None:
    account_id = _account(web_engine, web_settings, "Operator", fake_login)
    with Session(web_engine) as db:
        db.add_all(
            [
                Document(
                    account_id=account_id,
                    label="Broken",
                    remote_id="1",
                    status=DocumentStatus.FAILED_PERMANENT,
                    attempts=5,
                ),
                Document(
                    account_id=account_id,
                    label="Unwanted",
                    remote_id="2",
                    status=DocumentStatus.FAILED_TRANSIENT,
                ),
            ]
        )
        db.commit()
        broken, unwanted = (d.id for d in db.scalars(select(Document).order_by(Document.id)))
    ui.get("/history")
    assert (
        ui.post(f"/history/{broken}/retry", {"back": "/history?status=failed_permanent"}).headers[
            "location"
        ]
        == "/history?status=failed_permanent&msg=retried"
    )
    ui.get("/history")
    assert (
        ui.post(f"/history/{unwanted}/ignore", {"back": "https://evil.example/"}).headers[
            "location"
        ]
        == "/history?msg=ignored"
    )
    with Session(web_engine) as db:
        assert db.get(Document, broken).status is DocumentStatus.FAILED_TRANSIENT  # type: ignore[union-attr]
        assert db.get(Document, broken).attempts == 0  # type: ignore[union-attr]
        assert db.get(Document, unwanted).status is DocumentStatus.SKIPPED  # type: ignore[union-attr]


def test_history_filters_are_validated(ui: Browser) -> None:
    for query in ("status=bogus", "type=<script>", "start=yesterday", "account=1%20OR%201=1"):
        response = ui.get("/history?" + query)
        assert response.status_code == 200
        assert "<script>" not in response.text


# ---------------------------------------------------------- deletion (EF-12, ES-24)


def test_deleting_an_account_needs_reauthentication_and_its_name(
    ui: Browser,
    web_engine: Engine,
    web_settings: Settings,
    fake_login: str,
) -> None:
    account_id = _account(web_engine, web_settings, "Operator", fake_login)
    with Session(web_engine) as db:
        from paperwoob.db.models import WebSession

        for row in db.scalars(select(WebSession)):
            row.reauth_at = None
        db.commit()
    first = ui.get(f"/accounts/{account_id}/delete")
    assert first.headers["location"].startswith("/reauth")
    ui.get(first.headers["location"])
    back = ui.post("/reauth", {"password": ui.password, "next": f"/accounts/{account_id}/delete"})  # type: ignore[attr-defined]
    page = ui.get(back.headers["location"])
    assert page.status_code == 200
    wrong = ui.post(f"/accounts/{account_id}/delete", {"confirm_name": "Other"})
    assert "error=name" in wrong.headers["location"]
    ui.get(f"/accounts/{account_id}/delete")
    done = ui.post(
        f"/accounts/{account_id}/delete", {"confirm_name": "Operator", "keep_history": "on"}
    )
    assert done.headers["location"] == "/accounts?msg=deleted"
    with Session(web_engine) as db:
        assert db.get(Account, account_id) is None


# ---------------------------------------------------------- settings and translations (EF-65)


def test_settings_show_environment_values_locked(ui: Browser) -> None:
    page = ui.get("/settings")
    assert f'value="{BASE}" readonly' in page.text
    assert TOKEN not in page.text


def test_type_table_is_saved(ui: Browser, web_engine: Engine) -> None:
    from paperwoob.db.models import TypeMapping

    ui.get("/settings")
    response = ui.post(
        "/settings/classification",
        {"system_tag": "paperwoob", "type-bill": "1", "type-payslip": "2", "year_tag": "on"},
    )
    assert response.status_code == 303
    with Session(web_engine) as db:
        table = {r.woob_type: r.paperless_document_type_id for r in db.scalars(select(TypeMapping))}
    assert table == {"bill": 1, "payslip": 2}


def test_interface_in_french(ui: Browser) -> None:
    ui.get("/settings")
    assert ui.post("/settings/language", {"language": "fr"}).status_code == 303
    page = ui.get("/")
    assert '<html lang="fr">' in page.text
    assert "Tableau de bord" in page.text
    ui.get("/settings")
    ui.post("/settings/language", {"language": "en"})
    assert "Dashboard" in ui.get("/").text


def test_synchronise_all(
    ui: Browser,
    web_engine: Engine,
    web_settings: Settings,
    runner: SyncRunner,
    paperless: FakePaperless,
    fake_login: str,
) -> None:
    first = _account(web_engine, web_settings, "First", fake_login)
    second = _account(web_engine, web_settings, "Second", fake_login + "b")
    with Session(web_engine) as db:
        disabled = db.get(Account, second)
        assert disabled is not None
        disabled.enabled = False
        db.commit()
    ui.get("/")
    response = ui.post("/accounts/sync-all")
    assert response.headers["location"] == "/?msg=sync_all_started"
    assert runner.wait_idle(60)
    with Session(web_engine) as db:
        assert db.get(Account, first).last_run_at is not None  # type: ignore[union-attr]
        assert db.get(Account, second).last_run_at is None  # type: ignore[union-attr]


# ---------------------------------------------------------- diagnostic (spec 4.7, ES-24)


def test_diagnostic_needs_reauthentication_and_is_downloaded_once(
    ui: Browser,
    web_engine: Engine,
    web_settings: Settings,
    runner: SyncRunner,
    fake_login: str,
) -> None:
    import io
    import zipfile

    from paperwoob.db.models import WebSession

    account_id = _account(web_engine, web_settings, "Operator", fake_login)
    page = f"/accounts/{account_id}/diagnostic"
    assert page in ui.get(f"/accounts/{account_id}").text
    with Session(web_engine) as db:
        for row in db.scalars(select(WebSession)):
            row.reauth_at = None
        db.commit()
    first = ui.get(page)
    assert first.headers["location"].startswith("/reauth")
    assert ui.post(page, {}).headers["location"].startswith("/reauth")
    ui.get(first.headers["location"])
    ui.post("/reauth", {"password": ui.password, "next": page})  # type: ignore[attr-defined]

    form = ui.get(page)
    assert "personal data" in form.text and "Start the diagnostic" in form.text
    started = ui.post(page, {})
    assert started.headers["location"] == page + "?msg=diagnostic_started"
    assert runner.wait_idle(60)

    ready = ui.get(page)
    assert "Download the archive" in ready.text
    download = ui.post(page + "/download", {})
    assert download.status_code == 200
    assert download.headers["content-type"] == "application/zip"
    assert download.headers["cache-control"] == "no-store"
    assert "attachment;" in download.headers["content-disposition"]
    with zipfile.ZipFile(io.BytesIO(download.content)) as archive:
        assert "summary.json" in archive.namelist()
        assert ("pw-" + fake_login).encode() not in b"".join(
            archive.read(name) for name in archive.namelist()
        )
    again = ui.post(page + "/download", {})
    assert again.headers["location"] == page + "?msg=diagnostic_gone"
    with Session(web_engine) as db:
        events = {e for e in db.scalars(select(AuditLog.event))}
        assert {"account.diagnostic_started", "account.diagnostic_downloaded"} <= events
        run = db.scalars(select(Run).where(Run.account_id == account_id)).one()
        assert run.mode.value == "diagnostic"


# ---------------------------------------------------------- bug report (WM-61)


def test_module_error_offers_a_bug_report_without_personal_data(
    ui: Browser, web_engine: Engine, web_settings: Settings, runner: SyncRunner, fake_login: str
) -> None:
    with Session(web_engine) as db:
        account = AccountService(db, Vault(web_settings.secret_keys)).create(
            "Broken",
            "paperwoob_fake",
            {"login": fake_login, "password": "pw-" + fake_login, "scenario": "crash"},
        )
        db.commit()
        account_id = account.id
    assert runner.submit("Broken") is not None
    assert runner.wait_idle(60)
    detail = ui.get(f"/accounts/{account_id}")
    assert "Prepare a bug report for woob" in detail.text
    page = ui.get(f"/accounts/{account_id}/bug-report")
    assert page.status_code == 200
    assert "https://gitlab.com/woob/woob/-/issues" in page.text
    assert "paperwoob_fake" in page.text and "KeyError" in page.text
    assert fake_login not in page.text and "pw-" not in page.text
    assert "readonly" in page.text


# ---------------------------------------------------------- module page and review (WM-21, WM-34)


def test_module_page_lists_parameters_and_review_fields_stand_out(
    ui: Browser, web_engine: Engine, web_settings: Settings, fake_login: str
) -> None:
    page = ui.get("/modules/paperwoob_fake").text
    assert "Parameters" in page and "Login" in page and "Documents" in page
    assert "Bill" in page or "bill" in page.lower()
    assert "https://gitlab.com/woob/woob/-/issues" in page

    account_id = _account(web_engine, web_settings, "Operator", fake_login)
    with Session(web_engine) as db:
        account = db.get(Account, account_id)
        assert account is not None
        account.needs_review = True
        account.review_fields = ["region"]
        db.commit()
    form = ui.get(f"/accounts/{account_id}/edit").text
    assert "New or changed by the last module update" in form


# ---------------------------------------------------------- schedules (EF-30, EF-65)


def test_global_and_account_schedules(
    ui: Browser, web_engine: Engine, web_settings: Settings, fake_login: str
) -> None:
    page = ui.get("/settings").text
    assert 'name="schedule" value="0 6 * * 1"' in page
    bad = ui.post("/settings/schedule", {"schedule": "every monday"})
    assert bad.status_code == 400 and "not a valid cron expression" in bad.text
    ui.get("/settings")
    assert (
        ui.post("/settings/schedule", {"schedule": "30 7 * * 1-5"})
        .headers["location"]
        .startswith("/settings?msg=schedule")
    )
    assert 'value="30 7 * * 1-5"' in ui.get("/settings").text

    account_id = _account(web_engine, web_settings, "Operator", fake_login)
    detail = ui.get(f"/accounts/{account_id}").text
    assert 'placeholder="30 7 * * 1-5"' in detail
    wrong = ui.post(f"/accounts/{account_id}/schedule", {"schedule": "0 6 1 * 1"})
    assert wrong.status_code == 400
    ui.get(f"/accounts/{account_id}")
    saved = ui.post(f"/accounts/{account_id}/schedule", {"schedule": "0 9 * * 6"})
    assert saved.headers["location"] == f"/accounts/{account_id}?msg=schedule"
    with Session(web_engine) as db:
        account = db.get(Account, account_id)
        assert account is not None and account.schedule == "0 9 * * 6"
    ui.get(f"/accounts/{account_id}")
    ui.post(f"/accounts/{account_id}/schedule", {"schedule": ""})
    with Session(web_engine) as db:
        account = db.get(Account, account_id)
        assert account is not None and account.schedule is None


# ---------------------------------------------------------- notifications (EF-70, EF-71)


def test_notification_settings(
    ui: Browser, web_engine: Engine, web_settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    from paperwoob import notifications

    url = "gotifys://gotify.example.org/AbCdEf0123456789xyz"
    page = ui.get("/settings").text
    assert "No address yet." in page and "Send a test" not in page
    bad = ui.post("/settings/notifications/urls", {"urls": "json://h/?template=/data/x"})
    assert bad.status_code == 400 and "are refused" in bad.text
    ui.get("/settings")
    saved = ui.post("/settings/notifications/urls", {"urls": url})
    assert saved.headers["location"] == "/settings?msg=notify_urls#notifications"
    page = ui.get("/settings").text
    assert "1 address saved, never shown again." in page
    assert "AbCdEf0123456789xyz" not in page  # never sent back to the browser

    ui.post(
        "/settings/notifications/events",
        {"event": ["login_required", "import_summary", "bogus"], "threshold": "5"},
    )
    with Session(web_engine) as db:
        assert notifications.enabled_events(db) == {
            notifications.Event.LOGIN_REQUIRED,
            notifications.Event.IMPORT_SUMMARY,
        }
        assert notifications.failure_threshold(db) == 5

    sent: list[str] = []

    def deliver(urls: list[str], title: str, body: str, warning: bool = True) -> bool:
        sent.append(title)
        return True

    monkeypatch.setattr(notifications, "deliver", deliver)
    ui.get("/settings")
    result = ui.post("/settings/notifications/test", {})
    assert "Test notification sent." in result.text and sent == ["paperwoob test notification"]
    for _ in range(6):
        ui.get("/settings")
        last = ui.post("/settings/notifications/test", {})
    assert last.status_code == 429  # ES-23

    with Session(web_engine) as db:
        for row in db.scalars(select(WebSession)):
            row.reauth_at = None
        db.commit()
    ui.get("/settings")
    removal = ui.post("/settings/notifications/urls/remove", {})
    assert removal.headers["location"].startswith("/reauth")  # ES-24


# ---------------------------------------------------------- interactive login (EF-51, EF-52)


def _login_panel(ui: Browser, account_id: int, wanted: str, run_id: int = 0) -> str:
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        panel = ui.get(f"/accounts/{account_id}/login/panel?run={run_id}").text
        if wanted in panel:
            return panel
        time.sleep(0.1)
    raise AssertionError(f"{wanted!r} never shown")


def test_interactive_login_with_a_code(
    ui: Browser,
    web_engine: Engine,
    web_settings: Settings,
    runner: SyncRunner,
    paperless: FakePaperless,
    fake_login: str,
) -> None:
    sys.path.insert(0, str(FAKE_MODULES))
    from paperwoob_fake.module import expected_otp

    with Session(web_engine) as db:
        account = AccountService(db, Vault(web_settings.secret_keys)).create(
            "Payroll",
            "paperwoob_fake",
            {"login": fake_login, "password": "pw-" + fake_login, "scenario": "otp"},
        )
        account.status = AccountStatus.LOGIN_REQUIRED
        db.commit()
        account_id = account.id
    page = ui.get(f"/accounts/{account_id}").text
    assert f'action="/accounts/{account_id}/login"' in page and "Synchronise now" not in page
    started = ui.post(f"/accounts/{account_id}/login")
    location = started.headers["location"]
    assert re.fullmatch(rf"/accounts/{account_id}/login\?run=\d+", location)
    run_id = int(location.rsplit("=", 1)[1])
    window = ui.get(location).text
    assert 'role="dialog"' in window and '<div class="shell" inert>' in window

    panel = _login_panel(ui, account_id, "Message from the website", run_id)
    assert "Code received by SMS" in panel and "The question expires at" in panel
    interaction = re.search(rf'action="/accounts/{account_id}/login/(\d+)"', panel)
    assert interaction is not None
    ui.get(location)
    code = expected_otp(fake_login)
    sent = ui.post(
        f"/accounts/{account_id}/login/{interaction[1]}",
        {"answer-0": code, "run": str(run_id)},
    )
    assert sent.headers["location"] == location
    assert runner.wait_idle(60)
    done = ui.get(f"/accounts/{account_id}/login/panel?run={run_id}").text
    assert "Connected" in done and "hx-trigger" not in done
    with Session(web_engine) as db:
        account = db.get(Account, account_id)
        assert account is not None and account.status is AccountStatus.OK
        assert db.scalar(select(func.count()).select_from(PendingInteraction)) == 0
        details = " ".join(str(a.details) for a in db.scalars(select(AuditLog)))
        assert code not in details  # answers are never stored
        events = set(db.scalars(select(AuditLog.event)))
        assert {"account.login_started", "account.login_answered"} <= events


def test_interactive_login_cancelled(
    ui: Browser,
    web_engine: Engine,
    web_settings: Settings,
    runner: SyncRunner,
    paperless: FakePaperless,
    fake_login: str,
) -> None:
    with Session(web_engine) as db:
        account = AccountService(db, Vault(web_settings.secret_keys)).create(
            "Bank",
            "paperwoob_fake",
            {"login": fake_login, "password": "pw-" + fake_login, "scenario": "app_validation"},
        )
        db.commit()
        account_id = account.id
    page = ui.get(f"/accounts/{account_id}").text
    assert "Interactive login" in page
    run_id = int(ui.post(f"/accounts/{account_id}/login").headers["location"].rsplit("=", 1)[1])
    # While the run connects, polling swaps nothing (focus kept).
    waiting = ui.get(f"/accounts/{account_id}/login/panel?run={run_id}&key=running-0")
    assert waiting.status_code in (200, 204)
    panel = _login_panel(ui, account_id, "I have validated", run_id)
    assert "mobile application" in panel
    interaction = re.search(rf'action="/accounts/{account_id}/login/(\d+)"', panel)
    assert interaction is not None
    ui.get(f"/accounts/{account_id}/login")
    ui.post(f"/accounts/{account_id}/login/{interaction[1]}/cancel", {"run": str(run_id)})
    assert runner.wait_idle(60)
    done = ui.get(f"/accounts/{account_id}/login/panel?run={run_id}").text
    assert "Not connected" in done and "Login cancelled." in done and "Try again" in done
    with Session(web_engine) as db:
        account = db.get(Account, account_id)
        assert account is not None and account.status is AccountStatus.LOGIN_REQUIRED


def test_login_window_shows_its_own_run(
    ui: Browser,
    web_engine: Engine,
    web_settings: Settings,
    runner: SyncRunner,
    paperless: FakePaperless,
    fake_login: str,
) -> None:
    """A temporary failure keeps the account's status (OK): the window must
    still say the login did not succeed."""
    with Session(web_engine) as db:
        account = AccountService(db, Vault(web_settings.secret_keys)).create(
            "Down",
            "paperwoob_fake",
            {"login": fake_login, "password": "pw-" + fake_login, "scenario": "unavailable"},
        )
        account.status = AccountStatus.OK
        db.commit()
        account_id = account.id
    ui.get(f"/accounts/{account_id}")
    location = ui.post(f"/accounts/{account_id}/login").headers["location"]
    assert runner.wait_idle(60)
    run_id = location.rsplit("=", 1)[1]
    done = ui.get(f"/accounts/{account_id}/login/panel?run={run_id}&key=running-0")
    assert done.status_code == 200
    assert "Not connected" in done.text and "Connected</h2>" not in done.text
    with Session(web_engine) as db:
        account = db.get(Account, account_id)
        assert account is not None and account.status is AccountStatus.OK
        assert db.get(Run, int(run_id)).status is RunStatus.FAILED  # type: ignore[union-attr]
