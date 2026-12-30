"""J4 step 7: the woob modules page (Figma 8:114, WM-10..34, ES-24)."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass

import pytest
import respx
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from conftest import TotpClock
from module_repo import FakeRepository, FakeVerifier
from paperwoob.config import Settings, load_settings
from paperwoob.db.engine import create_db_engine
from paperwoob.db.migrate import upgrade_to_head
from paperwoob.db.models import Account, AuditLog, Module, Repository, WebSession
from paperwoob.enums import ModuleStatus, ModuleUpdatePolicy
from paperwoob.module_paths import installed_modules_dir
from paperwoob.modules import gpg
from paperwoob.storage import prepare_data_dir
from paperwoob.web.app import create_app
from paperwoob.web.routes.modules_pages import fingerprint_groups
from web_helpers import Browser, strong_password

OFFICIAL = "https://updates.woob.tech/3/main/"
OLD = "202502281228"
NEW = "202611300000"


@dataclass
class Web:
    ui: Browser
    settings: Settings
    engine: Engine
    repo: FakeRepository
    router: respx.MockRouter


def _make(
    base_env: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    totp_clock: TotpClock,
    extra: dict[str, str],
) -> Iterator[Web]:
    repo = FakeRepository(base=OFFICIAL)
    repo.add("bouygues", OLD, capabilities=("CapDocument",))
    repo.add("paste", OLD, capabilities=("CapPaste",))
    repo.add("future", OLD, woob_spec="~=4.0")
    settings = load_settings({**base_env, "PAPERWOOB_WOOB_KEYRING_FINGERPRINT": repo.pin, **extra})
    prepare_data_dir(settings.data_dir)
    engine = create_db_engine(settings.database_path)
    upgrade_to_head(engine)
    verifier = FakeVerifier()
    monkeypatch.setattr(gpg.GpgvVerifier, "locate", classmethod(lambda cls, *_a: verifier))
    with respx.mock(assert_all_called=False) as router:
        router.route(host="updates.woob.tech").mock(side_effect=repo.handle)
        ui = Browser(create_app(settings, engine))
        ui.totp_code = totp_clock.code
        ui.password = strong_password()  # type: ignore[attr-defined]
        ui.setup_admin("admin", ui.password)  # type: ignore[attr-defined]
        ui.get("/setup/done")
        yield Web(ui, settings, engine, repo, router)
    engine.dispose()


@pytest.fixture
def web(
    base_env: dict[str, str], monkeypatch: pytest.MonkeyPatch, totp_clock: TotpClock
) -> Iterator[Web]:
    yield from _make(
        base_env, monkeypatch, totp_clock, {"PAPERWOOB_ALLOW_CUSTOM_REPOSITORIES": "true"}
    )


def _module(web: Web, name: str = "bouygues") -> Module:
    with Session(web.engine) as db:
        module = db.get(Module, name)
        assert module is not None
        db.expunge(module)
        return module


def _forget_reauth(web: Web) -> None:
    with Session(web.engine) as db:
        for row in db.scalars(select(WebSession)):
            row.reauth_at = None
        db.commit()


def test_catalogue_install_update_freeze_rollback(web: Web) -> None:
    ui = web.ui
    page = ui.get("/modules")
    assert page.status_code == 200
    assert "Official woob repository" in page.text and "Not checked yet" in page.text
    assert "No module installed yet" in page.text

    assert ui.post("/modules/check").headers["location"] == "/modules?msg=checked"
    checked = ui.get("/modules?msg=checked")
    assert "Signature verified with the expected keyring" in checked.text
    catalogue = ui.get("/modules?tab=catalogue").text
    assert "bouygues" in catalogue and ">paste<" not in catalogue  # documents only
    assert "Needs a newer image" in catalogue  # future: woob_spec ~=4.0
    assert ">paste<" in ui.get("/modules?tab=catalogue&all=1").text
    assert "bouygues" not in ui.get("/modules?tab=catalogue&q=zzz").text

    installed = ui.post("/modules/bouygues/install")
    assert installed.headers["location"] == "/modules/bouygues?msg=installed"
    detail = ui.get(installed.headers["location"])
    assert "Restore the installed version" in detail.text
    assert (installed_modules_dir(web.settings) / "bouygues" / "__init__.py").is_file()

    # An update shows up after a check and is applied from the header button.
    web.repo.add("bouygues", NEW, marker="v2")
    web.repo.update += 1
    ui.post("/modules/check")
    listing = ui.get("/modules").text
    assert "Update bouygues" in listing and "version-new" in listing
    updated = ui.post("/modules/update")
    assert updated.headers.get("location") == "/modules?msg=updated"
    assert _module(web).installed_version == NEW

    # Freeze from the module page, unfreeze from the list.
    ui.get("/modules/bouygues")
    ui.post("/modules/bouygues/policy", {"policy": "frozen"})
    listing = ui.get("/modules").text
    assert "Frozen" in listing and "Unfreeze" in listing
    ui.post("/modules/bouygues/policy", {"policy": "inherit", "back": "list"})
    assert _module(web).update_policy is ModuleUpdatePolicy.INHERIT

    # Roll back (offline) from the module page: the module ends up frozen.
    assert "Go back to 2025-02-28 12:28" in ui.get("/modules/bouygues").text
    back = ui.post("/modules/bouygues/rollback")
    assert back.headers["location"] == "/modules/bouygues?msg=rolled_back"
    module = _module(web)
    assert (module.installed_version, module.update_policy) == (OLD, ModuleUpdatePolicy.FROZEN)
    history = ui.get("/modules").text
    assert "bouygues back to 2025-02-28 12:28" in history


def test_altered_module_is_shown_and_restored(web: Web) -> None:
    ui = web.ui
    ui.post("/modules/check")
    ui.post("/modules/bouygues/install")
    (installed_modules_dir(web.settings) / "bouygues" / "module.py").write_text("# altered\n")
    page = ui.get("/modules").text
    assert "Altered" in page and "Repair" in page
    assert "was altered and cannot be used" in page
    assert _module(web).status is ModuleStatus.TAMPERED
    assert "differ from its signed version" in ui.get("/modules/bouygues").text
    restored = ui.post("/modules/bouygues/restore")
    assert restored.headers["location"] == "/modules/bouygues?msg=restored"
    assert _module(web).status is ModuleStatus.UP_TO_DATE


def test_code_changes_need_a_recent_reauthentication(web: Web) -> None:
    ui = web.ui
    ui.post("/modules/check")
    ui.get("/modules")
    _forget_reauth(web)
    with Session(web.engine) as db:
        db.add(
            Module(name="frozen", installed_version=OLD, update_policy=ModuleUpdatePolicy.FROZEN)
        )
        db.commit()
    unfreeze = ui.post("/modules/frozen/policy", {"policy": "inherit"})
    assert unfreeze.headers["location"].startswith("/reauth")  # ES-24
    for path in (
        "/modules/bouygues/install",
        "/modules/update",
        "/modules/bouygues/rollback",
        "/modules/bouygues/restore",
        "/modules/bouygues/remove",
        "/modules/repositories",
    ):
        response = ui.post(path, {})
        assert response.status_code in {302, 303}, path
        assert response.headers["location"].startswith("/reauth"), path
    # Checking and policies do not change code: no re-authentication.
    assert ui.post("/modules/check").headers["location"] == "/modules?msg=checked"
    saved = ui.post("/modules/policy", {"policy": "notify"})
    assert saved.headers["location"] == "/modules?msg=policy_saved"
    assert 'aria-pressed="true">Notify only' in ui.get("/modules").text


def test_operation_errors_are_shown(web: Web, caplog: pytest.LogCaptureFixture) -> None:
    ui = web.ui
    ui.post("/modules/check")
    ui.get("/modules")
    failed = ui.post("/modules/future/install")
    assert failed.status_code == 409
    assert "The operation failed" in failed.text and "another woob version" in failed.text
    assert any("another woob version" in r.getMessage() for r in caplog.records)
    web.repo.keyring = b"replaced keyring"
    refused = ui.post("/modules/check")
    assert refused.status_code == 502
    assert "keyring refused" in refused.text
    assert "Last check failed" in ui.get("/modules").text


def test_a_refused_repository_keeps_the_form_and_is_logged(
    web: Web, caplog: pytest.LogCaptureFixture
) -> None:
    ui = web.ui
    web.router.route(host="git.example").respond(404)

    def refused(address: str) -> tuple[str, str]:
        caplog.clear()
        page = ui.post("/modules/repositories", {"url": address, "priority": "20"})
        assert page.status_code == 400
        assert 'name="priority" value="20"' in page.text
        return page.text, "\n".join(r.getMessage() for r in caplog.records)

    # The page of a git repository is not a woob repository.
    page, log = refused("https://git.example/me/store")
    assert "trusted.gpg: HTTP 404" in page
    assert 'name="url" value="https://git.example/me/store"' in page
    assert "repository not added: 'https://git.example/me/store/trusted.gpg: HTTP 404'" in log

    # An address may hold credentials: its refusal is logged without it.
    password = strong_password()
    _, log = refused(f"https://me:{password}@git.example/")
    assert "repository not added: not an https:// address" in log
    assert password not in log and "git.example" not in log

    page, log = refused(OFFICIAL)
    assert "already in the list" in page and "already in the list" in log

    # Control characters give an error, not a server error nor a forged line.
    page, log = refused("https://git.example/\x1b[31m/")
    assert "the address is invalid" in page and "\x1b" not in log

    # The typed address is escaped.
    page, _ = refused('http://"><script>alert(1)</script>')
    assert "<script>alert(1)" not in page


def test_third_party_repositories(web: Web) -> None:
    ui = web.ui
    other = FakeRepository(base="https://other.example/woob/")
    other.add("extra", OLD)
    web.router.route(host="other.example").mock(side_effect=other.handle)
    page = ui.get("/modules?tab=repositories")
    assert OFFICIAL in page.text and "Check its keyring" in page.text
    bad = ui.post("/modules/repositories", {"url": "http://other.example/woob/"})
    assert bad.status_code == 400 and "https:// address" in bad.text

    # WM-12: the presented keyring is shown, then pinned on explicit confirmation.
    preview = ui.post("/modules/repositories", {"url": other.base, "priority": "20"})
    assert preview.status_code == 200
    assert " ".join(fingerprint_groups(other.pin)[:2]) in preview.text
    assert "I checked this fingerprint" in preview.text
    unconfirmed = ui.post(
        "/modules/repositories", {"url": other.base, "priority": "20", "fingerprint": other.pin}
    )
    assert "Confirm that you checked" in unconfirmed.text
    added = ui.post(
        "/modules/repositories",
        {"url": other.base, "priority": "20", "fingerprint": other.pin, "confirm": "on"},
    )
    assert added.headers["location"] == "/modules?tab=repositories&msg=repository_added"
    assert "extra" in ui.get("/modules?tab=catalogue&all=1").text
    with Session(web.engine) as db:
        repo = db.scalars(select(Repository).where(Repository.url == other.base)).one()
        assert (repo.priority, repo.keyring_fingerprint) == (20, other.pin)
        assert db.scalar(select(AuditLog).where(AuditLog.event == "repository.added"))
        repo_id = repo.id

    # WM-11, WM-14: type, module count, editable priority.
    tab = ui.get("/modules?tab=repositories").text
    assert "Signed" in tab and f'id="prio-{repo_id}"' in tab
    saved = ui.post(f"/modules/repositories/{repo_id}/priority", {"priority": "-5"})
    assert saved.headers["location"].endswith("msg=repository_saved")
    with Session(web.engine) as db:
        assert db.get(Repository, repo_id).priority == -5  # type: ignore[union-attr]

    # A keyring changed after the confirmation is refused.
    other.keyring = b"another keyring"
    ui.get("/modules?tab=repositories")
    removed = ui.post(f"/modules/repositories/{repo_id}/remove")
    assert removed.headers["location"].endswith("msg=repository_removed")
    assert "extra" not in ui.get("/modules?tab=catalogue&all=1").text


@pytest.fixture
def locked_web(
    base_env: dict[str, str], monkeypatch: pytest.MonkeyPatch, totp_clock: TotpClock
) -> Iterator[Web]:
    yield from _make(base_env, monkeypatch, totp_clock, {"PAPERWOOB_WOOB_UPDATE_POLICY": "off"})


def test_environment_locks_what_it_sets(locked_web: Web) -> None:
    ui = locked_web.ui
    page = ui.get("/modules").text
    assert "Set by PAPERWOOB_WOOB_UPDATE_POLICY." in page
    assert "disabled>" in page
    refused = ui.post("/modules/policy", {"policy": "auto"})
    assert refused.status_code == 409
    tab = ui.get("/modules?tab=repositories").text
    assert "Third-party repositories are disabled" in tab
    assert ui.post("/modules/repositories", {"url": OFFICIAL}).status_code == 403


def test_updates_wait_for_running_workers_and_failing_accounts_run_again(web: Web) -> None:
    from paperwoob.accounts import AccountService
    from paperwoob.enums import AccountStatus
    from paperwoob.modules.integrity import modules_in_use
    from paperwoob.modules.management import accounts_to_relaunch
    from paperwoob.vault import Vault

    ui = web.ui
    ui.post("/modules/check")
    ui.post("/modules/bouygues/install")
    with Session(web.engine) as db:
        service = AccountService(db, Vault(web.settings.secret_keys))
        broken = service.create("Broken", "bouygues", {"login": "x"})
        asking = service.create("Asking", "bouygues", {}, {"password": "ask"})
        broken.status = asking.status = AccountStatus.MODULE_ERROR
        db.commit()
        assert accounts_to_relaunch(db, ["bouygues"]) == ["Broken"]
    web.repo.add("bouygues", NEW, marker="v2")
    web.repo.update += 1
    ui.post("/modules/check")
    ui.get("/modules")
    # WM-25: a worker using the modules (here held by hand) blocks the update.
    with Session(web.engine) as db, modules_in_use(web.settings, "bouygues", session=db):
        busy = ui.post("/modules/bouygues/update")
    assert busy.status_code == 409 and "using the modules" in busy.text
    assert _module(web).installed_version == OLD
    ui.get("/modules")
    assert ui.post("/modules/bouygues/update").headers["location"].endswith("msg=updated")


def test_alterations_and_refused_keyrings_raise_alerts(web: Web) -> None:
    from paperwoob.accounts import AccountService
    from paperwoob.enums import AccountStatus
    from paperwoob.vault import Vault

    ui = web.ui
    ui.post("/modules/check")
    ui.post("/modules/bouygues/install")
    with Session(web.engine) as db:
        AccountService(db, Vault(web.settings.secret_keys)).create("Mobile", "bouygues", {})
        db.commit()
    (installed_modules_dir(web.settings) / "bouygues" / "module.py").write_text("# altered\n")
    ui.get("/modules")
    with Session(web.engine) as db:
        account = db.scalars(select(Account).where(Account.name == "Mobile")).one()
        assert account.status is AccountStatus.MODULE_TAMPERED  # WM-26: at once
    dashboard = ui.get("/").text
    assert "A woob module was altered" in dashboard and "Repair the modules" in dashboard
    assert "Reinstall from the repository" in ui.get("/modules/bouygues").text
    ui.post("/modules/bouygues/restore")
    ui.get("/modules")
    assert "A woob module was altered" not in ui.get("/").text

    web.repo.keyring = b"replaced keyring"
    ui.post("/modules/check")
    dashboard = ui.get("/").text
    assert "presented another keyring" in dashboard and OFFICIAL in dashboard
    assert 'class="dot dot-alert"' in dashboard


def test_account_creation_installs_its_module(web: Web) -> None:
    ui = web.ui
    ui.post("/modules/check")
    chooser = ui.get("/accounts/new").text
    assert "their module is installed when you choose them" in chooser
    assert 'value="bouygues"' in chooser and 'value="paste"' not in chooser
    page = ui.get("/accounts/new?module=bouygues")
    assert "Install the module bouygues" in page.text
    done = ui.post("/modules/bouygues/install", {"next": "/accounts/new?module=bouygues"})
    assert done.headers["location"] == "/accounts/new?module=bouygues"
    assert _module(web).installed_version == OLD
    # Any other "next" is ignored.
    other = ui.post("/modules/bouygues/install", {"next": "https://evil.example/"})
    assert other.headers["location"] == "/modules/bouygues?msg=installed"


def test_catalogue_statuses_icons_and_dashboard_count(web: Web) -> None:
    import zlib

    ui = web.ui
    ui.post("/modules/check")
    ui.post("/modules/bouygues/install")
    web.repo.add("bouygues", NEW, marker="v2")
    web.repo.update += 1
    ui.post("/modules/check")
    catalogue = ui.get("/modules?tab=catalogue").text
    assert "Update available" in catalogue and "Needs a newer image" in catalogue
    assert "Not installed" in ui.get("/modules?tab=catalogue&all=1").text
    assert "1 update available" in ui.get("/").text

    def png(width: int) -> bytes:
        ihdr = width.to_bytes(4, "big") + (16).to_bytes(4, "big") + b"\x08\x06\x00\x00\x00"
        chunk = b"IHDR" + ihdr
        return (
            b"\x89PNG\r\n\x1a\n"
            + len(ihdr).to_bytes(4, "big")
            + chunk
            + zlib.crc32(chunk).to_bytes(4, "big")
        )

    web.repo.signatures["bouygues.png"] = png(16)
    web.repo.signatures["future.png"] = png(4096)  # too large: refused
    web.repo.signatures["paste.png"] = b"<svg onload=alert(1)>"
    icon = ui.get("/modules/bouygues/icon")
    assert icon.status_code == 200
    assert icon.headers["content-type"] == "image/png"
    assert icon.headers["x-content-type-options"] == "nosniff"
    # Refused icons give a transparent pixel (no broken image on the page).
    for refused in ("future", "paste"):
        placeholder = ui.get(f"/modules/{refused}/icon")
        assert placeholder.status_code == 200 and placeholder.content != icon.content
        assert b"svg" not in placeholder.content and len(placeholder.content) < 100
    assert ui.get("/modules/unknown/icon").status_code == 404


@pytest.fixture
def unsigned_web(
    base_env: dict[str, str], monkeypatch: pytest.MonkeyPatch, totp_clock: TotpClock
) -> Iterator[Web]:
    yield from _make(
        base_env, monkeypatch, totp_clock, {"PAPERWOOB_ALLOW_UNSIGNED_REPOSITORIES": "true"}
    )


def test_unsigned_modules_keep_a_permanent_warning(unsigned_web: Web) -> None:
    for path in ("/", "/modules", "/accounts", "/settings"):
        assert "Unsigned woob modules are allowed" in unsigned_web.ui.get(path).text, path


def test_account_ids_are_not_revealed_before_login(web: Web) -> None:
    from web_helpers import Browser as Anonymous

    visitor = Anonymous(web.ui.app)
    for path in ("/accounts/1", "/accounts/9999", "/accounts/9999/diagnostic"):
        response = visitor.get(path)
        assert response.status_code in {302, 303}, path
