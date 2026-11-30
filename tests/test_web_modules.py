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
from paperwoob.db.models import AuditLog, Module, Repository, WebSession
from paperwoob.enums import ModuleStatus, ModuleUpdatePolicy
from paperwoob.module_paths import installed_modules_dir
from paperwoob.modules import gpg
from paperwoob.storage import prepare_data_dir
from paperwoob.web.app import create_app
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
    assert "Needs another woob" in catalogue  # future: woob_spec ~=4.0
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


def test_operation_errors_are_shown(web: Web) -> None:
    ui = web.ui
    ui.post("/modules/check")
    ui.get("/modules")
    failed = ui.post("/modules/future/install")
    assert failed.status_code == 409
    assert "The operation failed" in failed.text and "another woob version" in failed.text
    web.repo.keyring = b"replaced keyring"
    refused = ui.post("/modules/check")
    assert refused.status_code == 502
    assert "keyring refused" in refused.text
    assert "Last check failed" in ui.get("/modules").text


def test_third_party_repositories(web: Web) -> None:
    ui = web.ui
    other = FakeRepository(base="https://other.example/woob/")
    other.add("extra", OLD)
    web.router.route(host="other.example").mock(side_effect=other.handle)
    page = ui.get("/modules?tab=repositories")
    assert OFFICIAL in page.text and "Add the repository" in page.text
    bad = ui.post(
        "/modules/repositories", {"url": "http://other.example/woob/", "fingerprint": "abc"}
    )
    assert bad.status_code == 400
    assert "https:// address" in bad.text and "64 hexadecimal" in bad.text
    ui.get("/modules?tab=repositories")
    added = ui.post(
        "/modules/repositories",
        {"url": other.base, "fingerprint": other.pin, "priority": "20"},
    )
    assert added.headers["location"] == "/modules?tab=repositories&msg=repository_added"
    assert "extra" in ui.get("/modules?tab=catalogue&all=1").text
    with Session(web.engine) as db:
        repo = db.scalars(select(Repository).where(Repository.url == other.base)).one()
        assert (repo.priority, repo.keyring_fingerprint) == (20, other.pin)
        assert db.scalar(select(AuditLog).where(AuditLog.event == "repository.added"))
        repo_id = repo.id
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
