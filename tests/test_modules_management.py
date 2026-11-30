"""J4 step 4: integrity checks, update policies, freeze, rollback, restore, removal."""

from __future__ import annotations

import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest
import respx
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from module_repo import BASE, FakeRepository, FakeVerifier
from paperwoob.accounts import AccountService
from paperwoob.config import Settings, UpdatePolicy, load_settings
from paperwoob.db.models import AuditLog, Module, ModuleEvent, Repository
from paperwoob.enums import (
    AccountStatus,
    ModuleEventKind,
    ModuleStatus,
    ModuleUpdatePolicy,
    RepositoryKind,
)
from paperwoob.module_paths import installed_modules_dir
from paperwoob.modules.catalogue import refresh_repository
from paperwoob.modules.installer import ModuleInstallError, archive_path, install_module
from paperwoob.modules.integrity import ModuleTamperedError, verified_module_dir, verify_installed
from paperwoob.modules.management import (
    effective_policy,
    global_policy,
    remove_module,
    restore_module,
    rollback_module,
    set_global_policy,
    set_update_policy,
    update_modules,
)
from paperwoob.modules.repository import RepositoryUntrustedError
from paperwoob.sandbox import landlock
from paperwoob.storage import WoobPaths, prepare_data_dir
from paperwoob.sync.engine import SyncEngine
from paperwoob.sync.sinks import LocalDirectorySink
from paperwoob.vault import Vault

OLD = "202502281228"
NEW = "202611300000"
OFFICIAL = "https://updates.woob.tech/3/main/"


@pytest.fixture
def settings(base_env: dict[str, str]) -> Settings:
    """The fake repository is a third-party one: custom repositories allowed."""
    return load_settings({**base_env, "PAPERWOOB_ALLOW_CUSTOM_REPOSITORIES": "true"})


@pytest.fixture
def router(settings: Settings) -> Iterator[tuple[FakeRepository, respx.MockRouter]]:
    prepare_data_dir(settings.data_dir)
    fake = FakeRepository()
    with respx.mock(assert_all_called=False) as mock:
        mock.route(host="repo.example").mock(side_effect=fake.handle)
        yield fake, mock


@pytest.fixture
def repo(router: tuple[FakeRepository, respx.MockRouter]) -> FakeRepository:
    return router[0]


@pytest.fixture
def session(engine: Engine, repo: FakeRepository) -> Iterator[Session]:
    with Session(engine) as db:
        db.add(Repository(url=BASE, kind=RepositoryKind.SIGNED, keyring_fingerprint=repo.pin))
        # The official repository exists but is disabled: no real network in tests.
        db.add(Repository(url=OFFICIAL, kind=RepositoryKind.SIGNED, enabled=False))
        db.commit()
        yield db


@pytest.fixture
def verifier() -> FakeVerifier:
    return FakeVerifier()


def _install(
    session: Session,
    settings: Settings,
    verifier: FakeVerifier,
    repo: FakeRepository,
    name: str = "bouygues",
    version: str = OLD,
    marker: str = "v1",
    **kwargs: object,
) -> None:
    repo.add(name, version, marker=marker, **kwargs)
    repo.update += 1
    repository = session.scalars(select(Repository).where(Repository.url == BASE)).one()
    refresh_repository(session, settings, repository, actor="test", verifier=verifier)
    install_module(session, settings, name, actor="test", verifier=verifier)


def _module(session: Session, name: str = "bouygues") -> Module:
    session.expire_all()
    module = session.get(Module, name)
    assert module is not None
    return module


# --------------------------------------------------------------------------- integrity


@pytest.mark.parametrize("change", ["modified", "added-bytecode", "removed", "directory-gone"])
def test_altered_modules_are_refused_until_restored(
    session: Session,
    settings: Settings,
    repo: FakeRepository,
    verifier: FakeVerifier,
    change: str,
) -> None:
    _install(session, settings, verifier, repo)
    target = installed_modules_dir(settings) / "bouygues"
    assert verified_module_dir(settings, "bouygues", session=session) == target.parent
    original = (target / "module.py").read_bytes()
    if change == "modified":
        (target / "module.py").write_text("import os  # injected\n")
    elif change == "added-bytecode":
        (target / "__pycache__").mkdir()
        (target / "__pycache__" / "module.cpython-313.pyc").write_bytes(b"\x00")
    elif change == "removed":
        (target / "module.py").unlink()
    else:
        (target / "module.py").unlink()
        (target / "__init__.py").unlink()
        (target / "pages" / "__init__.py").unlink()
        (target / "pages").rmdir()
        target.rmdir()

    with pytest.raises(ModuleTamperedError, match="bouygues"):
        verified_module_dir(settings, "bouygues", session=session)
    module = _module(session)
    assert module.status is ModuleStatus.TAMPERED
    # Detected once: a second check adds no event.
    with pytest.raises(ModuleTamperedError):
        verified_module_dir(settings, "bouygues")
    events = session.scalars(
        select(ModuleEvent).where(ModuleEvent.event == ModuleEventKind.INTEGRITY_FAILURE)
    ).all()
    assert len(events) == 1
    assert session.scalar(select(AuditLog).where(AuditLog.event == "module.integrity_failure"))

    if change == "modified":
        # Putting the file back is not enough: the module must be restored.
        (target / "module.py").write_bytes(original)
        with pytest.raises(ModuleTamperedError):
            verified_module_dir(settings, "bouygues", session=session)

    result = restore_module(session, settings, "bouygues", actor="test", verifier=verifier)
    assert (result.event, result.to_version) == (ModuleEventKind.INSTALL, OLD)
    assert _module(session).status is ModuleStatus.UP_TO_DATE
    assert verify_installed(session, settings, actor="test").ok


def test_unexpected_entries_block_every_worker(
    session: Session, settings: Settings, repo: FakeRepository, verifier: FakeVerifier
) -> None:
    _install(session, settings, verifier, repo)
    package_init = installed_modules_dir(settings) / "__init__.py"
    package_init.write_text("import os\n")
    with pytest.raises(ModuleTamperedError, match=r"unexpected entries: __init__\.py"):
        verified_module_dir(settings, "bouygues", session=session)
    assert _module(session).status is ModuleStatus.UP_TO_DATE  # the module itself is intact
    package_init.unlink()
    assert verified_module_dir(settings, "bouygues", session=session)


def test_a_tampered_module_fails_the_synchronisation(
    session: Session,
    settings: Settings,
    repo: FakeRepository,
    verifier: FakeVerifier,
    tmp_path: Path,
) -> None:
    _install(session, settings, verifier, repo)
    vault = Vault(settings.secret_keys)
    AccountService(session, vault).create("phone", "bouygues", {"login": "someone"})
    session.commit()
    (installed_modules_dir(settings) / "bouygues" / "module.py").write_text("# altered\n")
    engine = session.get_bind()
    assert isinstance(engine, Engine)
    report = SyncEngine(settings, engine, vault, LocalDirectorySink(tmp_path)).sync("phone")
    assert report.error is not None
    assert report.error.kind.value == "module_tampered"
    session.expire_all()
    account = AccountService(session, vault).get("phone")
    assert account.status is AccountStatus.MODULE_TAMPERED


# --------------------------------------------------------------------------- rollback


def test_rollback_goes_back_offline_and_freezes(
    router: tuple[FakeRepository, respx.MockRouter],
    session: Session,
    settings: Settings,
    verifier: FakeVerifier,
) -> None:
    repo, mock = router
    _install(session, settings, verifier, repo)
    _install(session, settings, verifier, repo, version=NEW, marker="v2")
    target = installed_modules_dir(settings) / "bouygues"
    assert "v2" in (target / "module.py").read_text()

    calls = len(mock.calls)
    result = rollback_module(session, settings, "bouygues", actor="admin", verifier=verifier)
    assert len(mock.calls) == calls  # no network: kept archive and stored keyring
    assert (result.event, result.from_version, result.to_version) == (
        ModuleEventKind.ROLLBACK,
        NEW,
        OLD,
    )
    assert "v1" in (target / "module.py").read_text()
    module = _module(session)
    # No way to "roll back" to the faulty version afterwards.
    assert (module.installed_version, module.previous_version) == (OLD, None)
    assert module.update_policy is ModuleUpdatePolicy.FROZEN
    assert module.status is ModuleStatus.UPDATE_AVAILABLE
    assert verify_installed(session, settings, actor="test").ok
    paths = WoobPaths.under(settings.data_dir)
    assert not archive_path(paths, "bouygues", NEW).is_file()
    assert module.previous_version_archive is None
    with pytest.raises(ModuleInstallError, match="no previous version"):
        rollback_module(session, settings, "bouygues", actor="admin", verifier=verifier)

    # Frozen: neither a manual installation nor an update brings NEW back.
    with pytest.raises(ModuleInstallError, match="frozen"):
        install_module(session, settings, "bouygues", actor="admin", verifier=verifier)
    report = update_modules(
        session, settings, actor="admin", honour_policies=False, verifier=verifier
    )
    assert report.updated == []
    assert report.pending == [("bouygues", OLD, NEW, "frozen")]


def test_rollback_needs_a_verified_previous_archive(
    session: Session, settings: Settings, repo: FakeRepository, verifier: FakeVerifier
) -> None:
    _install(session, settings, verifier, repo)
    with pytest.raises(ModuleInstallError, match="no previous version"):
        rollback_module(session, settings, "bouygues", actor="t", verifier=verifier)
    _install(session, settings, verifier, repo, version=NEW, marker="v2")
    archive = archive_path(WoobPaths.under(settings.data_dir), "bouygues", OLD)
    archive.write_bytes(archive.read_bytes() + b"tampered")
    with pytest.raises(RepositoryUntrustedError):
        rollback_module(session, settings, "bouygues", actor="t", verifier=verifier)
    assert _module(session).installed_version == NEW
    archive.unlink()
    with pytest.raises(ModuleInstallError, match="not kept"):
        rollback_module(session, settings, "bouygues", actor="t", verifier=verifier)


# --------------------------------------------------------------------------- policies


def test_effective_policies() -> None:
    module = Module(name="x", update_policy=ModuleUpdatePolicy.INHERIT)
    assert effective_policy(module, UpdatePolicy.AUTO) == "auto"
    assert effective_policy(module, UpdatePolicy.OFF) == "off"
    module.update_policy = ModuleUpdatePolicy.NOTIFY
    assert effective_policy(module, UpdatePolicy.OFF) == "notify"
    module.update_policy = ModuleUpdatePolicy.FROZEN
    assert effective_policy(module, UpdatePolicy.AUTO) == "frozen"


def test_global_policy_follows_the_environment_first(
    engine: Engine, settings: Settings, base_env: dict[str, str]
) -> None:
    with Session(engine) as db:
        assert not settings.woob_update_policy_locked
        assert global_policy(db, settings) is UpdatePolicy.AUTO
        set_global_policy(db, settings, UpdatePolicy.NOTIFY, actor="admin")
        assert global_policy(db, settings) is UpdatePolicy.NOTIFY
        locked = load_settings({**base_env, "PAPERWOOB_WOOB_UPDATE_POLICY": "off"})
        assert locked.woob_update_policy_locked
        assert global_policy(db, locked) is UpdatePolicy.OFF
        with pytest.raises(ModuleInstallError, match="PAPERWOOB_WOOB_UPDATE_POLICY"):
            set_global_policy(db, locked, UpdatePolicy.AUTO, actor="admin")


def test_automatic_updates_follow_the_policies(
    session: Session, settings: Settings, repo: FakeRepository, verifier: FakeVerifier
) -> None:
    _install(session, settings, verifier, repo, "bouygues")
    _install(session, settings, verifier, repo, "orange")
    set_update_policy(session, "orange", ModuleUpdatePolicy.NOTIFY, actor="admin")
    assert session.scalar(select(AuditLog).where(AuditLog.event == "module.policy"))
    repo.add("bouygues", NEW, marker="v2")
    repo.add("orange", NEW, marker="v2")
    repo.update += 1

    report = update_modules(
        session, settings, actor="auto-update", honour_policies=True, verifier=verifier
    )
    assert [(r.name, r.to_version) for r in report.updated] == [("bouygues", NEW)]
    assert report.pending == [("orange", OLD, NEW, "notify")]
    assert report.errors == []
    assert _module(session, "orange").status is ModuleStatus.UPDATE_AVAILABLE

    # An administrator's request updates everything that is not frozen.
    report = update_modules(
        session, settings, actor="admin", honour_policies=False, verifier=verifier
    )
    assert [(r.name, r.event) for r in report.updated] == [("orange", ModuleEventKind.UPDATE)]


def test_no_automatic_check_when_everything_is_off(
    router: tuple[FakeRepository, respx.MockRouter],
    engine: Engine,
    base_env: dict[str, str],
    verifier: FakeVerifier,
) -> None:
    off = load_settings({**base_env, "PAPERWOOB_WOOB_UPDATE_POLICY": "off"})
    with Session(engine) as db:
        db.add(Module(name="bouygues", installed_version=OLD))
        db.commit()
        report = update_modules(
            db, off, actor="auto-update", honour_policies=True, verifier=verifier
        )
    assert report.skipped
    assert not router[1].calls


# --------------------------------------------------------------------------- removal


def test_removal_is_refused_while_needed(
    session: Session, settings: Settings, repo: FakeRepository, verifier: FakeVerifier
) -> None:
    _install(session, settings, verifier, repo, "franceconnect")
    _install(session, settings, verifier, repo, "ameli", dependencies=("franceconnect",))
    with pytest.raises(ModuleInstallError, match="needed by: ameli"):
        remove_module(session, settings, "franceconnect", actor="admin")
    AccountService(session, Vault(settings.secret_keys)).create("health", "ameli", {})
    session.commit()
    with pytest.raises(ModuleInstallError, match="used by: health"):
        remove_module(session, settings, "ameli", actor="admin")


def test_removal(
    session: Session, settings: Settings, repo: FakeRepository, verifier: FakeVerifier
) -> None:
    _install(session, settings, verifier, repo)
    remove_module(session, settings, "bouygues", actor="admin")
    assert not (installed_modules_dir(settings) / "bouygues").exists()
    assert not (WoobPaths.under(settings.data_dir).archives / "bouygues").exists()
    assert session.get(Module, "bouygues") is None
    event = session.scalars(select(ModuleEvent).order_by(ModuleEvent.id.desc())).first()
    assert event is not None
    assert (event.event, event.from_version) == (ModuleEventKind.REMOVE, OLD)
    assert verify_installed(session, settings, actor="test").ok
    with pytest.raises(ModuleInstallError, match="not installed"):
        remove_module(session, settings, "bouygues", actor="admin")


# --------------------------------------------------------------------------- confined gpgv


def _confined(mode: str, writable: Path, *readable: Path, command: list[str]) -> int:
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "paperwoob.sandbox.confined_exec",
            mode,
            str(writable),
            *(str(p) for p in readable),
            "--",
            *command,
        ],
        capture_output=True,
        check=False,
        timeout=60,
    ).returncode


def test_confined_launcher(tmp_path: Path) -> None:
    allowed, secret, home = tmp_path / "allowed", tmp_path / "secret", tmp_path / "home"
    for directory in (allowed, secret, home):
        directory.mkdir()
    (allowed / "data").write_text("ok")
    (secret / "data").write_text("secret")
    cat = "/bin/cat"
    assert _confined("auto", home, allowed, command=[cat, str(allowed / "data")]) == 0
    assert _confined("bogus", home, command=[cat, str(allowed / "data")]) == 2
    if landlock.abi_version() < 1:
        assert _confined("required", home, command=[cat, str(allowed / "data")]) == 126
        pytest.skip("Landlock unavailable: confinement itself not testable here")
    assert _confined("auto", home, allowed, command=[cat, str(secret / "data")]) != 0
    assert _confined("off", home, allowed, command=[cat, str(secret / "data")]) == 0


def test_a_busy_module_does_not_stop_the_other_updates(
    session: Session, settings: Settings, repo: FakeRepository, verifier: FakeVerifier
) -> None:
    from paperwoob.modules import installer as installer_module
    from paperwoob.modules.integrity import ModulesBusyError

    _install(session, settings, verifier, repo, "bouygues")
    _install(session, settings, verifier, repo, "orange")
    repo.add("bouygues", NEW, marker="v2")
    repo.add("orange", NEW, marker="v2")
    repo.update += 1
    real = installer_module.install_module
    calls: list[str] = []

    def flaky(db: Session, conf: Settings, name: str, **kwargs: object):  # type: ignore[no-untyped-def]
        calls.append(name)
        if name == "bouygues":
            raise ModulesBusyError("a synchronisation is using the modules")
        return real(db, conf, name, **kwargs)  # type: ignore[arg-type]

    from paperwoob.modules import management

    original = management.install_module
    management.install_module = flaky  # type: ignore[assignment]
    try:
        report = update_modules(
            session, settings, actor="auto-update", honour_policies=True, verifier=verifier
        )
    finally:
        management.install_module = original  # type: ignore[assignment]
    assert calls == ["bouygues", "orange"]
    assert [r.name for r in report.updated] == ["orange"]
    assert report.errors and "bouygues" in report.errors[0]


def test_a_failed_commit_puts_the_previous_files_back(
    session: Session,
    settings: Settings,
    repo: FakeRepository,
    verifier: FakeVerifier,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install(session, settings, verifier, repo)
    target = installed_modules_dir(settings) / "bouygues"
    before = (target / "module.py").read_text()
    repo.add("bouygues", NEW, marker="v2")
    repo.update += 1
    refresh_repository(
        session,
        settings,
        session.scalars(select(Repository).where(Repository.url == BASE)).one(),
        actor="t",
        verifier=verifier,
    )
    real_commit = session.commit
    calls = {"n": 0}

    def failing_commit() -> None:
        calls["n"] += 1
        # The refresh inside install_module commits first; the deploy commit fails.
        if calls["n"] >= 2:
            raise RuntimeError("database is locked")
        real_commit()

    monkeypatch.setattr(session, "commit", failing_commit)
    with pytest.raises(RuntimeError, match="locked"):
        install_module(session, settings, "bouygues", actor="t", verifier=verifier)
    monkeypatch.undo()
    assert (target / "module.py").read_text() == before
    assert verify_installed(session, settings, actor="test").ok


def test_disabled_accounts_stay_disabled_when_their_module_is_altered(
    session: Session, settings: Settings, repo: FakeRepository, verifier: FakeVerifier
) -> None:
    _install(session, settings, verifier, repo)
    service = AccountService(session, Vault(settings.secret_keys))
    active = service.create("Active", "bouygues", {})
    paused = service.create("Paused", "bouygues", {})
    paused.status = AccountStatus.DISABLED
    session.commit()
    (installed_modules_dir(settings) / "bouygues" / "module.py").write_text("# altered\n")
    verify_installed(session, settings, actor="test")
    session.expire_all()
    assert service.get("Active").status is AccountStatus.MODULE_TAMPERED
    assert service.get("Paused").status is AccountStatus.DISABLED
    assert active.id != paused.id
