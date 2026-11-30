"""J4 step 3: signed installation and update of modules (WM-21 to WM-27)."""

from __future__ import annotations

import io
import stat
import tarfile
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
import respx
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from module_repo import BASE, FINGERPRINT, FakeRepository, FakeVerifier, make_tarball, module_files
from paperwoob.config import Settings, load_settings
from paperwoob.db.models import AuditLog, Module, ModuleEvent, Repository
from paperwoob.enums import ModuleEventKind, ModuleStatus, RepositoryKind
from paperwoob.module_paths import installed_modules_dir, resolve_module_dir
from paperwoob.modules import installer
from paperwoob.modules.catalogue import refresh_repository
from paperwoob.modules.gpg import GpgvMissingError
from paperwoob.modules.installer import (
    ModuleInstallError,
    archive_path,
    install_module,
    integrity_manifest,
    recover_staging,
)
from paperwoob.modules.integrity import ModulesBusyError, operation_lock
from paperwoob.modules.repository import RepositoryUntrustedError
from paperwoob.storage import WoobPaths, prepare_data_dir

OLD = "202502281228"
NEW = "202611300000"


@pytest.fixture
def settings(base_env: dict[str, str]) -> Settings:
    """The fake repository is a third-party one: custom repositories allowed."""
    return load_settings({**base_env, "PAPERWOOB_ALLOW_CUSTOM_REPOSITORIES": "true"})


@pytest.fixture
def repo(settings: Settings) -> Iterator[FakeRepository]:
    prepare_data_dir(settings.data_dir)
    fake = FakeRepository()
    with respx.mock(assert_all_called=False) as router:
        router.route(host="repo.example").mock(side_effect=fake.handle)
        yield fake


@pytest.fixture
def session(engine: Engine, settings: Settings, repo: FakeRepository) -> Iterator[Session]:
    with Session(engine) as db:
        db.add(Repository(url=BASE, kind=RepositoryKind.SIGNED, keyring_fingerprint=repo.pin))
        db.commit()
        yield db


@pytest.fixture
def verifier() -> FakeVerifier:
    return FakeVerifier()


def _refresh(session: Session, settings: Settings, verifier: FakeVerifier) -> None:
    repository = session.scalars(select(Repository)).one()
    refresh_repository(session, settings, repository, actor="test", verifier=verifier)


def _install(
    session: Session, settings: Settings, verifier: FakeVerifier, name: str = "bouygues"
) -> list[installer.InstallResult]:
    _refresh(session, settings, verifier)
    return install_module(session, settings, name, actor="tester", verifier=verifier)


def test_install_verifies_extracts_and_records(
    session: Session, settings: Settings, repo: FakeRepository, verifier: FakeVerifier
) -> None:
    files = {**module_files("bouygues"), "__pycache__/module.cpython-313.pyc": b"bytecode"}
    repo.add("bouygues", OLD, archive=make_tarball("bouygues", files, version=OLD))
    [result] = _install(session, settings, verifier)
    assert (result.event, result.from_version, result.to_version) == (
        ModuleEventKind.INSTALL,
        None,
        OLD,
    )
    assert result.signers == (FINGERPRINT,)

    target = installed_modules_dir(settings) / "bouygues"
    assert resolve_module_dir(settings, "bouygues") == installed_modules_dir(settings)
    assert not (target / "__pycache__").exists()
    module = session.get(Module, "bouygues")
    assert module is not None
    assert module.installed_version == module.available_version == OLD
    assert module.status is ModuleStatus.UP_TO_DATE
    assert module.integrity_manifest == integrity_manifest(target)
    assert set(module.integrity_manifest) == {"__init__.py", "module.py", "pages/__init__.py"}
    assert stat.S_IMODE((target / "module.py").stat().st_mode) == 0o600
    assert stat.S_IMODE(target.stat().st_mode) == 0o700  # setgid bit of the archive dropped

    paths = WoobPaths.under(settings.data_dir)
    assert archive_path(paths, "bouygues", OLD).read_bytes() == repo.entries["bouygues"].archive
    event = session.scalars(select(ModuleEvent)).one()
    assert (event.event, event.to_version, event.actor) == (ModuleEventKind.INSTALL, OLD, "tester")
    assert session.scalar(select(AuditLog).where(AuditLog.event == "module.install"))
    assert not list((paths.root / "staging").glob("bouygues.*"))


def test_update_keeps_the_previous_archive(
    session: Session, settings: Settings, repo: FakeRepository, verifier: FakeVerifier
) -> None:
    paths = WoobPaths.under(settings.data_dir)
    target = installed_modules_dir(settings) / "bouygues"
    repo.add(
        "bouygues",
        OLD,
        archive=make_tarball("bouygues", {"__init__.py": b"", "old.py": b""}, version=OLD),
    )
    _install(session, settings, verifier)

    repo.add("bouygues", NEW, marker="v2")
    repo.update += 1
    [result] = _install(session, settings, verifier)
    assert (result.event, result.from_version, result.to_version) == (
        ModuleEventKind.UPDATE,
        OLD,
        NEW,
    )
    assert not (target / "old.py").exists()
    assert (target / "module.py").read_text() == "MARKER = 'v2'\n"
    module = session.get(Module, "bouygues")
    assert module is not None
    assert module.previous_version == OLD
    assert module.previous_version_archive == str(archive_path(paths, "bouygues", OLD))

    # A third version: only the current and previous archives remain.
    repo.add("bouygues", "202612010000", marker="v3")
    repo.update += 1
    _install(session, settings, verifier)
    kept = sorted(p.name for p in (paths.archives / "bouygues").iterdir())
    assert kept == [f"{v}.tar.gz{s}" for v in (NEW, "202612010000") for s in ("", ".sig")]
    assert module.previous_version == NEW


def test_dependencies_are_installed_first(
    session: Session, settings: Settings, repo: FakeRepository, verifier: FakeVerifier
) -> None:
    repo.add("franceconnect")
    repo.add("ameli", dependencies=("franceconnect",))
    results = _install(session, settings, verifier, "ameli")
    assert [r.name for r in results] == ["franceconnect", "ameli"]
    # Already installed dependencies are not reinstalled.
    assert [
        r.name for r in install_module(session, settings, "ameli", actor="t", verifier=verifier)
    ] == ["ameli"]


@pytest.mark.parametrize(
    ("setup", "message"),
    [
        (lambda r: r.add("ameli", dependencies=("missing",)), "not in the catalogue"),
        (lambda r: r.add("ameli", woob_spec="~=4.0"), "another woob version"),
        (
            lambda r: (
                r.add("franceconnect", woob_spec="~=4.0"),
                r.add("ameli", dependencies=("franceconnect",)),
            ),
            "another woob version",
        ),
    ],
    ids=["missing-dependency", "incompatible", "incompatible-dependency"],
)
def test_uninstallable_modules_are_refused(
    session: Session,
    settings: Settings,
    repo: FakeRepository,
    verifier: FakeVerifier,
    setup: Callable[[FakeRepository], object],
    message: str,
) -> None:
    setup(repo)
    with pytest.raises(ModuleInstallError, match=message):
        _install(session, settings, verifier, "ameli")
    assert not (installed_modules_dir(settings) / "ameli").exists()
    assert session.get(Module, "ameli") is None


def test_unknown_module_is_refused(
    session: Session, settings: Settings, verifier: FakeVerifier
) -> None:
    with pytest.raises(ModuleInstallError, match="not in the catalogue"):
        _install(session, settings, verifier, "nothing")
    with pytest.raises(ModuleInstallError, match="invalid module name"):
        install_module(session, settings, "../etc", actor="t", verifier=verifier)


def test_a_bad_signature_changes_nothing(
    session: Session, settings: Settings, repo: FakeRepository, verifier: FakeVerifier
) -> None:
    repo.add("bouygues", OLD)
    _install(session, settings, verifier)
    target = installed_modules_dir(settings) / "bouygues"
    before = integrity_manifest(target)

    repo.add("bouygues", NEW, marker="evil")
    repo.update += 1
    repo.signatures["bouygues.tar.gz.sig"] = b"forged"
    with pytest.raises(RepositoryUntrustedError, match="BADSIG"):
        _install(session, settings, verifier)
    assert integrity_manifest(target) == before
    module = session.get(Module, "bouygues")
    assert module is not None
    assert module.installed_version == OLD
    assert module.status is ModuleStatus.UPDATE_AVAILABLE
    assert session.scalar(select(AuditLog).where(AuditLog.event == "module.signature_refused"))


def test_gpgv_is_required_before_any_download(
    session: Session,
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(GpgvMissingError):
        install_module(session, settings, "bouygues", actor="t")


def _member(name: str, kind: bytes, **attributes: object) -> Callable[[tarfile.TarFile], None]:
    def add(tar: tarfile.TarFile) -> None:
        info = tarfile.TarInfo(name)
        info.type = kind
        for key, value in attributes.items():
            setattr(info, key, value)
        data = b"x" * info.size if kind == tarfile.REGTYPE else None
        tar.addfile(info, io.BytesIO(data) if data is not None else None)

    return add


_HOSTILE = {
    "traversal": (_member("bouygues/../evil.py", tarfile.REGTYPE, size=1), "unexpected path"),
    "absolute": (_member("/tmp/evil.py", tarfile.REGTYPE, size=1), "unexpected path"),
    "other-directory": (_member("other/__init__.py", tarfile.REGTYPE, size=1), "unexpected path"),
    "backslash": (_member("bouygues/..\\evil.py", tarfile.REGTYPE, size=1), "unexpected path"),
    "control-char": (_member("bouygues/e\x1bvil.py", tarfile.REGTYPE, size=1), "unexpected path"),
    "symlink": (_member("bouygues/link", tarfile.SYMTYPE, linkname="/etc/passwd"), "links"),
    "hardlink": (_member("bouygues/hard", tarfile.LNKTYPE, linkname="bouygues/module.py"), "links"),
    "fifo": (_member("bouygues/fifo", tarfile.FIFOTYPE), "special files"),
    "device": (_member("bouygues/dev", tarfile.CHRTYPE, devmajor=1, devminor=3), "special"),
    "duplicate": (_member("bouygues/module.py", tarfile.REGTYPE, size=1), "duplicate"),
    "too-large": (_member("bouygues/big.bin", tarfile.REGTYPE, size=2048), "larger than"),
    "too-large-dropped": (
        _member("bouygues/__pycache__/big.pyc", tarfile.REGTYPE, size=2048),
        "larger than",
    ),
}


@pytest.mark.parametrize("case", sorted(_HOSTILE))
def test_hostile_archives_are_refused(
    session: Session,
    settings: Settings,
    repo: FakeRepository,
    verifier: FakeVerifier,
    monkeypatch: pytest.MonkeyPatch,
    case: str,
) -> None:
    monkeypatch.setattr(installer, "MAX_FILE_BYTES", 1024)
    extra, message = _HOSTILE[case]
    repo.add("bouygues", archive=make_tarball("bouygues", module_files("bouygues"), extra))
    with pytest.raises(ModuleInstallError, match=message):
        _install(session, settings, verifier)
    assert not (installed_modules_dir(settings) / "bouygues").exists()
    assert not (settings.data_dir.parent / "evil.py").exists()
    assert session.get(Module, "bouygues") is None


@pytest.mark.parametrize(
    ("archive", "message"),
    [
        (make_tarball("bouygues", {"module.py": b""}), "does not contain"),
        (b"not a tarball at all", "unreadable"),
        (make_tarball("bouygues", module_files("bouygues"))[:-40], "unreadable"),
    ],
    ids=["no-init", "garbage", "truncated"],
)
def test_broken_archives_are_refused(
    session: Session,
    settings: Settings,
    repo: FakeRepository,
    verifier: FakeVerifier,
    archive: bytes,
    message: str,
) -> None:
    repo.add("bouygues", archive=archive)
    with pytest.raises(ModuleInstallError, match=message):
        _install(session, settings, verifier)


def test_unpacked_size_is_bounded(
    session: Session,
    settings: Settings,
    repo: FakeRepository,
    verifier: FakeVerifier,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(installer, "MAX_UNPACKED_BYTES", 100)
    files = {"__init__.py": b"", **{f"f{i}.txt": b"x" * 60 for i in range(3)}}
    repo.add("bouygues", archive=make_tarball("bouygues", files))
    with pytest.raises(ModuleInstallError, match="expands beyond"):
        _install(session, settings, verifier)


def test_one_installation_at_a_time(
    session: Session, settings: Settings, repo: FakeRepository, verifier: FakeVerifier
) -> None:
    repo.add("bouygues")
    lock = operation_lock(WoobPaths.under(settings.data_dir))
    with lock, pytest.raises(ModulesBusyError, match="another module installation"):
        _install(session, settings, verifier)


def test_an_interrupted_swap_is_repaired(tmp_path: Path) -> None:
    staging, modules = tmp_path / "staging", tmp_path / "modules"
    (staging / "bouygues.abc" / "old").mkdir(parents=True)
    (staging / "bouygues.abc" / "old" / "__init__.py").write_text("# kept\n")
    (staging / "orange.def" / "new" / "orange").mkdir(parents=True)
    modules.mkdir()
    assert recover_staging(staging, modules) == ["bouygues"]
    assert (modules / "bouygues" / "__init__.py").read_text() == "# kept\n"
    assert not (modules / "orange").exists()
    assert list(staging.iterdir()) == []


def test_an_older_signed_archive_is_refused(
    session: Session, settings: Settings, repo: FakeRepository, verifier: FakeVerifier
) -> None:
    # A validly signed archive of an older version served for the new one.
    repo.add(
        "bouygues", NEW, archive=make_tarball("bouygues", module_files("bouygues"), version=OLD)
    )
    with pytest.raises(installer.ArchiveVersionError, match="not version"):
        _install(session, settings, verifier)
    assert session.get(Module, "bouygues") is None
    assert not (installed_modules_dir(settings) / "bouygues").exists()
    assert not archive_path(WoobPaths.under(settings.data_dir), "bouygues", NEW).exists()
    assert session.scalar(select(AuditLog).where(AuditLog.event == "module.version_mismatch"))


@pytest.mark.parametrize(
    ("hours", "accepted"), [(0, True), (1, True), (-13.9, True), (14.1, False), (-24 * 30, False)]
)
def test_archive_time_must_match_the_announced_version(hours: float, accepted: bool) -> None:
    from datetime import UTC, datetime, timedelta

    announced = datetime(2026, 11, 30, 10, 0, tzinfo=UTC)
    newest = (announced - timedelta(hours=hours)).timestamp()
    assert installer.archive_matches_version(newest, "202611301000") is accepted
    assert not installer.archive_matches_version(newest, "not-a-version")
