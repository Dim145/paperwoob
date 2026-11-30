"""J4 step 2: index parsing and the module catalogue (WM-20, WM-14, WM-02)."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
import respx
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from module_repo import BASE, FakeRepository, FakeVerifier
from paperwoob.config import Settings, load_settings
from paperwoob.db.models import AuditLog, CatalogueEntry, Module, ModuleEvent, Repository
from paperwoob.enums import ModuleEventKind, ModuleStatus, RepositoryKind
from paperwoob.modules import index as index_module
from paperwoob.modules.catalogue import (
    REPOSITORY_WIDE,
    ensure_official_repository,
    offers,
    refresh_repository,
)
from paperwoob.modules.index import IndexFormatError, is_compatible, parse_index
from paperwoob.modules.repository import KeyringRejectedError, RepositoryUntrustedError

HEADER = "[DEFAULT]\nname = main\nupdate = 202611300000\nmaintainer = Team\nsigned = 1\n\n"


@pytest.fixture
def settings(base_env: dict[str, str]) -> Settings:
    """The fake repository is a third-party one: custom repositories allowed."""
    return load_settings({**base_env, "PAPERWOOB_ALLOW_CUSTOM_REPOSITORIES": "true"})


# --------------------------------------------------------------------------- parsing


def test_index_is_parsed_and_invalid_sections_are_skipped() -> None:
    text = HEADER + (
        "[bouygues]\nversion = 202502281228\ncapabilities = CapDocument CapProfile\n"
        "dependencies = \ndescription = Bouygues\x1b[31m Télécom\nlicense = LGPLv3+\n"
        "woob_spec = ~=3.2\n\n"
        "[future]\nversion = 202601010000\ncapabilities = CapDocument\nwoob_spec = ~=4.0\n\n"
        "[paste]\nversion = 202502281228\ncapabilities = BasePasteModule CapPaste\n\n"
        "[badversion]\nversion = 2025\n\n"
        "[Bad-Name]\nversion = 202502281228\n\n"
        "[selfdep]\nversion = 202502281228\ndependencies = selfdep\n\n"
        "[baddep]\nversion = 202502281228\ndependencies = ../x\n\n"
        "[badspec]\nversion = 202502281228\nwoob_spec = not a spec\n\n"
    )
    parsed = parse_index(text.encode(), "3.7")
    assert (parsed.name, parsed.update, parsed.signed, parsed.obsolete) == (
        "main",
        202611300000,
        True,
        False,
    )
    entries = {entry.name: entry for entry in parsed.entries}
    assert set(entries) == {"bouygues", "future", "paste"}
    assert entries["bouygues"].description == "Bouygues [31m Télécom"
    assert entries["bouygues"].maintainer == "Team"  # inherited from DEFAULT, as in woob
    assert entries["bouygues"].compatible
    assert not entries["future"].compatible
    assert set(parsed.skipped) == {"badversion", "Bad-Name", "selfdep", "baddep", "badspec"}


@pytest.mark.parametrize(
    "data",
    [
        b"[DEFAULT]\nupdate = 202611300000\n",
        b"[DEFAULT]\nname = main\nupdate = yesterday\n",
        b"[DEFAULT]\nname = main\nupdate = 202611300000\nsigned = maybe\n",
        HEADER.encode() + b"[a]\nversion = 202502281228\n[a]\nversion = 202502281228\n",
        HEADER.encode() + b"[a]\nversion = 1\nversion = 2\n",
        b"no section header\n",
        b"\xff\xfe not utf-8",
    ],
    ids=["no-name", "bad-update", "bad-flag", "dup-section", "dup-option", "no-header", "utf8"],
)
def test_unusable_indexes_are_refused(data: bytes) -> None:
    with pytest.raises(IndexFormatError):
        parse_index(data, "3.7")


def test_module_count_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(index_module, "MAX_MODULES", 2)
    text = HEADER + "".join(f"[m{i}]\nversion = 202502281228\n" for i in range(3))
    with pytest.raises(IndexFormatError, match="more than 2"):
        parse_index(text.encode(), "3.7")


def test_woob_spec_follows_woob() -> None:
    assert is_compatible("~=3.2", "3.7")
    assert is_compatible("", "3.7")
    assert is_compatible(">=3.5", "3.7")
    assert not is_compatible("~=3.8", "3.7")
    assert not is_compatible("~=4.0", "3.7")


# --------------------------------------------------------------------------- catalogue


@pytest.fixture
def repo() -> Iterator[FakeRepository]:
    fake = FakeRepository()
    with respx.mock(assert_all_called=False) as router:
        router.route(host="repo.example").mock(side_effect=fake.handle)
        yield fake


def _repository(session: Session, fake: FakeRepository, **kwargs: object) -> Repository:
    repository = Repository(
        url=kwargs.pop("url", BASE),
        kind=RepositoryKind.SIGNED,
        keyring_fingerprint=fake.pin,
        **kwargs,
    )
    session.add(repository)
    session.commit()
    return repository


def test_refresh_stores_the_catalogue(
    engine: Engine, settings: Settings, repo: FakeRepository
) -> None:
    repo.add("bouygues", "202502281228")
    repo.add("orange", "202601010000", dependencies=("bouygues",))
    repo.add("future", woob_spec="~=4.0")
    with Session(engine) as session:
        repository = _repository(session, repo)
        result = refresh_repository(
            session, settings, repository, actor="test", verifier=FakeVerifier()
        )
        assert result.changed
        assert result.compatible == 2
        assert repository.name == "main"
        assert repository.index_update == repo.update
        assert repository.last_error is None
        names = session.scalars(select(CatalogueEntry.name).order_by(CatalogueEntry.name)).all()
        assert names == ["bouygues", "future", "orange"]
        assert offers(session)["orange"].entry.dependencies == ["bouygues"]
        assert not offers(session)["future"].entry.compatible

        # A module removed from the index leaves the catalogue.
        del repo.entries["future"]
        repo.update += 1
        refresh_repository(session, settings, repository, actor="test", verifier=FakeVerifier())
        assert set(offers(session)) == {"bouygues", "orange"}
        unchanged = refresh_repository(
            session, settings, repository, actor="test", verifier=FakeVerifier()
        )
        assert not unchanged.changed


def test_an_older_signed_index_is_refused(
    engine: Engine, settings: Settings, repo: FakeRepository
) -> None:
    repo.add("bouygues")
    with Session(engine) as session:
        repository = _repository(session, repo)
        refresh_repository(session, settings, repository, actor="test", verifier=FakeVerifier())
        repo.update -= 1
        repo.add("evil")
        with pytest.raises(RepositoryUntrustedError, match="replay"):
            refresh_repository(session, settings, repository, actor="test", verifier=FakeVerifier())
        assert set(offers(session)) == {"bouygues"}
        assert repository.last_error and "replay" in repository.last_error
        assert session.scalar(select(AuditLog).where(AuditLog.event == "repository.untrusted"))


def test_a_keyring_mismatch_is_recorded(
    engine: Engine, settings: Settings, repo: FakeRepository
) -> None:
    with Session(engine) as session:
        repository = _repository(session, repo)
        repo.keyring = b"another keyring"
        with pytest.raises(KeyringRejectedError):
            refresh_repository(session, settings, repository, actor="test", verifier=FakeVerifier())
        event = session.scalar(select(ModuleEvent))
        assert event is not None
        assert (event.module, event.event) == (REPOSITORY_WIDE, ModuleEventKind.KEYRING_REJECTED)
        assert event.details == {
            "repository": BASE,
            "presented": repo.pin,
            "expected": repository.keyring_fingerprint,
        }
        assert session.scalar(
            select(AuditLog).where(AuditLog.event == "repository.keyring_rejected")
        )
        assert repository.last_error and "keyring refused" in repository.last_error


def test_the_highest_priority_repository_wins(
    engine: Engine, settings: Settings, repo: FakeRepository
) -> None:
    other = FakeRepository(base="https://other.example/3/main/")
    repo.add("bouygues", "202502281228")
    other.add("bouygues", "202401010000")
    other.add("extra")
    with respx.mock(assert_all_called=False) as router, Session(engine) as session:
        router.route(host="repo.example").mock(side_effect=repo.handle)
        router.route(host="other.example").mock(side_effect=other.handle)
        first = _repository(session, repo, priority=0)
        second = _repository(session, other, url=other.base, priority=0)
        for repository in (first, second):
            refresh_repository(session, settings, repository, actor="test", verifier=FakeVerifier())
        # Same priority: the repository added last wins, like woob's sources.list.
        assert offers(session)["bouygues"].repository.id == second.id
        first.priority = 10
        assert offers(session)["bouygues"].repository.id == first.id
        first.enabled = False
        assert offers(session)["bouygues"].repository.id == second.id
        assert set(offers(session)) == {"bouygues", "extra"}


def test_installed_modules_learn_about_updates(
    engine: Engine, settings: Settings, repo: FakeRepository
) -> None:
    repo.add("bouygues", "202602020000")
    repo.add("future", "202602020000", woob_spec="~=4.0")
    with Session(engine) as session:
        session.add_all(
            [
                Module(name="bouygues", installed_version="202502281228"),
                Module(name="future", installed_version="202502281228"),
                Module(name="gone", installed_version="202502281228"),
            ]
        )
        repository = _repository(session, repo)
        refresh_repository(session, settings, repository, actor="test", verifier=FakeVerifier())
        states = {m.name: (m.status, m.available_version) for m in session.scalars(select(Module))}
        assert states == {
            "bouygues": (ModuleStatus.UPDATE_AVAILABLE, "202602020000"),
            "future": (ModuleStatus.UP_TO_DATE, None),  # needs a newer woob: no update offered
            "gone": (ModuleStatus.UP_TO_DATE, None),
        }


def test_official_repository_is_pinned_by_the_settings(engine: Engine, settings: Settings) -> None:
    with Session(engine) as session:
        repository = ensure_official_repository(session, settings)
        assert repository.url == "https://updates.woob.tech/3/main/"
        assert repository.kind is RepositoryKind.SIGNED
        assert repository.keyring_fingerprint == settings.woob_keyring_fingerprint
        assert ensure_official_repository(session, settings).id == repository.id


def test_third_party_repositories_follow_their_flag(
    engine: Engine, base_env: dict[str, str], repo: FakeRepository
) -> None:
    from paperwoob.modules.catalogue import repository_allowed

    strict = load_settings(base_env)  # PAPERWOOB_ALLOW_CUSTOM_REPOSITORIES unset
    with Session(engine) as session:
        repository = _repository(session, repo)
        assert not repository_allowed(repository, strict)
        with pytest.raises(RepositoryUntrustedError, match="not allowed"):
            refresh_repository(session, strict, repository, actor="t", verifier=FakeVerifier())
        ensure_official_repository(session, strict)
        session.commit()
        session.refresh(repository)
        assert not repository.enabled
        assert session.scalar(select(AuditLog).where(AuditLog.event == "repository.disabled"))
