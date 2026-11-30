"""J4 step 5: evolution of module parameters across updates (WM-34)."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
import respx
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from conftest import FAKE_MODULES
from module_repo import BASE, FakeRepository, FakeVerifier, make_tarball
from paperwoob.accounts import AccountService
from paperwoob.config import Settings, load_settings
from paperwoob.db.models import AuditLog, Module, Repository
from paperwoob.enums import AccountStatus, RepositoryKind
from paperwoob.modules.catalogue import refresh_repository
from paperwoob.modules.installer import install_module
from paperwoob.modules.management import update_modules
from paperwoob.modules.parameters import review_parameters, review_reasons
from paperwoob.storage import prepare_data_dir
from paperwoob.vault import Vault

OFFICIAL = "https://updates.woob.tech/3/main/"


@pytest.fixture
def settings(base_env: dict[str, str]) -> Settings:
    """The fake repository is a third-party one: custom repositories allowed."""
    return load_settings({**base_env, "PAPERWOOB_ALLOW_CUSTOM_REPOSITORIES": "true"})


def _spec(kind: str = "text", *, required: bool = False, masked: bool = False, choices=None):  # type: ignore[no-untyped-def]
    return {"kind": kind, "required": required, "masked": masked, "choices": choices}


@pytest.mark.parametrize(
    ("before", "after", "keys", "expected"),
    [
        ({}, {"contract": _spec(required=True)}, {"login"}, ["new required parameter 'contract'"]),
        ({}, {"contract": _spec(required=True)}, {"contract"}, []),
        ({}, {"comment": _spec()}, {"login"}, []),
        ({"x": _spec()}, {"x": _spec(required=True)}, set(), ["new required parameter 'x'"]),
        ({"pin": _spec()}, {}, {"pin"}, ["parameter 'pin' was removed"]),
        ({"pin": _spec()}, {}, set(), []),
        ({"pin": _spec()}, {"pin": _spec(masked=True)}, {"pin"}, ["parameter 'pin' changed"]),
        ({"n": _spec()}, {"n": _spec("integer")}, {"n"}, ["parameter 'n' changed"]),
        (
            {"r": _spec(choices=["be", "fr"])},
            {"r": _spec(choices=["de", "fr"])},
            {"r"},
            ["parameter 'r' changed"],
        ),
    ],
    ids=[
        "new-required",
        "new-required-set",
        "new-optional",
        "became-required",
        "removed",
        "removed-unused",
        "secrecy",
        "kind",
        "choices",
    ],
)
def test_review_reasons(
    before: dict[str, dict[str, object]],
    after: dict[str, dict[str, object]],
    keys: set[str],
    expected: list[str],
) -> None:
    assert review_reasons(before, after, keys) == expected


def _fake_module_archive(variant: bool = False) -> bytes:
    source = (FAKE_MODULES / "paperwoob_fake" / "module.py").read_text()
    if variant:
        old = (
            'Value("region", label="Region", choices={"fr": "France", "be": "Belgium"}, '
            'default="fr"),'
        )
        new = (
            'Value("region", label="Region", choices={"fr": "France", "de": "Germany"}, '
            'default="fr"),\n        Value("contract", label="Contract number"),'
        )
        assert old in source
        source = source.replace(old, new)
        delay = '        ValueInt("delay", label="Delay in seconds (slow scenario)", default=60),\n'
        assert delay in source
        source = source.replace(delay, "")
    files = {
        "__init__.py": (FAKE_MODULES / "paperwoob_fake" / "__init__.py").read_bytes(),
        "module.py": source.encode(),
    }
    return make_tarball(
        "paperwoob_fake", files, version="202611300000" if variant else "202502281228"
    )


@pytest.fixture
def repo(settings: Settings) -> Iterator[FakeRepository]:
    prepare_data_dir(settings.data_dir)
    fake = FakeRepository()
    with respx.mock(assert_all_called=False) as router:
        router.route(host="repo.example").mock(side_effect=fake.handle)
        yield fake


def test_accounts_are_flagged_when_parameters_change(
    engine: Engine, settings: Settings, repo: FakeRepository
) -> None:
    verifier = FakeVerifier()
    vault = Vault(settings.secret_keys)
    with Session(engine) as session:
        session.add(Repository(url=BASE, kind=RepositoryKind.SIGNED, keyring_fingerprint=repo.pin))
        session.add(Repository(url=OFFICIAL, kind=RepositoryKind.SIGNED, enabled=False))
        session.commit()
        repo.add("paperwoob_fake", "202502281228", archive=_fake_module_archive())
        repository = session.scalars(select(Repository).where(Repository.url == BASE)).one()
        refresh_repository(session, settings, repository, actor="t", verifier=verifier)
        install_module(session, settings, "paperwoob_fake", actor="t", verifier=verifier)
        accounts = AccountService(session, vault)
        accounts.create("demo", "paperwoob_fake", {"login": "someone", "region": "be"})
        accounts.create("other", "paperwoob_fake", {"login": "else", "contract": "C-1"})
        accounts.create(
            "slow", "paperwoob_fake", {"login": "slow", "contract": "C-2", "delay": "5"}
        )
        session.commit()

        # First reading: the baseline, nobody is flagged.
        first = review_parameters(session, settings, vault, "paperwoob_fake", actor="t")
        assert not first.changed and first.accounts == {}
        module = session.get(Module, "paperwoob_fake")
        assert module is not None and module.config_fields is not None
        assert module.config_fields["region"]["choices"] == ["be", "fr"]
        assert "otp" not in module.config_fields  # transient

        repo.add("paperwoob_fake", "202611300000", archive=_fake_module_archive(variant=True))
        repo.update += 1
        report = update_modules(
            session,
            settings,
            actor="admin",
            honour_policies=False,
            verifier=verifier,
            vault=vault,
        )
        assert report.errors == []
        assert report.warnings == []
        assert report.reviews == {
            "demo": ["new required parameter 'contract'", "parameter 'region' changed"],
            "slow": ["parameter 'delay' was removed"],
        }
        slow = accounts.get("slow")
        assert "delay" not in accounts.params(slow)  # WM-34: erased
        assert accounts.params(slow)["contract"] == "C-2"
        assert slow.review_fields == []
        demo = accounts.get("demo")
        assert demo.review_fields == ["contract", "region"]
        assert demo.status is AccountStatus.CONFIG_REVIEW
        assert demo.needs_review
        assert demo.status_message and "contract" in demo.status_message
        assert accounts.get("other").status is AccountStatus.NEW
        assert session.scalar(select(AuditLog).where(AuditLog.event == "account.config_review"))
