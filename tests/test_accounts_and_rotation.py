from __future__ import annotations

import pytest
from sqlalchemy import Engine, LargeBinary, select
from sqlalchemy.orm import Session

from paperwoob.accounts import SECRET_MODE_ASK, AccountError, AccountService
from paperwoob.cli import generate_key
from paperwoob.db.models import Account, AccountSession, AuditLog, Base, Setting, User
from paperwoob.rotation import ENCRYPTED_COLUMNS, rotate, stale_ciphertexts
from paperwoob.sensitive import MasterKey
from paperwoob.vault import Location, Purpose, Vault, VaultError


def _vault(*keys: MasterKey) -> Vault:
    return Vault(list(keys) or [MasterKey.from_base64(generate_key())])


# --------------------------------------------------------------------------- accounts


def test_parameters_are_encrypted_and_bound(engine: Engine) -> None:
    vault = _vault()
    with Session(engine) as session:
        service = AccountService(session, vault)
        account = service.create("Phone", "fake", {"login": "alice-unique", "password": "pw-alice"})
        session.commit()
        assert account.config_enc is not None
        assert b"alice-unique" not in account.config_enc
        assert service.params(account) == {"login": "alice-unique", "password": "pw-alice"}

        # A ciphertext copied to another account does not decrypt (ES-01).
        other = service.create("Other", "fake", {"login": "bob"})
        other.config_enc = account.config_enc
        with pytest.raises(VaultError):
            service.params(other)


def test_ask_mode_secrets_are_never_stored(engine: Engine) -> None:
    vault = _vault()
    with Session(engine) as session:
        service = AccountService(session, vault)
        account = service.create(
            "Payroll",
            "fake",
            {"login": "a", "password": "typed-once"},
            {"password": SECRET_MODE_ASK},
        )
        assert service.params(account) == {"login": "a"}
        assert service.ask_fields(account) == ["password"]


@pytest.mark.parametrize("name", ["", " ", "x" * 101, "bad\x1bname"])
def test_invalid_account_names(engine: Engine, name: str) -> None:
    with Session(engine) as session, pytest.raises(AccountError):
        AccountService(session, _vault()).create(name, "fake", {})


def test_duplicate_and_invalid_module(engine: Engine) -> None:
    with Session(engine) as session:
        service = AccountService(session, _vault())
        service.create("Phone", "fake", {})
        with pytest.raises(AccountError, match="already exists"):
            service.create("Phone", "fake", {})
        with pytest.raises(ValueError, match="invalid module name"):
            service.create("X", "../evil", {})


def test_session_state_roundtrip_and_forget(engine: Engine) -> None:
    vault = _vault()
    with Session(engine) as session:
        service = AccountService(session, vault)
        account = service.create("Phone", "fake", {})
        assert service.session_state(account) == {}
        service.save_session_state(account, {"backends": {"x": {"cookie": "c-123456"}}})
        session.commit()
        row = session.get(AccountSession, account.id)
        assert row is not None and b"c-123456" not in row.storage_enc
        assert service.session_state(account)["backends"]["x"]["cookie"] == "c-123456"
        service.forget_session(account)
        session.commit()
        assert service.session_state(account) == {}


def test_account_creation_is_audited_without_values(engine: Engine) -> None:
    with Session(engine) as session:
        AccountService(session, _vault()).create("Phone", "fake", {"password": "pw-hidden"})
        session.commit()
        entry = session.scalars(select(AuditLog)).one()
        assert entry.event == "account.created"
        assert "pw-hidden" not in str(entry.details)


# --------------------------------------------------------------------------- rotation


def test_every_encrypted_column_is_registered() -> None:
    """A new *_enc column must be added to ENCRYPTED_COLUMNS (rotate-key)."""
    declared = {
        f"{table.name}.{column.name}"
        for table in Base.metadata.tables.values()
        for column in table.columns
        if column.name.endswith("_enc")
    }
    registered = {f"{spec.table}.{spec.column.key}" for spec in ENCRYPTED_COLUMNS}
    assert declared == registered
    assert all(
        isinstance(Base.metadata.tables[t.split(".")[0]].c[t.split(".")[1]].type, LargeBinary)
        for t in declared
    )


def _populate(session: Session, vault: Vault) -> None:
    service = AccountService(session, vault)
    account = service.create("Phone", "fake", {"password": "pw-1"})
    service.save_session_state(account, {"k": "v"})
    session.add(
        Setting(
            key="paperless_token",
            value_enc=vault.encrypt(
                Purpose.SETTINGS, Location("settings", "value_enc", "paperless_token"), b"tok"
            ),
        )
    )
    user = User(username="admin")
    session.add(user)
    session.flush()
    user.totp_secret_enc = vault.encrypt(
        Purpose.AUTH, Location("users", "totp_secret_enc", str(user.id)), b"totp"
    )
    session.commit()


def test_rotation_reencrypts_everything(engine: Engine) -> None:
    old, new = MasterKey.from_base64(generate_key()), MasterKey.from_base64(generate_key())
    with Session(engine) as session:
        _populate(session, Vault([old]))
    rotating = Vault([new, old])
    with Session(engine) as session:
        assert stale_ciphertexts(session, rotating) == 4
        report = rotate(session, rotating)
        assert report.total == 4
        assert stale_ciphertexts(session, rotating) == 0
        assert session.scalars(select(AuditLog).where(AuditLog.event == "key.rotated")).one()
    # The old key can now be dropped.
    with Session(engine) as session:
        account = session.scalars(select(Account)).one()
        assert AccountService(session, Vault([new])).params(account) == {"password": "pw-1"}


def test_rotation_is_atomic(engine: Engine) -> None:
    old, new, lost = (MasterKey.from_base64(generate_key()) for _ in range(3))
    with Session(engine) as session:
        _populate(session, Vault([old]))
        AccountService(session, Vault([lost])).create("Lost", "fake", {"password": "x"})
        session.commit()
    with Session(engine) as session:
        before = [a.config_enc for a in session.scalars(select(Account).order_by(Account.id))]
        with pytest.raises(VaultError):
            rotate(session, Vault([new, old]))
        session.rollback()
        after = [a.config_enc for a in session.scalars(select(Account).order_by(Account.id))]
        assert before == after
