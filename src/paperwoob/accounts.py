"""Accounts and their encrypted parameters (EF-10 to EF-12, WM-33, WM-51).

All module parameters of an account are stored together, encrypted, in
``accounts.config_enc`` (logins are personal data too). Secrets in "ask"
mode are never stored: they are requested at each connection, which makes the
account manual-only (WM-33).
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any, Final

from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from paperwoob import audit
from paperwoob.db.models import Account, AccountSession, Document, Run, Subscription
from paperwoob.enums import AccountStatus
from paperwoob.module_paths import validate_module_name
from paperwoob.vault import Location, Purpose, Vault

SECRET_MODE_STORED: Final = "stored"  # noqa: S105 - mode name, not a secret
SECRET_MODE_ASK: Final = "ask"  # noqa: S105 - mode name, not a secret
_NAME_MAX: Final = 100
_BACKEND_NAME_RE: Final = re.compile(r"[^a-z0-9_]")


class AccountError(ValueError):
    """Invalid account operation; the message is safe to display."""


def validate_account_name(name: str) -> str:
    cleaned = unicodedata.normalize("NFC", name).strip()
    if not cleaned or len(cleaned) > _NAME_MAX:
        raise AccountError(f"an account name needs 1 to {_NAME_MAX} characters")
    if any(unicodedata.category(ch).startswith("C") for ch in cleaned):
        raise AccountError("an account name cannot contain control characters")
    return cleaned


def backend_name(account: Account) -> str:
    """Stable woob backend name, independent from the display name."""
    return f"account{account.id}"


def _config_location(account: Account) -> Location:
    return Location("accounts", "config_enc", str(account.id))


def _session_location(account_id: int) -> Location:
    return Location("account_sessions", "storage_enc", str(account_id))


class AccountService:
    def __init__(self, session: Session, vault: Vault) -> None:
        self.session = session
        self.vault = vault

    # ------------------------------------------------------------------ lookup

    def get(self, name: str) -> Account:
        account = self.session.scalar(select(Account).where(Account.name == name))
        if account is None:
            raise AccountError(f"no account named {name!r}")
        return account

    def all(self) -> list[Account]:
        return list(self.session.scalars(select(Account).order_by(Account.name)))

    # ------------------------------------------------------------------ parameters

    def create(
        self,
        name: str,
        module: str,
        params: dict[str, str],
        secret_modes: dict[str, str] | None = None,
        *,
        actor: str = audit.SYSTEM_ACTOR,
    ) -> Account:
        name = validate_account_name(name)
        validate_module_name(module)
        if self.session.scalar(select(Account.id).where(Account.name == name)) is not None:
            raise AccountError(f"an account named {name!r} already exists")
        modes = dict(secret_modes or {})
        for key, mode in modes.items():
            if mode not in {SECRET_MODE_STORED, SECRET_MODE_ASK}:
                raise AccountError(f"invalid secret mode for {key!r}")
        account = Account(name=name, module=module, secret_modes=modes)
        self.session.add(account)
        self.session.flush()  # the row id is part of the encryption location
        self.set_params(account, params)
        audit.record(
            self.session,
            "account.created",
            actor=actor,
            target=name,
            details={"module": module, "fields": sorted(params)},
        )
        return account

    def set_params(self, account: Account, params: dict[str, str]) -> None:
        stored = {
            key: value
            for key, value in params.items()
            if account.secret_modes.get(key) != SECRET_MODE_ASK
        }
        account.config_enc = self.vault.encrypt_json(
            Purpose.CREDENTIALS, _config_location(account), stored
        )

    def params(self, account: Account) -> dict[str, str]:
        """Decrypt the parameters at the moment they are needed (ES-03)."""
        if account.config_enc is None:
            return {}
        value = self.vault.decrypt_json(
            Purpose.CREDENTIALS, _config_location(account), account.config_enc
        )
        return {str(k): str(v) for k, v in dict(value).items()}

    def ask_fields(self, account: Account) -> list[str]:
        return sorted(k for k, mode in account.secret_modes.items() if mode == SECRET_MODE_ASK)

    # ------------------------------------------------------------------ woob session (WM-51)

    def session_state(self, account: Account) -> dict[str, Any]:
        row = self.session.get(AccountSession, account.id)
        if row is None:
            return {}
        value = self.vault.decrypt_json(
            Purpose.SESSIONS, _session_location(account.id), row.storage_enc
        )
        return dict(value) if isinstance(value, dict) else {}

    def save_session_state(self, account: Account, state: dict[str, Any]) -> None:
        blob = self.vault.encrypt_json(Purpose.SESSIONS, _session_location(account.id), state)
        row = self.session.get(AccountSession, account.id)
        if row is None:
            self.session.add(AccountSession(account_id=account.id, storage_enc=blob))
        else:
            row.storage_enc = blob

    def forget_session(self, account: Account, *, actor: str = audit.SYSTEM_ACTOR) -> None:
        """WM-52."""
        self.session.execute(delete(AccountSession).where(AccountSession.account_id == account.id))
        audit.record(self.session, "account.session_forgotten", actor=actor, target=account.name)

    # ------------------------------------------------------------------ deletion (EF-12)

    def delete(
        self, account: Account, *, keep_history: bool, actor: str = audit.SYSTEM_ACTOR
    ) -> None:
        name = account.name
        if keep_history:
            # Reduce the kept history to label and date.
            self.session.execute(
                update(Document)
                .where(Document.account_id == account.id)
                .values(
                    remote_id=None,
                    sha256=None,
                    doc_type=None,
                    format=None,
                    error_kind=None,
                    error_message=None,
                    paperless_task_id=None,
                    paperless_document_id=None,
                )
            )
        else:
            self.session.execute(delete(Document).where(Document.account_id == account.id))
        self.session.execute(delete(Run).where(Run.account_id == account.id))
        self.session.execute(delete(Subscription).where(Subscription.account_id == account.id))
        self.session.execute(delete(AccountSession).where(AccountSession.account_id == account.id))
        self.session.delete(account)
        audit.record(
            self.session,
            "account.deleted",
            actor=actor,
            target=name,
            details={"history_kept": keep_history},
        )

    def set_status(
        self, account: Account, status: AccountStatus, message: str | None = None
    ) -> None:
        account.status = status
        account.status_message = message[:2000] if message else None
