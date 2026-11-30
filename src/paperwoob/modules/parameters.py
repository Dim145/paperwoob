"""Evolution of module parameters across updates (WM-34).

After a module changes version (update, rollback, restoration), the
parameters it declares are read again in a confined worker and compared with
those of the previous version. An account whose configuration may no longer
fit — a new required parameter it lacks, a parameter it sets that was
removed or changed type, secrecy or choices — moves to ``config_review``
with the reasons, so that the administrator checks it before the next run
fails: the form points out the new or changed parameters, and the values of
the parameters the module no longer declares are erased. Specifications are
compared by key only; the module's own validation rules still run in workers
only.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from paperwoob import audit
from paperwoob.accounts import AccountService
from paperwoob.config import Settings
from paperwoob.db.models import Account, Module
from paperwoob.enums import AccountStatus
from paperwoob.modules.integrity import modules_in_use
from paperwoob.providers.base import ModuleInfo
from paperwoob.sync.engine import worker_options
from paperwoob.vault import Vault
from paperwoob.worker.client import WorkerSession

_MAX_MESSAGE = 1000


def field_signature(info: ModuleInfo) -> dict[str, dict[str, Any]]:
    """What matters for stored configurations, per declared parameter."""
    return {
        item.key: {
            "kind": item.kind.value,
            "required": item.required,
            "masked": item.masked,
            "choices": sorted(choice.value for choice in item.choices) if item.choices else None,
        }
        for item in info.fields
        if not item.transient
    }


def review_reasons(
    before: dict[str, dict[str, Any]], after: dict[str, dict[str, Any]], keys: set[str]
) -> list[str]:
    """Why an account setting ``keys`` must be reviewed (empty: nothing to do)."""
    reasons: list[str] = []
    for key, spec in sorted(after.items()):
        was_required = bool(before.get(key, {}).get("required"))
        if spec["required"] and not was_required and key not in keys:
            reasons.append(f"new required parameter {key!r}")
    for key in sorted(keys & before.keys()):
        if key not in after:
            reasons.append(f"parameter {key!r} was removed")
        elif any(after[key][part] != before[key][part] for part in ("kind", "masked", "choices")):
            reasons.append(f"parameter {key!r} changed")
    return reasons


def changed_keys(
    before: dict[str, dict[str, Any]], after: dict[str, dict[str, Any]], keys: set[str]
) -> tuple[set[str], set[str]]:
    """(parameters to point out in the form, parameters whose values must go)."""
    highlight = {
        key
        for key, spec in after.items()
        if spec["required"] and not before.get(key, {}).get("required") and key not in keys
    }
    highlight |= {
        key
        for key in keys & before.keys() & after.keys()
        if any(after[key][part] != before[key][part] for part in ("kind", "masked", "choices"))
    }
    return highlight, (keys & before.keys()) - after.keys()


def describe_installed(session: Session, settings: Settings, name: str) -> ModuleInfo:
    with (
        modules_in_use(settings, name, session=session, actor="parameter-check") as directory,
        WorkerSession(worker_options(settings), modules_dir=directory, label="describe") as worker,
    ):
        return worker.describe(name)


@dataclass
class ParameterReview:
    module: str
    #: ``{account name: reasons}`` of the accounts moved to ``config_review``.
    accounts: dict[str, list[str]] = field(default_factory=dict)
    changed: bool = False


def review_parameters(
    session: Session,
    settings: Settings,
    vault: Vault,
    name: str,
    *,
    actor: str,
    info: ModuleInfo | None = None,
) -> ParameterReview:
    """Record the parameters of the installed version; flag affected accounts. Commits."""
    module = session.get(Module, name)
    if module is None or module.installed_version is None:
        return ParameterReview(name)
    after = field_signature(
        info if info is not None else describe_installed(session, settings, name)
    )
    before = module.config_fields
    module.config_fields = after
    review = ParameterReview(name, changed=before is not None and before != after)
    if review.changed and before is not None:
        service = AccountService(session, vault)
        for account in session.scalars(select(Account).where(Account.module == name)):
            params = service.params(account)
            keys = set(params) | set(service.ask_fields(account))
            reasons = review_reasons(before, after, keys)
            if not reasons:
                continue
            review.accounts[account.name] = reasons
            highlight, removed = changed_keys(before, after, keys)
            if removed:
                # WM-34: values of parameters the module no longer declares are erased.
                service.set_params(account, {k: v for k, v in params.items() if k not in removed})
                account.secret_modes = {
                    k: v for k, v in (account.secret_modes or {}).items() if k not in removed
                }
            account.review_fields = sorted(highlight)
            account.needs_review = True
            if account.status is not AccountStatus.DISABLED:
                service.set_status(
                    account,
                    AccountStatus.CONFIG_REVIEW,
                    f"module {name} {module.installed_version}: {'; '.join(reasons)}"[
                        :_MAX_MESSAGE
                    ],
                )
            audit.record(
                session,
                "account.config_review",
                actor=actor,
                target=account.name,
                details={"module": name, "version": module.installed_version, "reasons": reasons},
            )
    session.commit()
    return review
