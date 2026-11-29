"""Append-only audit trail (ES-30).

Callers pass identifiers and counts only: never a secret value, never personal
data beyond what identifies the target (an account name, a module name).
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from paperwoob.db.models import AuditLog

#: Actor used for actions without a human behind them.
SYSTEM_ACTOR = "system"


def record(
    session: Session,
    event: str,
    *,
    actor: str = SYSTEM_ACTOR,
    target: str | None = None,
    ip: str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    entry = AuditLog(actor=actor, event=event, target=target, ip=ip, details=details)
    session.add(entry)
    return entry
