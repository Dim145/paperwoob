"""The administrator account (ES-20, ES-04): creation, login checks, TOTP.

paperwoob has a single administrator in ``local`` mode. In ``proxy`` mode a
user row is created for each identity the trusted proxy presents, without a
password.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from paperwoob.auth import passwords, totp
from paperwoob.db.models import User
from paperwoob.vault import Location, Purpose, Vault

USERNAME_MAX = 150


class UserError(ValueError):
    """A user-facing validation problem (the message is a translation key)."""


def _now() -> datetime:
    return datetime.now(UTC)


def _totp_location(user: User) -> Location:
    return Location("users", "totp_secret_enc", str(user.id))


def admin_exists(db: Session) -> bool:
    return bool(db.scalar(select(func.count()).select_from(User)))


def by_username(db: Session, username: str) -> User | None:
    return db.scalar(select(User).where(User.username == username))


def validate_username(username: str) -> str:
    username = username.strip()
    if not username or len(username) > USERNAME_MAX:
        raise UserError("invalid_username")
    if any(not (ch.isalnum() or ch in "._@-") for ch in username):
        raise UserError("invalid_username")
    return username


def create_admin(db: Session, username: str, password: str) -> User:
    username = validate_username(username)
    if passwords.weaknesses(password, username):
        raise UserError("weak_password")
    now = _now()
    user = User(
        username=username,
        password_hash=passwords.hash_password(password),
        password_changed_at=now,
    )
    db.add(user)
    db.flush()
    return user


def proxy_user(db: Session, username: str) -> User:
    """The user row of a proxy identity, created on first sight (ES-21)."""
    username = validate_username(username)
    user = by_username(db, username)
    if user is None:
        user = User(username=username, password_hash=None)
        db.add(user)
        db.flush()
    return user


def check_password(user: User | None, password: str) -> bool:
    """Constant work whether or not the user exists."""
    ok = passwords.verify_password(user.password_hash if user else None, password)
    if (
        ok
        and user is not None
        and user.password_hash
        and passwords.needs_rehash(user.password_hash)
    ):
        user.password_hash = passwords.hash_password(password)
    return ok


def record_login(user: User, *, success: bool) -> None:
    if success:
        user.failed_attempts = 0
        user.last_login_at = _now()
    else:
        user.failed_attempts += 1


def change_password(user: User, current: str, new: str) -> None:
    if not check_password(user, current):
        raise UserError("wrong_password")
    if passwords.weaknesses(new, user.username):
        raise UserError("weak_password")
    user.password_hash = passwords.hash_password(new)
    user.password_changed_at = _now()


# --------------------------------------------------------------------------- TOTP


def totp_secret(user: User, vault: Vault) -> str | None:
    if user.totp_secret_enc is None:
        return None
    return vault.decrypt(Purpose.AUTH, _totp_location(user), user.totp_secret_enc).decode()


def verify_totp(user: User, vault: Vault, code: str) -> bool:
    """A valid, never used TOTP code (the step is remembered, replay refused)."""
    secret = totp_secret(user, vault)
    if not user.totp_enabled or secret is None:
        return False
    step = totp.verify(secret, code, user.totp_last_step)
    if step is None:
        return False
    user.totp_last_step = step
    return True


def use_recovery_code(user: User, code: str) -> bool:
    remaining = totp.consume_recovery_code(list(user.recovery_codes_hash or []), code)
    if remaining is None:
        return False
    user.recovery_codes_hash = remaining
    return True


def verify_second_factor(user: User, vault: Vault, code: str) -> bool:
    if totp.looks_like_recovery_code(code):
        return use_recovery_code(user, code)
    return verify_totp(user, vault, code)


@dataclass(frozen=True, slots=True)
class Enrollment:
    secret: str
    uri: str
    qr: str


def enrollment(secret: str, username: str) -> Enrollment:
    uri = totp.provisioning_uri(secret, username)
    return Enrollment(secret=secret, uri=uri, qr=totp.qr_data_uri(uri))


def enable_totp(user: User, vault: Vault, secret: str, code: str) -> list[str] | None:
    """Enable TOTP if ``code`` matches ``secret``; returns the new recovery codes."""
    step = totp.verify(secret, code, None)
    if step is None:
        return None
    user.totp_secret_enc = vault.encrypt(Purpose.AUTH, _totp_location(user), secret.encode())
    user.totp_enabled = True
    user.totp_last_step = step
    codes = totp.new_recovery_codes()
    user.recovery_codes_hash = codes.hashes
    return codes.codes


def regenerate_recovery_codes(user: User) -> list[str]:
    codes = totp.new_recovery_codes()
    user.recovery_codes_hash = codes.hashes
    return codes.codes


def disable_totp(user: User) -> None:
    user.totp_enabled = False
    user.totp_secret_enc = None
    user.totp_last_step = None
    user.recovery_codes_hash = None
