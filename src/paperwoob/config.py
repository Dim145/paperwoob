"""Configuration loaded from ``PAPERWOOB_*`` environment variables (spec 6.1).

Parsing is strict: any invalid value stops the service with an explicit
message, and *all* problems are reported at once so the operator does not
have to fix them one restart at a time.

Secrets accept a ``_FILE`` variant (Docker/Compose secrets). Setting both the
variable and its ``_FILE`` variant is an error rather than a silent choice.
"""

from __future__ import annotations

import ipaddress
import os
import re
from collections.abc import Callable, Mapping, MutableMapping
from dataclasses import dataclass, field
from datetime import timedelta
from enum import StrEnum
from pathlib import Path
from typing import Final
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from paperwoob.constants import (
    DEFAULT_PORT,
    ENV_PREFIX,
    IMAGE_REF,
    OFFICIAL_WOOB_KEYRING_SHA256,
)
from paperwoob.sensitive import MasterKey, Secret

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


class AuthMode(StrEnum):
    LOCAL = "local"
    PROXY = "proxy"


class SandboxMode(StrEnum):
    AUTO = "auto"
    REQUIRED = "required"
    OFF = "off"


class UpdatePolicy(StrEnum):
    AUTO = "auto"
    NOTIFY = "notify"
    OFF = "off"


class LogLevel(StrEnum):
    DEBUG = "DEBUG"
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"


#: Environment variables holding secrets. They are removed from ``os.environ``
#: once read, so that no child process can ever inherit them by mistake.
SECRET_VARIABLES: Final = (
    "SECRET_KEY",
    "PAPERLESS_TOKEN",
    "APPRISE_URLS",
)

#: Minimum audit-log retention. The database refuses to delete younger rows
#: (see the ``audit_log`` triggers), so the setting cannot go below it.
MIN_AUDIT_RETENTION_DAYS: Final = 30

_DURATION_RE: Final = re.compile(r"^(\d+)\s*([smhd]?)\Z", re.IGNORECASE)
_SIZE_RE: Final = re.compile(r"^(\d+)\s*([kmg]?)b?\Z", re.IGNORECASE)
_HEX64_RE: Final = re.compile(r"^[0-9a-f]{64}\Z")
_HEADER_RE: Final = re.compile(r"^[A-Za-z0-9-]{1,64}\Z")
_HOST_RE: Final = re.compile(r"^(\*\.)?[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?\Z")

_DURATION_UNITS: Final = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}
_SIZE_UNITS: Final = {"": 1, "k": 1024, "m": 1024**2, "g": 1024**3}
_TRUE: Final = frozenset({"1", "true", "yes", "on"})
_FALSE: Final = frozenset({"0", "false", "no", "off"})


class ConfigError(Exception):
    """Raised when the configuration is invalid. Carries every problem found."""

    def __init__(self, problems: list[str]) -> None:
        self.problems = problems
        super().__init__("\n".join(problems))

    def render(self) -> str:
        lines = ["paperwoob cannot start: invalid configuration."]
        lines += [f"  - {problem}" for problem in self.problems]
        return "\n".join(lines)


@dataclass(frozen=True, slots=True)
class Settings:
    """Validated, immutable settings. Secrets are wrapped and never printed."""

    secret_keys: tuple[MasterKey, ...] = field(repr=False)
    data_dir: Path
    paperless_url: str | None
    paperless_token: Secret | None = field(repr=False)
    paperless_public_url: str | None
    ca_bundle: Path | None
    base_url: str | None
    allowed_hosts: tuple[str, ...]
    port: int
    auth_mode: AuthMode
    trusted_proxies: tuple[IPNetwork, ...]
    proxy_user_header: str
    require_totp: bool
    session_idle_timeout: timedelta
    session_max_age: timedelta
    schedule: str
    #: Set in the environment: the interface shows it locked (EF-65).
    schedule_locked: bool
    schedule_jitter: timedelta
    max_concurrent_syncs: int
    worker_timeout: timedelta
    worker_memory_limit: int
    worker_sandbox: SandboxMode
    woob_update_policy: UpdatePolicy
    #: Set in the environment: the interface shows it locked (EF-65).
    woob_update_policy_locked: bool
    woob_keyring_fingerprint: str
    allow_custom_repositories: bool
    allow_unsigned_repositories: bool
    apprise_urls: tuple[Secret, ...] = field(repr=False)
    log_level: LogLevel
    log_retention_days: int
    audit_retention_days: int
    timezone: str

    @property
    def encryption_key(self) -> MasterKey:
        """The key used to encrypt new values (the first one, spec 6.1)."""
        return self.secret_keys[0]

    @property
    def database_path(self) -> Path:
        return self.data_dir / "paperwoob.db"

    @property
    def woob_dir(self) -> Path:
        return self.data_dir / "woob"


# --------------------------------------------------------------------------- parsing helpers


def parse_duration(value: str) -> timedelta:
    """Parse ``30m``, ``12h``, ``15s``, ``1d`` or a bare number of seconds."""
    match = _DURATION_RE.match(value.strip())
    if not match:
        raise ValueError(f"invalid duration {value!r} (expected e.g. 30s, 15m, 12h, 1d)")
    amount, unit = int(match.group(1)), match.group(2).lower()
    return timedelta(seconds=amount * _DURATION_UNITS[unit])


def parse_size(value: str) -> int:
    """Parse ``384m``, ``1g``, ``512k`` or a bare number of bytes (binary units)."""
    match = _SIZE_RE.match(value.strip())
    if not match:
        raise ValueError(f"invalid size {value!r} (expected e.g. 512k, 384m, 1g)")
    amount, unit = int(match.group(1)), match.group(2).lower()
    return amount * _SIZE_UNITS[unit]


def parse_bool(value: str) -> bool:
    lowered = value.strip().lower()
    if lowered in _TRUE:
        return True
    if lowered in _FALSE:
        return False
    raise ValueError(f"invalid boolean {value!r} (expected true or false)")


def parse_http_url(value: str, *, name: str) -> str:
    """Validate an absolute http(s) URL without embedded credentials."""
    url = value.strip().rstrip("/")
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ValueError(f"{name} must be an absolute http:// or https:// URL")
    if parts.username or parts.password:
        raise ValueError(f"{name} must not contain credentials")
    if parts.query or parts.fragment:
        raise ValueError(f"{name} must not contain a query string or fragment")
    try:
        parts.port  # noqa: B018 - accessing .port validates it
    except ValueError as exc:
        raise ValueError(f"{name} has an invalid port") from exc
    return url


def parse_cron(value: str) -> str:
    """A 5-field cron expression with crontab semantics (see ``paperwoob.cron``)."""
    from paperwoob.cron import validate_cron  # noqa: PLC0415 - keeps config imports light

    return validate_cron(value)


def _split_list(value: str) -> list[str]:
    return [item for item in re.split(r"[\s,]+", value.strip()) if item]


# --------------------------------------------------------------------------- loader


class _Reader:
    """Reads variables from a mapping and collects every problem."""

    def __init__(self, environ: Mapping[str, str]) -> None:
        self.environ = environ
        self.problems: list[str] = []

    def raw(self, name: str, *, allow_file: bool = False) -> str | None:
        var = ENV_PREFIX + name
        direct = self.environ.get(var)
        file_path = self.environ.get(var + "_FILE") if allow_file else None
        if direct is not None and file_path is not None:
            self.problems.append(f"{var} and {var}_FILE are both set; keep only one")
            return None
        if file_path is not None:
            try:
                content = Path(file_path).read_text(encoding="utf-8")
            except OSError as exc:
                self.problems.append(f"{var}_FILE: cannot read {file_path!r} ({exc.strerror})")
                return None
            # Files usually end with a newline; nothing else is stripped.
            return content.rstrip("\r\n")
        if direct is not None and direct.strip() == "":
            return None
        return direct

    def get[T](self, name: str, parse: Callable[[str], T], default: T) -> T:
        value = self.raw(name)
        if value is None:
            return default
        try:
            return parse(value)
        except ValueError as exc:
            self.problems.append(f"{ENV_PREFIX}{name}: {exc}")
            return default

    def enum[E: StrEnum](self, name: str, enum: type[E], default: E) -> E:
        def parse(value: str) -> E:
            candidate = value.strip()
            for member in enum:
                if candidate.lower() == member.value.lower():
                    return member
            allowed = ", ".join(m.value for m in enum)
            raise ValueError(f"invalid value {value!r} (allowed: {allowed})")

        return self.get(name, parse, default)

    def int_range(self, name: str, default: int, low: int, high: int) -> int:
        def parse(value: str) -> int:
            try:
                number = int(value.strip())
            except ValueError:
                raise ValueError(f"invalid integer {value!r}") from None
            if not low <= number <= high:
                raise ValueError(f"must be between {low} and {high}")
            return number

        return self.get(name, parse, default)


def _parse_master_keys(reader: _Reader) -> tuple[MasterKey, ...]:
    value = reader.raw("SECRET_KEY", allow_file=True)
    if value is None:
        if not any(p.startswith(f"{ENV_PREFIX}SECRET_KEY") for p in reader.problems):
            reader.problems.append(
                f"{ENV_PREFIX}SECRET_KEY is required (32 random bytes, base64). "
                f"Generate one with:\n"
                f"      docker run --rm {IMAGE_REF} generate-key\n"
                f"    then store it in your env file (mode 600) and back it up "
                f"separately from /data."
            )
        return ()
    keys: list[MasterKey] = []
    for index, encoded in enumerate(value.split(","), start=1):
        try:
            key = MasterKey.from_base64(encoded)
        except ValueError as exc:
            reader.problems.append(
                f"{ENV_PREFIX}SECRET_KEY: key #{index} is invalid ({exc}). "
                f"Generate a valid one with: docker run --rm {IMAGE_REF} generate-key"
            )
            continue
        if key in keys:
            reader.problems.append(f"{ENV_PREFIX}SECRET_KEY: key #{index} is a duplicate")
            continue
        keys.append(key)
    return tuple(keys)


def _parse_hosts(value: str) -> tuple[str, ...]:
    hosts: list[str] = []
    for item in _split_list(value):
        host = item.lower()
        bare = host.removeprefix("[").removesuffix("]")
        try:
            if ipaddress.ip_address(bare).version == 6:
                # Host headers always carry IPv6 addresses in brackets.
                host = f"[{ipaddress.ip_address(bare).compressed}]"
        except ValueError:
            if not _HOST_RE.match(host) or "[" in host or "]" in host:
                raise ValueError(f"invalid host {item!r}") from None
        hosts.append(host)
    if not hosts:
        raise ValueError("at least one host is required")
    return tuple(dict.fromkeys(hosts))


def _parse_networks(value: str) -> tuple[IPNetwork, ...]:
    networks: list[IPNetwork] = []
    for item in _split_list(value):
        try:
            networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            raise ValueError(f"invalid address or CIDR range {item!r}") from None
    return tuple(networks)


def _parse_header_name(value: str) -> str:
    name = value.strip()
    if not _HEADER_RE.match(name):
        raise ValueError(f"invalid header name {value!r}")
    return name


def _parse_fingerprint(value: str) -> str:
    fingerprint = value.strip().lower().replace(":", "").replace(" ", "")
    if not _HEX64_RE.match(fingerprint):
        raise ValueError("must be the SHA-256 of the keyring (64 hexadecimal characters)")
    return fingerprint


def _parse_timezone(value: str) -> str:
    name = value.strip()
    try:
        ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        raise ValueError(f"unknown time zone {value!r}") from None
    return name


def _auth_settings(
    r: _Reader,
) -> tuple[AuthMode, tuple[IPNetwork, ...], str, bool]:
    """ES-20, ES-21, ES-53: authentication mode, trusted proxies, TOTP."""
    auth_mode = r.enum("AUTH_MODE", AuthMode, AuthMode.LOCAL)
    no_proxies: tuple[IPNetwork, ...] = ()
    trusted_proxies = r.get("TRUSTED_PROXIES", _parse_networks, no_proxies)
    if auth_mode is AuthMode.PROXY and not trusted_proxies:
        r.problems.append(
            f"{ENV_PREFIX}TRUSTED_PROXIES is required when {ENV_PREFIX}AUTH_MODE=proxy"
        )
    proxy_user_header = r.get("PROXY_USER_HEADER", _parse_header_name, "Remote-User")
    require_totp = r.get("REQUIRE_TOTP", parse_bool, False)
    if auth_mode is AuthMode.LOCAL and trusted_proxies:
        # Decision 14.2, ES-53: an interface reached through a reverse proxy
        # is likely exposed beyond the LAN; its local login needs TOTP.
        raw = r.raw("REQUIRE_TOTP")
        if raw is not None and raw.strip().lower() in _FALSE:
            r.problems.append(
                f"{ENV_PREFIX}REQUIRE_TOTP cannot be false behind a reverse proxy "
                f"({ENV_PREFIX}TRUSTED_PROXIES is set): two-factor authentication is mandatory"
            )
        require_totp = True
    return auth_mode, trusted_proxies, proxy_user_header, require_totp


def load_settings(environ: Mapping[str, str] | None = None) -> Settings:
    """Load and validate the settings. Raises :class:`ConfigError`."""
    env = os.environ if environ is None else environ
    r = _Reader(env)

    secret_keys = _parse_master_keys(r)
    data_dir = Path(r.raw("DATA_DIR") or "/data")
    if not data_dir.is_absolute():
        r.problems.append(f"{ENV_PREFIX}DATA_DIR must be an absolute path")

    paperless_url = r.get("PAPERLESS_URL", lambda v: parse_http_url(v, name="URL"), None)
    token_value = r.raw("PAPERLESS_TOKEN", allow_file=True)
    paperless_token = Secret(token_value.strip()) if token_value else None
    paperless_public_url = r.get(
        "PAPERLESS_PUBLIC_URL", lambda v: parse_http_url(v, name="URL"), paperless_url
    )

    ca_bundle: Path | None = None
    ca_value = r.raw("CA_BUNDLE")
    if ca_value:
        ca_bundle = Path(ca_value)
        if not ca_bundle.is_file():
            r.problems.append(f"{ENV_PREFIX}CA_BUNDLE: file {ca_value!r} not found")

    base_url = r.get("BASE_URL", lambda v: parse_http_url(v, name="URL"), None)
    default_hosts: tuple[str, ...] = ("localhost",)
    if base_url:
        base_host = urlsplit(base_url).hostname
        if base_host:
            default_hosts = (base_host.lower(), "localhost")
    allowed_hosts = r.get("ALLOWED_HOSTS", _parse_hosts, default_hosts)

    port = r.int_range("PORT", DEFAULT_PORT, 1024, 65535)
    auth_mode, trusted_proxies, proxy_user_header, require_totp = _auth_settings(r)

    session_idle_timeout = r.get("SESSION_IDLE_TIMEOUT", parse_duration, timedelta(minutes=30))
    session_max_age = r.get("SESSION_MAX_AGE", parse_duration, timedelta(hours=12))
    if session_idle_timeout <= timedelta(0) or session_max_age <= timedelta(0):
        r.problems.append("session timeouts must be greater than zero")
    elif session_idle_timeout > session_max_age:
        r.problems.append(
            f"{ENV_PREFIX}SESSION_IDLE_TIMEOUT cannot exceed {ENV_PREFIX}SESSION_MAX_AGE"
        )

    worker_timeout = r.get("WORKER_TIMEOUT", parse_duration, timedelta(minutes=15))
    if worker_timeout < timedelta(seconds=30):
        r.problems.append(f"{ENV_PREFIX}WORKER_TIMEOUT must be at least 30s")
    worker_memory_limit = r.get("WORKER_MEMORY_LIMIT", parse_size, 384 * 1024**2)
    if worker_memory_limit < 64 * 1024**2:
        r.problems.append(f"{ENV_PREFIX}WORKER_MEMORY_LIMIT must be at least 64m")

    apprise_value = r.raw("APPRISE_URLS", allow_file=True)
    apprise_urls = tuple(Secret(u) for u in apprise_value.split()) if apprise_value else ()

    settings = Settings(
        secret_keys=secret_keys,
        data_dir=data_dir,
        paperless_url=paperless_url,
        paperless_token=paperless_token,
        paperless_public_url=paperless_public_url,
        ca_bundle=ca_bundle,
        base_url=base_url,
        allowed_hosts=allowed_hosts,
        port=port,
        auth_mode=auth_mode,
        trusted_proxies=trusted_proxies,
        proxy_user_header=proxy_user_header,
        require_totp=require_totp,
        session_idle_timeout=session_idle_timeout,
        session_max_age=session_max_age,
        schedule=r.get("SCHEDULE", parse_cron, "0 6 * * 1"),
        schedule_locked=r.raw("SCHEDULE") is not None,
        schedule_jitter=r.get("SCHEDULE_JITTER", parse_duration, timedelta(minutes=30)),
        max_concurrent_syncs=r.int_range("MAX_CONCURRENT_SYNCS", 1, 1, 8),
        worker_timeout=worker_timeout,
        worker_memory_limit=worker_memory_limit,
        worker_sandbox=r.enum("WORKER_SANDBOX", SandboxMode, SandboxMode.AUTO),
        woob_update_policy=r.enum("WOOB_UPDATE_POLICY", UpdatePolicy, UpdatePolicy.AUTO),
        woob_update_policy_locked=r.raw("WOOB_UPDATE_POLICY") is not None,
        woob_keyring_fingerprint=r.get(
            "WOOB_KEYRING_FINGERPRINT", _parse_fingerprint, OFFICIAL_WOOB_KEYRING_SHA256
        ),
        allow_custom_repositories=r.get("ALLOW_CUSTOM_REPOSITORIES", parse_bool, False),
        allow_unsigned_repositories=r.get("ALLOW_UNSIGNED_REPOSITORIES", parse_bool, False),
        apprise_urls=apprise_urls,
        log_level=r.enum("LOG_LEVEL", LogLevel, LogLevel.INFO),
        log_retention_days=r.int_range("LOG_RETENTION_DAYS", 90, 1, 3650),
        audit_retention_days=r.int_range(
            "AUDIT_RETENTION_DAYS", 365, MIN_AUDIT_RETENTION_DAYS, 3650
        ),
        timezone=_parse_timezone_from(env, r),
    )
    if r.problems:
        raise ConfigError(r.problems)
    return settings


def _parse_timezone_from(env: Mapping[str, str], reader: _Reader) -> str:
    """``TZ`` is the standard variable, not a ``PAPERWOOB_`` one."""
    value = env.get("TZ", "").strip() or "UTC"
    try:
        return _parse_timezone(value)
    except ValueError as exc:
        reader.problems.append(f"TZ: {exc}")
        return "UTC"


def scrub_secret_environment(environ: MutableMapping[str, str] | None = None) -> None:
    """Remove secret variables from the process environment once loaded.

    Workers are always started with an explicit minimal environment; this is
    defence in depth so that no other child process can inherit them.
    """
    env = os.environ if environ is None else environ
    for name in SECRET_VARIABLES:
        env.pop(ENV_PREFIX + name, None)
