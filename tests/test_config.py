from __future__ import annotations

import base64
import secrets
from datetime import timedelta
from pathlib import Path

import pytest

from paperwoob.config import (
    AuthMode,
    ConfigError,
    SandboxMode,
    UpdatePolicy,
    load_settings,
    parse_bool,
    parse_cron,
    parse_duration,
    parse_size,
    scrub_secret_environment,
)
from paperwoob.constants import OFFICIAL_WOOB_KEYRING_SHA256


def problems_of(env: dict[str, str]) -> list[str]:
    with pytest.raises(ConfigError) as info:
        load_settings(env)
    return info.value.problems


# --------------------------------------------------------------------------- master key


def test_missing_key_explains_how_to_generate(data_dir: Path) -> None:
    problems = problems_of({"PAPERWOOB_DATA_DIR": str(data_dir)})
    assert len(problems) == 1
    assert "PAPERWOOB_SECRET_KEY is required" in problems[0]
    assert "generate-key" in problems[0]


@pytest.mark.parametrize(
    "value",
    [
        "not base64!",
        base64.b64encode(b"short").decode(),
        base64.b64encode(b"x" * 33).decode(),
        base64.urlsafe_b64encode(b"\xfb" * 32).decode(),  # urlsafe alphabet is refused
    ],
)
def test_invalid_key_is_rejected(base_env: dict[str, str], value: str) -> None:
    problems = problems_of({**base_env, "PAPERWOOB_SECRET_KEY": value})
    assert any("key #1 is invalid" in p for p in problems)


def test_key_rotation_list(base_env: dict[str, str], master_key: str) -> None:
    from paperwoob.cli import generate_key

    old = generate_key()
    settings = load_settings({**base_env, "PAPERWOOB_SECRET_KEY": f"{master_key}, {old}"})
    assert len(settings.secret_keys) == 2
    assert settings.encryption_key.to_base64() == master_key


def test_duplicate_key_is_rejected(base_env: dict[str, str], master_key: str) -> None:
    problems = problems_of({**base_env, "PAPERWOOB_SECRET_KEY": f"{master_key},{master_key}"})
    assert any("duplicate" in p for p in problems)


def test_key_from_file(base_env: dict[str, str], master_key: str, tmp_path: Path) -> None:
    key_file = tmp_path / "key"
    key_file.write_text(master_key + "\n")
    env = {k: v for k, v in base_env.items() if k != "PAPERWOOB_SECRET_KEY"}
    settings = load_settings({**env, "PAPERWOOB_SECRET_KEY_FILE": str(key_file)})
    assert settings.encryption_key.to_base64() == master_key


def test_key_and_file_together_is_an_error(base_env: dict[str, str], tmp_path: Path) -> None:
    key_file = tmp_path / "key"
    key_file.write_text("x")
    problems = problems_of({**base_env, "PAPERWOOB_SECRET_KEY_FILE": str(key_file)})
    assert any("both set" in p for p in problems)


def test_unreadable_key_file(base_env: dict[str, str], tmp_path: Path) -> None:
    env = {k: v for k, v in base_env.items() if k != "PAPERWOOB_SECRET_KEY"}
    problems = problems_of({**env, "PAPERWOOB_SECRET_KEY_FILE": str(tmp_path / "missing")})
    assert any("cannot read" in p for p in problems)


# --------------------------------------------------------------------------- secrecy


def test_settings_repr_hides_secrets(base_env: dict[str, str], master_key: str) -> None:
    token = secrets.token_hex(20)
    settings = load_settings(
        {
            **base_env,
            "PAPERWOOB_PAPERLESS_TOKEN": token,
            "PAPERWOOB_APPRISE_URLS": "ntfys://user:pass@ntfy.example/topic",
        }
    )
    text = repr(settings) + str(settings)
    assert master_key not in text
    assert token not in text
    assert "pass@" not in text
    assert settings.paperless_token is not None
    assert settings.paperless_token.reveal() == token


def test_scrub_removes_secret_variables() -> None:
    env = {
        "PAPERWOOB_SECRET_KEY": "a",
        "PAPERWOOB_PAPERLESS_TOKEN": "b",
        "PAPERWOOB_APPRISE_URLS": "c",
        "PAPERWOOB_PORT": "8080",
    }
    scrub_secret_environment(env)
    assert env == {"PAPERWOOB_PORT": "8080"}


# --------------------------------------------------------------------------- defaults


def test_default_values(base_env: dict[str, str]) -> None:
    s = load_settings(base_env)
    assert s.port == 8080
    assert s.auth_mode is AuthMode.LOCAL
    assert s.allowed_hosts == ("localhost",)
    assert s.require_totp is False
    assert s.session_idle_timeout == timedelta(minutes=30)
    assert s.session_max_age == timedelta(hours=12)
    assert s.schedule == "0 6 * * 1"
    assert s.schedule_jitter == timedelta(minutes=30)
    assert s.max_concurrent_syncs == 1
    assert s.worker_timeout == timedelta(minutes=15)
    assert s.worker_memory_limit == 384 * 1024**2
    assert s.worker_sandbox is SandboxMode.AUTO
    assert s.woob_update_policy is UpdatePolicy.AUTO
    assert s.woob_keyring_fingerprint == OFFICIAL_WOOB_KEYRING_SHA256
    assert s.allow_custom_repositories is False
    assert s.allow_unsigned_repositories is False
    assert s.log_retention_days == 90
    assert s.audit_retention_days == 365
    assert s.timezone == "UTC"
    assert s.paperless_url is None


def test_allowed_hosts_default_from_base_url(base_env: dict[str, str]) -> None:
    s = load_settings({**base_env, "PAPERWOOB_BASE_URL": "https://Paperwoob.Home.lan/"})
    assert s.base_url == "https://Paperwoob.Home.lan"
    assert s.allowed_hosts == ("paperwoob.home.lan", "localhost")


def test_public_url_defaults_to_internal(base_env: dict[str, str]) -> None:
    s = load_settings({**base_env, "PAPERWOOB_PAPERLESS_URL": "http://webserver:8000/"})
    assert s.paperless_url == "http://webserver:8000"
    assert s.paperless_public_url == "http://webserver:8000"


# --------------------------------------------------------------------------- validation


@pytest.mark.parametrize(
    "url",
    [
        "ftp://paperless",
        "paperless:8000",
        "http://user:pass@paperless:8000",
        "http://paperless:8000/?token=x",
        "http://paperless:99999",
    ],
)
def test_invalid_paperless_url(base_env: dict[str, str], url: str) -> None:
    assert problems_of({**base_env, "PAPERWOOB_PAPERLESS_URL": url})


def test_proxy_mode_requires_trusted_proxies(base_env: dict[str, str]) -> None:
    problems = problems_of({**base_env, "PAPERWOOB_AUTH_MODE": "proxy"})
    assert any("TRUSTED_PROXIES is required" in p for p in problems)


def test_proxy_mode_with_trusted_proxies(base_env: dict[str, str]) -> None:
    s = load_settings(
        {
            **base_env,
            "PAPERWOOB_AUTH_MODE": "Proxy",
            "PAPERWOOB_TRUSTED_PROXIES": "172.18.0.0/16, 10.0.0.1",
        }
    )
    assert s.auth_mode is AuthMode.PROXY
    assert [str(n) for n in s.trusted_proxies] == ["172.18.0.0/16", "10.0.0.1/32"]


def test_privileged_port_refused(base_env: dict[str, str]) -> None:
    assert problems_of({**base_env, "PAPERWOOB_PORT": "80"})


def test_short_audit_retention_refused(base_env: dict[str, str]) -> None:
    assert problems_of({**base_env, "PAPERWOOB_AUDIT_RETENTION_DAYS": "7"})


def test_idle_timeout_cannot_exceed_max_age(base_env: dict[str, str]) -> None:
    problems = problems_of(
        {**base_env, "PAPERWOOB_SESSION_IDLE_TIMEOUT": "2h", "PAPERWOOB_SESSION_MAX_AGE": "1h"}
    )
    assert any("cannot exceed" in p for p in problems)


def test_all_problems_are_reported_at_once(data_dir: Path) -> None:
    problems = problems_of(
        {
            "PAPERWOOB_DATA_DIR": str(data_dir),
            "PAPERWOOB_PORT": "nope",
            "PAPERWOOB_WORKER_SANDBOX": "maybe",
            "TZ": "Mars/Olympus",
        }
    )
    assert len(problems) == 4


def test_unknown_enum_value_lists_allowed(base_env: dict[str, str]) -> None:
    problems = problems_of({**base_env, "PAPERWOOB_WOOB_UPDATE_POLICY": "sometimes"})
    assert "allowed: auto, notify, off" in problems[0]


def test_fingerprint_is_normalised(base_env: dict[str, str]) -> None:
    raw = OFFICIAL_WOOB_KEYRING_SHA256.upper()
    colon = ":".join(raw[i : i + 2] for i in range(0, len(raw), 2))
    s = load_settings({**base_env, "PAPERWOOB_WOOB_KEYRING_FINGERPRINT": colon})
    assert s.woob_keyring_fingerprint == OFFICIAL_WOOB_KEYRING_SHA256


def test_relative_data_dir_refused(base_env: dict[str, str]) -> None:
    assert problems_of({**base_env, "PAPERWOOB_DATA_DIR": "data"})


def test_empty_variable_means_default(base_env: dict[str, str]) -> None:
    s = load_settings({**base_env, "PAPERWOOB_PORT": "  ", "PAPERWOOB_BASE_URL": ""})
    assert s.port == 8080
    assert s.base_url is None


# --------------------------------------------------------------------------- parsers


@pytest.mark.parametrize(
    ("value", "expected"),
    [("30m", 1800), ("12h", 43200), ("15s", 15), ("1d", 86400), ("90", 90), ("2H", 7200)],
)
def test_parse_duration(value: str, expected: int) -> None:
    assert parse_duration(value) == timedelta(seconds=expected)


@pytest.mark.parametrize("value", ["", "m", "-5m", "1.5h", "3w", "10 minutes"])
def test_parse_duration_invalid(value: str) -> None:
    with pytest.raises(ValueError, match="invalid duration"):
        parse_duration(value)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("384m", 384 * 1024**2),
        ("1g", 1024**3),
        ("512k", 512 * 1024),
        ("100", 100),
        ("2GB", 2 * 1024**3),
    ],
)
def test_parse_size(value: str, expected: int) -> None:
    assert parse_size(value) == expected


@pytest.mark.parametrize(("value", "expected"), [("true", True), ("Off", False), ("1", True)])
def test_parse_bool(value: str, expected: bool) -> None:
    assert parse_bool(value) is expected


def test_parse_bool_invalid() -> None:
    with pytest.raises(ValueError, match="invalid boolean"):
        parse_bool("maybe")


def test_parse_cron() -> None:
    assert parse_cron(" 0  6 * * 1 ") == "0 6 * * 1"
    with pytest.raises(ValueError, match="five fields"):
        parse_cron("0 6 * *")
    with pytest.raises(ValueError, match="invalid"):
        parse_cron("0 6 * * 1;rm")
    with pytest.raises(ValueError, match="not both"):
        parse_cron("0 6 1 * 1")
    with pytest.raises(ValueError, match="invalid"):
        parse_cron("61 6 * * *")


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("::1", ("[::1]",)),
        ("[0:0:0:0:0:0:0:1]", ("[::1]",)),
        ("192.168.1.10, NAS.lan", ("192.168.1.10", "nas.lan")),
        ("*.home.lan", ("*.home.lan",)),
    ],
)
def test_allowed_hosts_normalisation(
    base_env: dict[str, str], value: str, expected: tuple[str, ...]
) -> None:
    s = load_settings({**base_env, "PAPERWOOB_ALLOWED_HOSTS": value})
    assert s.allowed_hosts == expected


@pytest.mark.parametrize("value", ["*", "[evil", "bad_host", "a..b]", "http://x"])
def test_invalid_allowed_hosts(base_env: dict[str, str], value: str) -> None:
    assert problems_of({**base_env, "PAPERWOOB_ALLOWED_HOSTS": value})


def test_totp_is_mandatory_behind_a_reverse_proxy(base_env: dict[str, str]) -> None:
    """Decision 14.2, ES-53."""
    behind = {**base_env, "PAPERWOOB_TRUSTED_PROXIES": "172.18.0.0/16"}
    assert load_settings(behind).require_totp
    assert not load_settings(base_env).require_totp
    with pytest.raises(ConfigError, match="REQUIRE_TOTP cannot be false"):
        load_settings({**behind, "PAPERWOOB_REQUIRE_TOTP": "false"})
    # Proxy authentication: the proxy owns the login, TOTP included.
    proxy = load_settings({**behind, "PAPERWOOB_AUTH_MODE": "proxy"})
    assert not proxy.require_totp


def test_validation_patterns_refuse_a_trailing_newline() -> None:
    """``$`` matches before a final newline: validation patterns end with ``\\Z``."""
    from paperwoob.auth.totp import _CODE_RE
    from paperwoob.module_paths import validate_module_name

    with pytest.raises(ValueError):
        validate_module_name("bouygues\n")
    assert validate_module_name("bouygues") == "bouygues"
    assert _CODE_RE.match("123456") and not _CODE_RE.match("123456\n")
