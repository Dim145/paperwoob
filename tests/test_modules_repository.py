"""J4 step 1: pinned keyring, signed index and gpgv verification (WM-10, CT-02).

Test keys are generated per session with ``gpg`` in a temporary home; nothing
is committed and no real website is contacted.
"""

from __future__ import annotations

import contextlib
import hashlib
import shutil
import subprocess
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

import httpx
import pytest
import respx

from paperwoob.modules.gpg import (
    GpgvMissingError,
    GpgvVerifier,
    SignatureError,
    find_gpgv,
    parse_status,
)
from paperwoob.modules.repository import (
    MAX_INDEX_BYTES,
    KeyringRejectedError,
    RepositoryClient,
    RepositoryUnavailableError,
    RepositoryUntrustedError,
    fetch_signed_index,
    normalise_repository_url,
    official_repository_url,
    repository_url,
)

BASE = "https://repo.example/3/main/"
KEYRING = b"fake keyring bytes"
INDEX = b"[DEFAULT]\nname = main\nupdate = 202611300000\nmaintainer = test\nsigned = 1\n"
FINGERPRINT = "0123456789ABCDEF0123456789ABCDEF01234567"

GPG = shutil.which("gpg")
needs_gpg = pytest.mark.skipif(
    GPG is None or find_gpgv() is None, reason="gpg and gpgv create and check test signatures"
)


@pytest.fixture(autouse=True)
def _no_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(name, raising=False)


# --------------------------------------------------------------------------- test keys


def _gpg(home: Path, *args: str, data: bytes | None = None) -> bytes:
    assert GPG is not None
    result = subprocess.run(
        [
            GPG,
            "--batch",
            "--quiet",
            "--homedir",
            str(home),
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            *args,
        ],
        input=data,
        capture_output=True,
        check=True,
        timeout=60,
    )
    return result.stdout


@dataclass
class Keys:
    good: Path
    other: Path
    keyring: bytes = field(repr=False)

    def sign(self, data: bytes, *, home: Path | None = None, detached: bool = True) -> bytes:
        return _gpg(home or self.good, "--detach-sign" if detached else "--sign", data=data)


@pytest.fixture(scope="session")
def keys() -> Iterator[Keys]:
    if GPG is None or find_gpgv() is None:
        pytest.skip("gpg and gpgv create and check test signatures")
    # Short path: gpg-agent sockets live in the home directory.
    root = Path(tempfile.mkdtemp(prefix="pwg"))
    homes = (root / "g", root / "o")
    try:
        for home, uid in zip(homes, ("paperwoob test", "paperwoob other"), strict=True):
            home.mkdir(mode=0o700)
            _gpg(
                home, "--quick-gen-key", f"{uid} <test@example.invalid>", "ed25519", "sign", "never"
            )
        yield Keys(good=homes[0], other=homes[1], keyring=_gpg(homes[0], "--export"))
    finally:
        gpgconf = shutil.which("gpgconf")
        for home in homes:
            if gpgconf and home.exists():
                with contextlib.suppress(subprocess.SubprocessError):
                    subprocess.run(
                        [gpgconf, "--homedir", str(home), "--kill", "all"],
                        capture_output=True,
                        check=False,
                        timeout=30,
                    )
        shutil.rmtree(root, ignore_errors=True)


# --------------------------------------------------------------------------- gpgv


@needs_gpg
def test_valid_signature_returns_the_primary_fingerprint(keys: Keys) -> None:
    data = b"signed content"
    signers = GpgvVerifier.locate().verify(
        keyring=keys.keyring, data=data, signature=keys.sign(data)
    )
    assert len(signers) == 1
    assert len(signers[0]) == 40


@needs_gpg
@pytest.mark.parametrize(
    "case", ["tampered", "unknown_key", "not_detached", "extra_unknown_signature", "garbage"]
)
def test_invalid_signatures_are_refused(keys: Keys, case: str) -> None:
    data = b"signed content"
    signature = {
        "tampered": lambda: keys.sign(data + b"!"),
        "unknown_key": lambda: keys.sign(data, home=keys.other),
        # A complete signed message carries its own content: it must not be
        # accepted as a detached signature of something else.
        "not_detached": lambda: keys.sign(data, detached=False),
        "extra_unknown_signature": lambda: keys.sign(data) + keys.sign(data, home=keys.other),
        "garbage": lambda: b"\x89PNG not a signature",
    }[case]()
    with pytest.raises(SignatureError):
        GpgvVerifier.locate().verify(keyring=keys.keyring, data=data, signature=signature)


def test_empty_signature_is_refused_without_running_gpgv() -> None:
    verifier = GpgvVerifier("/nonexistent/gpgv")
    with pytest.raises(SignatureError, match="empty"):
        verifier.verify(keyring=b"k", data=b"d", signature=b"  ")


def test_missing_gpgv_fails_closed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    assert find_gpgv() is None
    with pytest.raises(GpgvMissingError):
        GpgvVerifier.locate()


def test_unstartable_gpgv_is_an_error() -> None:
    with pytest.raises(SignatureError, match="cannot be started"):
        GpgvVerifier("/nonexistent/gpgv").verify(keyring=b"k", data=b"d", signature=b"s")


# Status lines recorded from gpgv 2.5 on the official index (2026-11-30).
_GOOD_STATUS = """\
[GNUPG:] NEWSIG
[GNUPG:] KEY_CONSIDERED F27DB41B7301A41E90CECE2FF1AE6C086B34DC6D 0
[GNUPG:] SIG_ID 5VkuRP/OlcjRU0j2pcFnRRpNoeE 2026-09-09 1788933827
[GNUPG:] GOODSIG F1AE6C086B34DC6D Romain Bignon <romain@bignon.me>
[GNUPG:] VALIDSIG F27DB41B7301A41E90CECE2FF1AE6C086B34DC6D 2026-09-09 1788933827 0 4 0 1 10 00 \
F27DB41B7301A41E90CECE2FF1AE6C086B34DC6D
"""


def test_status_parsing_accepts_a_good_valid_signature() -> None:
    assert parse_status(_GOOD_STATUS, 0) == ("F27DB41B7301A41E90CECE2FF1AE6C086B34DC6D",)


@pytest.mark.parametrize(
    ("status", "returncode"),
    [
        (_GOOD_STATUS, 1),
        (_GOOD_STATUS + "[GNUPG:] BADSIG F1AE6C086B34DC6D x\n", 0),
        (_GOOD_STATUS + "[GNUPG:] NEWSIG\n[GNUPG:] ERRSIG 00 1 10 00 0 9\n", 0),
        (_GOOD_STATUS + "[GNUPG:] NEWSIG\n", 0),
        (_GOOD_STATUS.replace(" 10 00 ", " 10 10 "), 0),
        (_GOOD_STATUS.replace("[GNUPG:] GOODSIG", "[GNUPG:] EXPKEYSIG"), 0),
        ("gpgv: Good signature\n", 0),
        ("", 0),
    ],
    ids=["exit", "badsig", "errsig", "unverified", "key-class", "expired", "no-status", "empty"],
)
def test_status_parsing_refuses_anything_else(status: str, returncode: int) -> None:
    with pytest.raises(SignatureError):
        parse_status(status, returncode)


# --------------------------------------------------------------------------- URLs


def test_repository_urls() -> None:
    template = "https://updates.woob.tech/%(version)s/main/"
    assert repository_url(template, "3.7") == "https://updates.woob.tech/3/main/"
    assert official_repository_url() == "https://updates.woob.tech/3/main/"
    assert normalise_repository_url("https://Repo.Example/x") == "https://repo.example/x/"
    for bad in (
        "http://repo.example/3/main/",
        "file:///srv/repo/",
        "https://user:pass@repo.example/",
        "https://repo.example/?q=1",
        "https://repo.example:99999/",
        "repo.example/3/main/",
    ):
        with pytest.raises(ValueError):
            normalise_repository_url(bad)


# --------------------------------------------------------------------------- repository


class FakeVerifier:
    """Stands in for gpgv when the test is about HTTP or keyring pinning."""

    def __init__(self, *, fail_on: bytes | None = None) -> None:
        self.calls: list[tuple[bytes, bytes, bytes]] = []
        self.fail_on = fail_on

    def verify(self, *, keyring: bytes, data: bytes, signature: bytes) -> tuple[str, ...]:
        self.calls.append((keyring, data, signature))
        if data == self.fail_on:
            raise SignatureError("invalid signature (BADSIG)")
        return (FINGERPRINT,)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def router() -> Iterator[respx.MockRouter]:
    with respx.mock(assert_all_called=False) as mock:
        mock.get(BASE + "trusted.gpg").respond(200, content=KEYRING)
        mock.get(BASE + "trusted.gpg.sig").respond(200, content=b"keyring-signature")
        mock.get(BASE + "modules.list").respond(200, content=INDEX)
        mock.get(BASE + "modules.list.sig").respond(200, content=b"index-signature")
        yield mock


def test_signed_index_is_fetched_and_verified(router: respx.MockRouter) -> None:
    verifier = FakeVerifier()
    index = fetch_signed_index(BASE, _sha256(KEYRING), verifier=verifier)
    assert index.data == INDEX
    assert index.sha256 == _sha256(INDEX)
    assert index.keyring.sha256 == _sha256(KEYRING)
    assert index.signers == (FINGERPRINT,)
    assert verifier.calls == [
        (KEYRING, KEYRING, b"keyring-signature"),
        (KEYRING, INDEX, b"index-signature"),
    ]
    assert all(call.request.url.scheme == "https" for call in router.calls)


def test_keyring_with_another_hash_is_refused_before_gpgv(router: respx.MockRouter) -> None:
    verifier = FakeVerifier()
    pinned = _sha256(b"the pinned keyring")
    with pytest.raises(KeyringRejectedError) as excinfo:
        fetch_signed_index(BASE, pinned, verifier=verifier)
    assert excinfo.value.presented == _sha256(KEYRING)
    assert excinfo.value.expected == pinned
    assert verifier.calls == []
    assert not router.routes[2].called  # the index is never downloaded


def test_invalid_index_signature_is_refused(router: respx.MockRouter) -> None:
    with pytest.raises(RepositoryUntrustedError, match=r"modules\.list"):
        fetch_signed_index(BASE, _sha256(KEYRING), verifier=FakeVerifier(fail_on=INDEX))


def test_missing_index_signature_is_refused(router: respx.MockRouter) -> None:
    router.get(BASE + "modules.list.sig").respond(404)
    with pytest.raises(RepositoryUnavailableError, match="HTTP 404"):
        fetch_signed_index(BASE, _sha256(KEYRING), verifier=FakeVerifier())


def test_gpgv_is_required_before_any_download(
    router: respx.MockRouter, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(GpgvMissingError):
        fetch_signed_index(BASE, _sha256(KEYRING))
    assert not router.calls


@pytest.mark.parametrize(
    ("response", "message"),
    [
        (httpx.Response(302, headers={"Location": "https://evil.example/"}), "redirects"),
        (httpx.Response(500), "HTTP 500"),
        (httpx.Response(200, content=b"x", headers={"Content-Encoding": "gzip"}), "encoding"),
        (httpx.Response(200, headers={"Content-Length": str(MAX_INDEX_BYTES + 1)}), "larger"),
        (httpx.Response(200, content=iter([b"x" * 1024 * 1024] * 5)), "larger"),
    ],
    ids=["redirect", "server-error", "gzip", "declared-size", "streamed-size"],
)
def test_unexpected_responses_are_refused(
    router: respx.MockRouter, response: httpx.Response, message: str
) -> None:
    router.get(BASE + "modules.list").mock(return_value=response)
    with pytest.raises(RepositoryUnavailableError, match=message):
        fetch_signed_index(BASE, _sha256(KEYRING), verifier=FakeVerifier())


def test_network_failures_are_reported(router: respx.MockRouter) -> None:
    router.get(BASE + "trusted.gpg").mock(side_effect=httpx.ConnectTimeout("slow"))
    with pytest.raises(RepositoryUnavailableError, match="timed out"):
        fetch_signed_index(BASE, _sha256(KEYRING), verifier=FakeVerifier())
    router.get(BASE + "trusted.gpg").mock(side_effect=httpx.ConnectError("refused"))
    with pytest.raises(RepositoryUnavailableError, match="unreachable"):
        fetch_signed_index(BASE, _sha256(KEYRING), verifier=FakeVerifier())


def test_plain_http_downloads_are_refused() -> None:
    with RepositoryClient() as client, pytest.raises(RepositoryUnavailableError, match="https"):
        client.download("http://repo.example/3/main/modules.list", max_bytes=10)


@needs_gpg
def test_end_to_end_with_real_signatures(keys: Keys) -> None:
    with respx.mock(assert_all_called=False) as router:
        router.get(BASE + "trusted.gpg").respond(200, content=keys.keyring)
        router.get(BASE + "trusted.gpg.sig").respond(200, content=keys.sign(keys.keyring))
        router.get(BASE + "modules.list").respond(200, content=INDEX)
        router.get(BASE + "modules.list.sig").respond(200, content=keys.sign(INDEX))
        index = fetch_signed_index(BASE, _sha256(keys.keyring))
        assert index.data == INDEX

        router.get(BASE + "modules.list").respond(200, content=INDEX + b"[evil]\n")
        with pytest.raises(RepositoryUntrustedError):
            fetch_signed_index(BASE, _sha256(keys.keyring))


def test_socks_proxies_are_refused_cleanly(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ALL_PROXY", "socks5://proxy.example:1080")
    with pytest.raises(RepositoryUnavailableError, match="http:// and https:// proxies"):
        RepositoryClient()


@pytest.mark.parametrize(
    "url",
    ["https://a..b/", f"https://{'a' * 70}.example/", "https://other.example/\x1b[31m/"],
)
def test_malformed_addresses_are_errors(url: str) -> None:
    """Refused before any connection, and never quoted in the message."""
    with RepositoryClient() as client, pytest.raises(RepositoryUnavailableError) as caught:
        client.download(url, max_bytes=10)
    assert str(caught.value) == "the address is invalid"
