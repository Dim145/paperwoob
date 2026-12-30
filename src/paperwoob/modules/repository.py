"""Signed woob repositories: pinned keyring and signed index (WM-10, CT-02).

Facts verified in woob 3.7 (``docs/woob-notes.md``): a repository serves
``modules.list``, ``trusted.gpg`` and their detached ``.sig`` files; woob
trusts a new keyring on first use and never checks ``modules.list.sig``.
paperwoob is stricter:

* ``gpgv`` must be present before anything is downloaded (fail closed);
* the keyring is accepted only when its SHA-256 equals the pinned value, and
  it is never handed to ``gpgv`` before that check;
* the index is accepted only with a valid signature from that keyring;
* downloads use HTTPS with certificate verification, no redirect, no content
  encoding and a size limit per file. Parsing the index is done elsewhere,
  on verified bytes only.

The main process never uses a woob browser here: no module code is involved.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import ssl
from dataclasses import dataclass, field
from types import TracebackType
from typing import Final, Protocol
from urllib.parse import urlsplit, urlunsplit

import httpx

from paperwoob import __version__
from paperwoob.constants import OFFICIAL_WOOB_REPOSITORY
from paperwoob.module_paths import woob_core_version
from paperwoob.modules.gpg import GpgvMissingError, GpgvVerifier, SignatureError

INDEX: Final = "modules.list"
KEYRING: Final = "trusted.gpg"
SIGNATURE_SUFFIX: Final = ".sig"

#: The official index is about 72 KiB (294 modules), its keyring 3.4 KiB and
#: each signature 310 bytes (2026-11-30); the limits leave a wide margin.
MAX_INDEX_BYTES: Final = 4 * 1024**2
MAX_KEYRING_BYTES: Final = 256 * 1024
MAX_SIGNATURE_BYTES: Final = 64 * 1024

_PROXY_VARIABLES: Final = ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy")


class RepositoryError(Exception):
    """A repository cannot be used. The message is safe to show and log."""


class RepositoryUnavailableError(RepositoryError):
    """Network or HTTP failure: the repository may work again later."""


class RepositoryUntrustedError(RepositoryError):
    """A keyring or a signature was refused: never retried silently."""


class KeyringRejectedError(RepositoryUntrustedError):
    """The repository keyring is not the pinned one (WM-10)."""

    def __init__(self, url: str, presented: str, expected: str) -> None:
        super().__init__(
            f"{url}: keyring refused, its SHA-256 is {presented} but {expected} is pinned "
            "(PAPERWOOB_WOOB_KEYRING_FINGERPRINT)"
        )
        self.url = url
        self.presented = presented
        self.expected = expected


class SignatureVerifier(Protocol):
    def verify(self, *, keyring: bytes, data: bytes, signature: bytes) -> tuple[str, ...]: ...


@dataclass(frozen=True, slots=True)
class TrustedKeyring:
    data: bytes = field(repr=False)
    sha256: str


@dataclass(frozen=True, slots=True)
class SignedIndex:
    """``modules.list`` bytes whose signature has been verified."""

    url: str
    data: bytes = field(repr=False)
    sha256: str
    keyring: TrustedKeyring
    signers: tuple[str, ...]


def normalise_repository_url(url: str) -> str:
    """Absolute ``https://`` URL ending with ``/``, without credentials or query."""
    parts = urlsplit(url.strip())
    if parts.scheme != "https" or not parts.hostname:
        raise ValueError("a woob repository URL must be an absolute https:// URL")
    if parts.username or parts.password:
        raise ValueError("a woob repository URL must not contain credentials")
    if parts.query or parts.fragment:
        raise ValueError("a woob repository URL must not contain a query string or fragment")
    try:
        parts.port  # noqa: B018 - accessing .port validates it
    except ValueError:
        raise ValueError("a woob repository URL has an invalid port") from None
    path = parts.path if parts.path.endswith("/") else f"{parts.path}/"
    return urlunsplit(("https", parts.netloc.lower(), path, "", ""))


def repository_url(template: str, core_version: str) -> str:
    """Expand ``%(version)s`` with the woob major version, as woob's ``sources.list``."""
    major = core_version.split(".", 1)[0]
    if not major.isdigit():
        raise ValueError(f"unexpected woob version {core_version!r}")
    return normalise_repository_url(template.replace("%(version)s", major))


def official_repository_url() -> str:
    return repository_url(OFFICIAL_WOOB_REPOSITORY, woob_core_version())


def _proxy_from_environment() -> str | None:
    """ES-51: the outbound proxy configured for websites also applies here."""
    for name in _PROXY_VARIABLES:
        value = os.environ.get(name, "").strip()
        if value:
            if urlsplit(value if "://" in value else f"http://{value}").scheme not in {
                "http",
                "https",
            }:
                raise RepositoryUnavailableError(
                    f"{name}: only http:// and https:// proxies are supported for woob repositories"
                )
            return value
    return None


class RepositoryClient:
    """Bounded HTTPS downloads from woob repositories."""

    def __init__(
        self, *, timeout: float = 30.0, transport: httpx.BaseTransport | None = None
    ) -> None:
        self._http = httpx.Client(
            headers={"User-Agent": f"paperwoob/{__version__}", "Accept-Encoding": "identity"},
            verify=ssl.create_default_context(),
            trust_env=False,
            proxy=None if transport is not None else _proxy_from_environment(),
            transport=transport,
            follow_redirects=False,
            timeout=httpx.Timeout(timeout, connect=10.0),
        )

    def __enter__(self) -> RepositoryClient:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        self._http.close()

    def download(self, url: str, *, max_bytes: int) -> bytes:
        if urlsplit(url).scheme != "https":
            raise RepositoryUnavailableError(f"{url}: only https:// downloads are allowed")
        chunks: list[bytes] = []
        try:
            with self._http.stream("GET", url) as response:
                _check_response(url, response, max_bytes)
                size = 0
                for chunk in response.iter_raw():
                    size += len(chunk)
                    if size > max_bytes:
                        raise RepositoryUnavailableError(f"{url}: larger than {max_bytes} bytes")
                    chunks.append(chunk)
        except (httpx.InvalidURL, UnicodeError):
            # Control characters, empty or too long host labels...
            raise RepositoryUnavailableError("the address is invalid") from None
        except httpx.TimeoutException:
            raise RepositoryUnavailableError(f"{url}: timed out") from None
        except httpx.HTTPError as exc:
            raise RepositoryUnavailableError(f"{url}: unreachable ({type(exc).__name__})") from None
        return b"".join(chunks)


def _check_response(url: str, response: httpx.Response, max_bytes: int) -> None:
    status = response.status_code
    if 300 <= status < 400:
        raise RepositoryUnavailableError(f"{url}: redirects are refused (HTTP {status})")
    if status != 200:
        raise RepositoryUnavailableError(f"{url}: HTTP {status}")
    encoding = response.headers.get("Content-Encoding", "identity").strip().lower()
    if encoding not in {"", "identity"}:
        raise RepositoryUnavailableError(f"{url}: unexpected content encoding {encoding!r}")
    declared = response.headers.get("Content-Length", "").strip()
    if declared.isdigit() and int(declared) > max_bytes:
        raise RepositoryUnavailableError(f"{url}: larger than {max_bytes} bytes")


def _verify(
    verifier: SignatureVerifier, what: str, *, keyring: bytes, data: bytes, signature: bytes
) -> tuple[str, ...]:
    try:
        return verifier.verify(keyring=keyring, data=data, signature=signature)
    except GpgvMissingError:
        raise
    except SignatureError as exc:
        raise RepositoryUntrustedError(f"{what}: {exc}") from None


def fetch_keyring(
    client: RepositoryClient, url: str, pinned_sha256: str, verifier: SignatureVerifier
) -> TrustedKeyring:
    data = client.download(url + KEYRING, max_bytes=MAX_KEYRING_BYTES)
    digest = hashlib.sha256(data).hexdigest()
    expected = pinned_sha256.strip().lower()
    if not hmac.compare_digest(digest, expected):
        raise KeyringRejectedError(url, digest, expected)
    signature = client.download(url + KEYRING + SIGNATURE_SUFFIX, max_bytes=MAX_SIGNATURE_BYTES)
    _verify(verifier, f"{url}{KEYRING}", keyring=data, data=data, signature=signature)
    return TrustedKeyring(data=data, sha256=digest)


def fetch_index(
    client: RepositoryClient, url: str, keyring: TrustedKeyring, verifier: SignatureVerifier
) -> SignedIndex:
    data = client.download(url + INDEX, max_bytes=MAX_INDEX_BYTES)
    signature = client.download(url + INDEX + SIGNATURE_SUFFIX, max_bytes=MAX_SIGNATURE_BYTES)
    signers = _verify(
        verifier, f"{url}{INDEX}", keyring=keyring.data, data=data, signature=signature
    )
    return SignedIndex(
        url=url,
        data=data,
        sha256=hashlib.sha256(data).hexdigest(),
        keyring=keyring,
        signers=signers,
    )


def fetch_signed_index(
    url: str,
    pinned_sha256: str,
    *,
    client: RepositoryClient | None = None,
    verifier: SignatureVerifier | None = None,
) -> SignedIndex:
    """Download and verify a repository index. ``gpgv`` is required first."""
    checker = verifier if verifier is not None else GpgvVerifier.locate()
    base = normalise_repository_url(url)
    http = client if client is not None else RepositoryClient()
    try:
        keyring = fetch_keyring(http, base, pinned_sha256, checker)
        return fetch_index(http, base, keyring, checker)
    finally:
        if client is None:
            http.close()
