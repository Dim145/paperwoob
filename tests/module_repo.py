"""A fake signed woob repository served through respx (J4 tests).

Signatures are checked by :class:`FakeVerifier`, which accepts everything but
the payloads it is told to refuse; real ``gpgv`` checks are covered in
``test_modules_repository.py``. Module contents are generated, never real.
"""

from __future__ import annotations

import hashlib
import io
import tarfile
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

import httpx

from paperwoob.modules.gpg import SignatureError

BASE = "https://repo.example/3/main/"
FINGERPRINT = "0123456789ABCDEF0123456789ABCDEF01234567"


class FakeVerifier:
    def __init__(self) -> None:
        self.refused: set[bytes] = set()
        self.calls = 0

    def verify(self, *, keyring: bytes, data: bytes, signature: bytes) -> tuple[str, ...]:
        self.calls += 1
        if data in self.refused or signature != b"sig:" + hashlib.sha256(data).digest():
            raise SignatureError("invalid signature (BADSIG)")
        return (FINGERPRINT,)


def sign(data: bytes) -> bytes:
    return b"sig:" + hashlib.sha256(data).digest()


def module_files(name: str, marker: str = "v1") -> dict[str, bytes]:
    return {
        "__init__.py": f"# {name} {marker}\n".encode(),
        "module.py": f"MARKER = {marker!r}\n".encode(),
        "pages/__init__.py": b"",
    }


def stamp_time(version: str) -> float:
    """File time of a module built at ``version`` in UTC+1, like woob's servers."""
    built = datetime.strptime(version, "%Y%m%d%H%M").replace(tzinfo=UTC)
    return (built - timedelta(hours=1)).timestamp()


def make_tarball(
    name: str,
    files: dict[str, bytes],
    extra: Callable[[tarfile.TarFile], None] | None = None,
    version: str = "202611300000",
) -> bytes:
    buffer = io.BytesIO()
    mtime = stamp_time(version)
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        directory = tarfile.TarInfo(name)
        directory.type = tarfile.DIRTYPE
        directory.mode = 0o2755
        directory.mtime = int(mtime)
        tar.addfile(directory)
        for path, content in files.items():
            info = tarfile.TarInfo(f"{name}/{path}")
            info.size = len(content)
            info.mode = 0o644
            info.mtime = int(mtime)
            tar.addfile(info, io.BytesIO(content))
        if extra is not None:
            extra(tar)
    return buffer.getvalue()


@dataclass
class Entry:
    version: str
    archive: bytes
    dependencies: tuple[str, ...] = ()
    capabilities: tuple[str, ...] = ("CapDocument",)
    woob_spec: str = "~=3.2"


@dataclass
class FakeRepository:
    base: str = BASE
    keyring: bytes = b"fake keyring"
    update: int = 202611300000
    entries: dict[str, Entry] = field(default_factory=dict)
    raw_index: bytes | None = None
    signatures: dict[str, bytes] = field(default_factory=dict)

    @property
    def pin(self) -> str:
        return hashlib.sha256(self.keyring).hexdigest()

    def add(
        self,
        name: str,
        version: str = "202611300000",
        *,
        archive: bytes | None = None,
        marker: str = "v1",
        **kwargs: object,
    ) -> None:
        data = (
            archive
            if archive is not None
            else make_tarball(name, module_files(name, marker), version=version)
        )
        self.entries[name] = Entry(version=version, archive=data, **kwargs)  # type: ignore[arg-type]

    def index(self) -> bytes:
        if self.raw_index is not None:
            return self.raw_index
        lines = [
            "[DEFAULT]",
            "name = main",
            f"update = {self.update}",
            "maintainer = Test <test@example.invalid>",
            "signed = 1",
            "key_update = 202103171007",
            "",
        ]
        for name, entry in self.entries.items():
            lines += [
                f"[{name}]",
                f"version = {entry.version}",
                f"capabilities = {' '.join(entry.capabilities)}",
                f"dependencies = {' '.join(entry.dependencies)}",
                f"description = The {name} module",
                "maintainer = Test <test@example.invalid>",
                "license = LGPLv3+",
                f"woob_spec = {entry.woob_spec}",
                "",
            ]
        return "\n".join(lines).encode()

    def files(self) -> dict[str, bytes]:
        index = self.index()
        files = {
            "trusted.gpg": self.keyring,
            "trusted.gpg.sig": sign(self.keyring),
            "modules.list": index,
            "modules.list.sig": sign(index),
        }
        for name, entry in self.entries.items():
            files[f"{name}.tar.gz"] = entry.archive
            files[f"{name}.tar.gz.sig"] = sign(entry.archive)
        files.update(self.signatures)
        return files

    def handle(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if not url.startswith(self.base):
            return httpx.Response(404)
        content = self.files().get(url[len(self.base) :])
        if content is None:
            return httpx.Response(404)
        return httpx.Response(200, content=content)
