"""Detached signature checks with ``gpgv`` (CT-02, WM-10).

woob silently skips signature checks when neither ``gpg`` nor ``gpgv`` is
installed (see ``docs/woob-notes.md``). paperwoob fails closed instead: no
verifier, no repository and no installation.

The keyring given to :meth:`GpgvVerifier.verify` must already be trusted
(pinned by its SHA-256); the signature and the data are untrusted. A result is
accepted only when ``gpgv`` exits with 0 **and** its machine-readable status
reports a good, valid signature for every signature present, with no error
of any kind. ``gpgv`` runs through :mod:`paperwoob.sandbox.confined_exec`:
resource limits, Landlock (read-only files, one private writable directory,
no network) following ``PAPERWOOB_WORKER_SANDBOX``.
"""

from __future__ import annotations

import os
import shutil
import subprocess  # nosec B404
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from paperwoob.sandbox.confined_exec import UNAVAILABLE_EXIT
from paperwoob.worker.client import registry

#: Directory containing the ``paperwoob`` package, for the confined launcher.
_APP_DIR: Final = str(Path(__file__).resolve().parents[2])

#: Status keywords that make a verification fail, whatever else is reported.
_FAILURE_KEYWORDS: Final = frozenset(
    {
        "BADSIG",
        "ERRSIG",
        "EXPSIG",
        "EXPKEYSIG",
        "REVKEYSIG",
        "NO_PUBKEY",
        "NODATA",
        "UNEXPECTED",
        "FAILURE",
        "ERROR",
    }
)
#: OpenPGP signature classes of a document: binary (00) or canonical text (01).
_DOCUMENT_CLASSES: Final = frozenset({"00", "01"})
_STATUS_PREFIX: Final = "[GNUPG:] "
_MAX_OUTPUT: Final = 64 * 1024


class SignatureError(Exception):
    """The signature is missing, invalid or could not be checked."""


class GpgvMissingError(SignatureError):
    """``gpgv`` is not installed: nothing can be verified, so nothing is trusted."""


def find_gpgv() -> str | None:
    return shutil.which("gpgv") or shutil.which("gpgv2")


@dataclass(frozen=True, slots=True)
class GpgvVerifier:
    executable: str
    timeout: float = 60.0
    #: ``PAPERWOOB_WORKER_SANDBOX``: gpgv runs under Landlock like the workers.
    sandbox: str = "auto"

    @classmethod
    def locate(cls, sandbox: str = "auto") -> GpgvVerifier:
        executable = find_gpgv()
        if executable is None:
            raise GpgvMissingError(
                "gpgv is not installed: woob module signatures cannot be verified, "
                "so repositories and installations are refused"
            )
        return cls(str(Path(executable).resolve()), sandbox=sandbox)

    def verify(self, *, keyring: bytes, data: bytes, signature: bytes) -> tuple[str, ...]:
        """Check ``signature`` over ``data``; return the primary key fingerprints."""
        if not signature.strip():
            raise SignatureError("empty signature")
        if not os.access(self.executable, os.X_OK):
            raise SignatureError("gpgv cannot be started")
        with tempfile.TemporaryDirectory(prefix="pw-gpgv-") as tmp:
            work = Path(tmp)
            home = work / "home"
            home.mkdir(mode=0o700)
            keyring_path = work / "keyring.gpg"
            signature_path = work / "data.sig"
            data_path = work / "data"
            keyring_path.write_bytes(keyring)
            signature_path.write_bytes(signature)
            data_path.write_bytes(data)
            status, returncode = self._run(
                [
                    sys.executable,
                    "-m",
                    "paperwoob.sandbox.confined_exec",
                    self.sandbox,
                    str(home),
                    str(work),
                    "--",
                    self.executable,
                    "--homedir",
                    str(home),
                    "--status-fd",
                    "1",
                    "--keyring",
                    str(keyring_path),
                    "--",
                    str(signature_path),
                    str(data_path),
                ],
                cwd=work,
                home=home,
            )
        return parse_status(status, returncode)

    def _run(self, command: list[str], *, cwd: Path, home: Path) -> tuple[str, int]:
        env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(home),
            "LANG": "C",
            "LC_ALL": "C",
            "PYTHONPATH": _APP_DIR,
            "PYTHONSAFEPATH": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        # Fixed binary of the image, argument list, no shell.
        try:
            process = subprocess.Popen(  # noqa: S603  # nosec B603
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=cwd,
                env=env,
                close_fds=True,
                start_new_session=True,
            )
        except OSError as exc:
            raise SignatureError(f"gpgv cannot be started ({exc.strerror})") from None
        # Registered so that the orphan reaper never steals its exit status.
        registry.add(process)
        try:
            output, errors = process.communicate(timeout=self.timeout)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            raise SignatureError("gpgv timed out") from None
        finally:
            registry.remove(process)
        if process.returncode == UNAVAILABLE_EXIT and b"Landlock" in errors[-4096:]:
            raise SignatureError(
                "gpgv cannot be confined: Landlock is required (PAPERWOOB_WORKER_SANDBOX) "
                "but not available on this kernel"
            )
        if len(output) > _MAX_OUTPUT:
            raise SignatureError("invalid signature (gpgv output too large)")
        return output.decode("ascii", errors="replace"), process.returncode


def parse_status(status: str, returncode: int) -> tuple[str, ...]:
    """Interpret ``gpgv --status-fd`` output. Raises :class:`SignatureError`."""
    records = [
        line[len(_STATUS_PREFIX) :].split()
        for line in status.splitlines()
        if line.startswith(_STATUS_PREFIX)
    ]
    records = [record for record in records if record]
    keywords = [record[0] for record in records]
    failures = sorted(_FAILURE_KEYWORDS.intersection(keywords))
    if failures:
        raise SignatureError(f"invalid signature ({', '.join(failures)})")
    if returncode != 0:
        raise SignatureError(f"invalid signature (gpgv exit code {returncode})")
    valid = [record for record in records if record[0] == "VALIDSIG"]
    signatures = keywords.count("NEWSIG")
    if not valid or len(valid) != signatures or keywords.count("GOODSIG") != len(valid):
        raise SignatureError("invalid signature (not every signature is good and valid)")
    fingerprints: list[str] = []
    for record in valid:
        if len(record) < 11 or record[9] not in _DOCUMENT_CLASSES:
            raise SignatureError("invalid signature (not a document signature)")
        fingerprints.append(record[10].upper())
    return tuple(dict.fromkeys(fingerprints))
