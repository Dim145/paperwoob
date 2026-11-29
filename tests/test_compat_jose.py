"""The minimal jose shim used by woob modules (bouygues) inside workers."""

from __future__ import annotations

import base64
import json
import subprocess
import sys
from pathlib import Path

import pytest

from paperwoob.compat.jose import jwt
from paperwoob.compat.jose.exceptions import JWTError
from paperwoob.worker.client import worker_environment


def _b64(data: dict[str, object]) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")


TOKEN = f"{_b64({'alg': 'RS256'})}.{_b64({'id_personne': '123', 'sub': 'x'})}.sig"


def test_unverified_claims_and_header() -> None:
    assert jwt.get_unverified_claims(TOKEN) == {"id_personne": "123", "sub": "x"}
    assert jwt.get_unverified_header(TOKEN.encode()) == {"alg": "RS256"}


@pytest.mark.parametrize(
    "token", ["a.b", "a.b.c.d", "x.!!!.y", f"{_b64({})}.{_b64([1])}.s", "a" * 70_000]
)  # type: ignore[list-item]
def test_invalid_tokens(token: str) -> None:
    with pytest.raises(JWTError):
        jwt.get_unverified_claims(token)


def test_verification_is_not_available() -> None:
    with pytest.raises(JWTError, match="not available"):
        jwt.decode(TOKEN, "key", algorithms=["HS256"])
    with pytest.raises(JWTError):
        jwt.encode({"a": 1}, "key")


def test_shim_is_importable_as_jose_in_workers_only(tmp_path: Path) -> None:
    env = worker_environment(tmp_path, "UTC")
    code = (
        "import sys; from jose import jwt; "
        "print(jwt.get_unverified_claims(sys.argv[1])['id_personne'])"
    )
    result = subprocess.run(
        [sys.executable, "-c", code, TOKEN], env=env, capture_output=True, text=True, check=False
    )
    assert result.stdout.strip() == "123", result.stderr
    # The main process does not see a top-level ``jose``.
    assert "jose" not in sys.modules


def test_metadata_shim_satisfies_woob_requirement_check(tmp_path: Path) -> None:
    env = worker_environment(tmp_path, "UTC")
    code = (
        "from paperwoob.compat import metadata; metadata.install(); "
        "import importlib.metadata as m; from packaging.version import Version; "
        "from packaging.specifiers import SpecifierSet; "
        "v = m.distribution('python-jose').version; print(v, Version(v) in SpecifierSet('>=3.3'))"
    )
    result = subprocess.run(
        [sys.executable, "-c", code], env=env, capture_output=True, text=True, check=False
    )
    assert result.stdout.strip() == "3.5.0+paperwoob.shim True", result.stderr


def test_no_jose_metadata_on_disk() -> None:
    """Scanners read dist-info directories: none must claim to be python-jose."""
    import importlib.metadata as m

    assert not [d for d in m.distributions() if (d.metadata["Name"] or "").lower() == "python-jose"]
