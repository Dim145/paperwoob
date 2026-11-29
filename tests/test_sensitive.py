from __future__ import annotations

import pickle

import pytest

from paperwoob.cli import generate_key
from paperwoob.sensitive import MasterKey, Secret


def test_secret_is_masked_everywhere() -> None:
    secret = Secret("hunter2-very-secret")
    assert "hunter2" not in repr(secret)
    assert "hunter2" not in str(secret)
    assert "hunter2" not in f"{secret}"
    assert secret.reveal() == "hunter2-very-secret"


def test_secret_equality_and_unhashable() -> None:
    assert Secret("a") == Secret("a")
    assert Secret("a") != Secret("b")
    with pytest.raises(TypeError):
        hash(Secret("a"))


def test_secrets_cannot_be_pickled() -> None:
    with pytest.raises(TypeError):
        pickle.dumps(Secret("a"))
    with pytest.raises(TypeError):
        pickle.dumps(MasterKey(b"k" * 32))


def test_master_key_roundtrip() -> None:
    encoded = generate_key()
    key = MasterKey.from_base64(encoded)
    assert key.to_base64() == encoded
    assert len(key.reveal()) == 32
    assert encoded not in repr(key)


def test_master_key_size_is_enforced() -> None:
    with pytest.raises(ValueError, match="exactly 32 bytes"):
        MasterKey(b"short")


def test_generated_keys_are_unique() -> None:
    assert len({generate_key() for _ in range(100)}) == 100
