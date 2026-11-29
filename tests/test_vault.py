from __future__ import annotations

import pytest

from paperwoob.cli import generate_key
from paperwoob.sensitive import MasterKey
from paperwoob.vault import Location, Purpose, Vault, VaultError, key_id

LOC = Location("accounts", "config_enc", "1")


def _key() -> MasterKey:
    return MasterKey.from_base64(generate_key())


def test_roundtrip_bytes_and_json() -> None:
    vault = Vault([_key()])
    blob = vault.encrypt(Purpose.CREDENTIALS, LOC, b"hello")
    assert vault.decrypt(Purpose.CREDENTIALS, LOC, blob) == b"hello"
    data = {"login": "bob", "password": "pw-bob", "n": 3}
    assert (
        vault.decrypt_json(
            Purpose.CREDENTIALS, LOC, vault.encrypt_json(Purpose.CREDENTIALS, LOC, data)
        )
        == data
    )


def test_ciphertext_does_not_contain_plaintext() -> None:
    vault = Vault([_key()])
    blob = vault.encrypt_json(Purpose.CREDENTIALS, LOC, {"password": "very-recognisable-secret"})
    assert b"very-recognisable-secret" not in blob


def test_nonces_are_random() -> None:
    vault = Vault([_key()])
    assert vault.encrypt(Purpose.SETTINGS, LOC, b"x") != vault.encrypt(Purpose.SETTINGS, LOC, b"x")


@pytest.mark.parametrize(
    ("purpose", "location"),
    [
        (Purpose.CREDENTIALS, Location("accounts", "config_enc", "2")),  # other row
        (Purpose.CREDENTIALS, Location("accounts", "other_enc", "1")),  # other column
        (Purpose.CREDENTIALS, Location("settings", "config_enc", "1")),  # other table
        (Purpose.SESSIONS, LOC),  # other purpose (other sub-key)
    ],
)
def test_ciphertext_is_bound_to_its_location(purpose: Purpose, location: Location) -> None:
    vault = Vault([_key()])
    blob = vault.encrypt(Purpose.CREDENTIALS, LOC, b"secret")
    with pytest.raises(VaultError, match="failed authentication"):
        vault.decrypt(purpose, location, blob)


def test_tampering_is_detected() -> None:
    vault = Vault([_key()])
    blob = bytearray(vault.encrypt(Purpose.CREDENTIALS, LOC, b"secret"))
    blob[-1] ^= 1
    with pytest.raises(VaultError):
        vault.decrypt(Purpose.CREDENTIALS, LOC, bytes(blob))


@pytest.mark.parametrize("blob", [b"", b"\x01short", b"\x02" + b"\x00" * 40])
def test_malformed_blobs(blob: bytes) -> None:
    with pytest.raises(VaultError):
        Vault([_key()]).decrypt(Purpose.CREDENTIALS, LOC, blob)


def test_unknown_key_message_reveals_no_secret() -> None:
    old, new = _key(), _key()
    blob = Vault([old]).encrypt(Purpose.CREDENTIALS, LOC, b"secret")
    with pytest.raises(VaultError) as info:
        Vault([new]).decrypt(Purpose.CREDENTIALS, LOC, blob)
    message = str(info.value)
    assert "not configured" in message
    assert old.to_base64() not in message
    assert new.to_base64() not in message


def test_rotation_with_several_keys() -> None:
    old, new = _key(), _key()
    blob = Vault([old]).encrypt(Purpose.CREDENTIALS, LOC, b"secret")
    rotating = Vault([new, old])
    assert not rotating.is_current(blob)
    assert rotating.decrypt(Purpose.CREDENTIALS, LOC, blob) == b"secret"
    rotated = rotating.reencrypt(Purpose.CREDENTIALS, LOC, blob)
    assert rotating.is_current(rotated)
    assert Vault([new]).decrypt(Purpose.CREDENTIALS, LOC, rotated) == b"secret"


def test_key_ids_are_stable_and_distinct() -> None:
    key = _key()
    assert key_id(key) == key_id(MasterKey(key.reveal()))
    assert key_id(key) != key_id(_key())
    assert len(key_id(key)) == 8


def test_location_rejects_nul() -> None:
    vault = Vault([_key()])
    with pytest.raises(ValueError, match="NUL"):
        vault.encrypt(Purpose.CREDENTIALS, Location("a", "b", "x\x00y"), b"")


def test_vault_needs_a_key() -> None:
    with pytest.raises(ValueError, match="at least one"):
        Vault([])
