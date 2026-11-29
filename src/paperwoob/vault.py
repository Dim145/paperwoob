"""Encryption of secrets at rest (ES-01, ES-02, ES-03, ES-07).

Design, using only high-level primitives from ``cryptography``:

* one 32-byte **master key** (several during a rotation: the first one
  encrypts, the others only decrypt);
* one **sub-key per purpose** (credentials, sessions, settings, auth),
  derived from the master key with HKDF-SHA256;
* **AES-256-GCM** with a random 96-bit nonce per encryption;
* **associated data** binding every ciphertext to its location
  (table, column, row key): a ciphertext copied to another row or column
  does not decrypt;
* a **key identifier** in the header (derived from the master key with HKDF,
  independent from the encryption sub-keys), so that the right master key is
  picked during a rotation and stale ciphertexts can be found.

Blob layout: ``version (1) | key id (8) | nonce (12) | ciphertext + tag``.

Plaintexts are decrypted at the moment they are used and never cached here.
"""

from __future__ import annotations

import json
import os
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Final

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from paperwoob.sensitive import MasterKey

FORMAT_VERSION: Final = 1
_KEY_ID_SIZE: Final = 8
_NONCE_SIZE: Final = 12
_HEADER_SIZE: Final = 1 + _KEY_ID_SIZE + _NONCE_SIZE
_TAG_SIZE: Final = 16
_SALT: Final = b"paperwoob/vault/v1"


class Purpose(StrEnum):
    """One derived key per kind of secret (ES-01)."""

    CREDENTIALS = "credentials"  # account parameters (accounts.config_enc)
    SESSIONS = "sessions"  # woob session storage (account_sessions.storage_enc)
    SETTINGS = "settings"  # secret settings (settings.value_enc)
    AUTH = "auth"  # administrator TOTP secret (users.totp_secret_enc)


@dataclass(frozen=True, slots=True)
class Location:
    """Where a ciphertext lives; bound to it as associated data."""

    table: str
    column: str
    row_key: str

    def associated_data(self, purpose: Purpose) -> bytes:
        parts = ("paperwoob", f"v{FORMAT_VERSION}", purpose.value, self.table, self.column)
        for part in (*parts, self.row_key):
            if "\x00" in part:
                raise ValueError("location components cannot contain NUL bytes")
        return "\x00".join((*parts, self.row_key)).encode("utf-8")


class VaultError(Exception):
    """A value cannot be decrypted. The message never contains secret material."""


def _hkdf(master: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=_SALT, info=info).derive(master)


def key_id(key: MasterKey) -> bytes:
    """Public identifier of a master key (8 bytes)."""
    return _hkdf(key.reveal(), b"paperwoob/key-id", _KEY_ID_SIZE)


class Vault:
    """Encrypts and decrypts location-bound secrets with the configured master keys."""

    def __init__(self, keys: Sequence[MasterKey]) -> None:
        if not keys:
            raise ValueError("the vault needs at least one master key")
        self._keys: dict[bytes, MasterKey] = {}
        for key in keys:
            self._keys.setdefault(key_id(key), key)
        self._current = key_id(keys[0])

    @property
    def current_key_id(self) -> str:
        return self._current.hex()

    def _aead(self, kid: bytes, purpose: Purpose) -> AESGCM:
        master = self._keys[kid]
        return AESGCM(_hkdf(master.reveal(), b"paperwoob/purpose/" + purpose.value.encode()))

    def derive_key(self, label: str) -> bytes:
        """A 32-byte key for a non-encryption use (CSRF tokens...), derived
        from the current master key. It changes when the master key rotates."""
        return _hkdf(self._keys[self._current].reveal(), b"paperwoob/derived/" + label.encode())

    # ------------------------------------------------------------------ bytes

    def encrypt(self, purpose: Purpose, location: Location, plaintext: bytes) -> bytes:
        nonce = os.urandom(_NONCE_SIZE)
        aad = location.associated_data(purpose)
        ciphertext = self._aead(self._current, purpose).encrypt(nonce, plaintext, aad)
        return bytes([FORMAT_VERSION]) + self._current + nonce + ciphertext

    def decrypt(self, purpose: Purpose, location: Location, blob: bytes) -> bytes:
        if len(blob) < _HEADER_SIZE + _TAG_SIZE or blob[0] != FORMAT_VERSION:
            raise VaultError(f"malformed ciphertext in {location.table}.{location.column}")
        kid = blob[1 : 1 + _KEY_ID_SIZE]
        if kid not in self._keys:
            raise VaultError(
                f"{location.table}.{location.column} (row {location.row_key}) was encrypted "
                f"with a key that is not configured (key id {kid.hex()})"
            )
        nonce = blob[1 + _KEY_ID_SIZE : _HEADER_SIZE]
        try:
            return self._aead(kid, purpose).decrypt(
                nonce, blob[_HEADER_SIZE:], location.associated_data(purpose)
            )
        except InvalidTag:
            raise VaultError(
                f"{location.table}.{location.column} (row {location.row_key}) failed "
                "authentication: wrong location, purpose or corrupted data"
            ) from None

    # ------------------------------------------------------------------ JSON

    def encrypt_json(self, purpose: Purpose, location: Location, value: Any) -> bytes:
        data = json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        return self.encrypt(purpose, location, data)

    def decrypt_json(self, purpose: Purpose, location: Location, blob: bytes) -> Any:
        return json.loads(self.decrypt(purpose, location, blob).decode("utf-8"))

    # ------------------------------------------------------------------ rotation

    @staticmethod
    def blob_key_id(blob: bytes) -> str:
        if len(blob) < _HEADER_SIZE:
            raise VaultError("malformed ciphertext")
        return blob[1 : 1 + _KEY_ID_SIZE].hex()

    def is_current(self, blob: bytes) -> bool:
        return self.blob_key_id(blob) == self.current_key_id

    def reencrypt(self, purpose: Purpose, location: Location, blob: bytes) -> bytes:
        """Decrypt with whichever key matches and encrypt with the current one."""
        return self.encrypt(purpose, location, self.decrypt(purpose, location, blob))
