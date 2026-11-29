"""Minimal Landlock binding through ``ctypes`` (ES-14).

Landlock lets an unprivileged process restrict itself (and its future
children) to an allow-list of filesystem paths, TCP ports and signal/abstract
socket scopes. It needs no capability: only ``no_new_privs``.

Supported ABI levels are detected at runtime and every right the kernel does
not know is simply not requested:

* v1 (Linux 5.13): filesystem access rights;
* v2: ``REFER`` (renames/links between directories);
* v3: ``TRUNCATE``;
* v4: TCP ``bind``/``connect`` restrictions;
* v5: ``IOCTL_DEV``;
* v6: scoping of signals and abstract UNIX sockets.

The syscall numbers (444-446) are the same on every architecture.
"""

from __future__ import annotations

import ctypes
import os
import stat
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from paperwoob.hardening import is_linux

_SYS_CREATE_RULESET: Final = 444
_SYS_ADD_RULE: Final = 445
_SYS_RESTRICT_SELF: Final = 446
_CREATE_RULESET_VERSION: Final = 1 << 0
_PR_SET_NO_NEW_PRIVS: Final = 38
#: ``os.O_PATH`` only exists on Linux builds of Python.
_O_PATH: Final = int(getattr(os, "O_PATH", 0o10000000))

# Filesystem rights.
EXECUTE: Final = 1 << 0
WRITE_FILE: Final = 1 << 1
READ_FILE: Final = 1 << 2
READ_DIR: Final = 1 << 3
REMOVE_DIR: Final = 1 << 4
REMOVE_FILE: Final = 1 << 5
MAKE_CHAR: Final = 1 << 6
MAKE_DIR: Final = 1 << 7
MAKE_REG: Final = 1 << 8
MAKE_SOCK: Final = 1 << 9
MAKE_FIFO: Final = 1 << 10
MAKE_BLOCK: Final = 1 << 11
MAKE_SYM: Final = 1 << 12
REFER: Final = 1 << 13  # ABI 2
TRUNCATE: Final = 1 << 14  # ABI 3
IOCTL_DEV: Final = 1 << 15  # ABI 5

# Network rights (ABI 4).
NET_BIND_TCP: Final = 1 << 0
NET_CONNECT_TCP: Final = 1 << 1

# Scopes (ABI 6).
SCOPE_ABSTRACT_UNIX_SOCKET: Final = 1 << 0
SCOPE_SIGNAL: Final = 1 << 1

_RULE_PATH_BENEATH: Final = 1
_RULE_NET_PORT: Final = 2

#: Rights that may be granted on a non-directory file.
_FILE_RIGHTS: Final = EXECUTE | WRITE_FILE | READ_FILE | TRUNCATE | IOCTL_DEV


class LandlockError(OSError):
    """Landlock is available but the restriction could not be applied."""


class _RulesetAttr(ctypes.Structure):
    _fields_ = (
        ("handled_access_fs", ctypes.c_uint64),
        ("handled_access_net", ctypes.c_uint64),
        ("scoped", ctypes.c_uint64),
    )


class _PathBeneathAttr(ctypes.Structure):
    _pack_ = 1
    _fields_ = (
        ("allowed_access", ctypes.c_uint64),
        ("parent_fd", ctypes.c_int32),
    )


class _NetPortAttr(ctypes.Structure):
    _fields_ = (
        ("allowed_access", ctypes.c_uint64),
        ("port", ctypes.c_uint64),
    )


def _libc() -> ctypes.CDLL:
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    return libc


def _check(result: int, what: str) -> int:
    if result < 0:
        errno = ctypes.get_errno()
        raise LandlockError(errno, f"{what}: {os.strerror(errno)}")
    return result


def abi_version() -> int:
    """Return the Landlock ABI version, or 0 if Landlock cannot be used."""
    if not is_linux():
        return 0
    try:
        version = _libc().syscall(
            ctypes.c_long(_SYS_CREATE_RULESET),
            ctypes.c_void_p(None),
            ctypes.c_size_t(0),
            ctypes.c_uint32(_CREATE_RULESET_VERSION),
        )
    except (OSError, AttributeError):
        return 0
    return max(int(version), 0)


def _fs_rights(abi: int) -> int:
    rights = (1 << 13) - 1  # ABI 1: bits 0..12
    if abi >= 2:
        rights |= REFER
    if abi >= 3:
        rights |= TRUNCATE
    if abi >= 5:
        rights |= IOCTL_DEV
    return rights


@dataclass(frozen=True, slots=True)
class Policy:
    """What the confined process may still do."""

    #: Directories or files readable (and executable: Python needs it for
    #: shared libraries) but never writable.
    read_only: tuple[Path, ...] = ()
    #: Directories fully writable (private work directory).
    read_write_dirs: tuple[Path, ...] = ()
    #: Individual files readable and writable (e.g. ``/dev/null``).
    read_write_files: tuple[Path, ...] = ()
    #: TCP ports the process may connect to. ``None`` leaves TCP unrestricted.
    connect_ports: frozenset[int] | None = None


@dataclass(frozen=True, slots=True)
class Status:
    """Effective confinement, reported to the main process and the interface."""

    abi: int
    filesystem: bool = False
    network: bool = False
    scoped: bool = False
    skipped_paths: tuple[str, ...] = field(default=())

    @property
    def applied(self) -> bool:
        return self.filesystem


def _add_path_rule(libc: ctypes.CDLL, ruleset_fd: int, path: Path, access: int) -> bool:
    try:
        fd = os.open(path, _O_PATH | os.O_CLOEXEC)
    except FileNotFoundError:
        return False
    try:
        if not stat.S_ISDIR(os.fstat(fd).st_mode):
            access &= _FILE_RIGHTS
        attr = _PathBeneathAttr(allowed_access=access, parent_fd=fd)
        _check(
            libc.syscall(
                ctypes.c_long(_SYS_ADD_RULE),
                ctypes.c_int(ruleset_fd),
                ctypes.c_int(_RULE_PATH_BENEATH),
                ctypes.byref(attr),
                ctypes.c_uint32(0),
            ),
            f"landlock_add_rule({path})",
        )
    finally:
        os.close(fd)
    return True


def _add_port_rule(libc: ctypes.CDLL, ruleset_fd: int, port: int) -> None:
    attr = _NetPortAttr(allowed_access=NET_CONNECT_TCP, port=port)
    _check(
        libc.syscall(
            ctypes.c_long(_SYS_ADD_RULE),
            ctypes.c_int(ruleset_fd),
            ctypes.c_int(_RULE_NET_PORT),
            ctypes.byref(attr),
            ctypes.c_uint32(0),
        ),
        f"landlock_add_rule(port {port})",
    )


def restrict_self(policy: Policy) -> Status:
    """Apply ``policy`` to the calling process. Irreversible.

    Returns a :class:`Status` with ``abi == 0`` when Landlock is unavailable;
    raises :class:`LandlockError` if it is available but fails.
    Must be called while the process has a single thread.
    """
    abi = abi_version()
    if abi < 1:
        return Status(abi=0)
    libc = _libc()
    fs_rights = _fs_rights(abi)
    net_rights = (
        NET_BIND_TCP | NET_CONNECT_TCP if abi >= 4 and policy.connect_ports is not None else 0
    )
    scoped = SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL if abi >= 6 else 0

    attr = _RulesetAttr(handled_access_fs=fs_rights, handled_access_net=net_rights, scoped=scoped)
    # Pass the structure size the kernel generation expects.
    size = 8 if abi < 4 else 16 if abi < 6 else ctypes.sizeof(_RulesetAttr)
    ruleset_fd = _check(
        libc.syscall(
            ctypes.c_long(_SYS_CREATE_RULESET),
            ctypes.byref(attr),
            ctypes.c_size_t(size),
            ctypes.c_uint32(0),
        ),
        "landlock_create_ruleset",
    )
    skipped: list[str] = []
    try:
        read_rights = EXECUTE | READ_FILE | READ_DIR
        write_rights = fs_rights & ~(
            EXECUTE | MAKE_CHAR | MAKE_BLOCK | MAKE_FIFO | MAKE_SOCK | MAKE_SYM
        )
        rules: Iterable[tuple[Path, int]] = (
            *((p, read_rights) for p in policy.read_only),
            *((p, write_rights) for p in policy.read_write_dirs),
            *(
                (p, READ_FILE | WRITE_FILE | (TRUNCATE & fs_rights))
                for p in policy.read_write_files
            ),
        )
        for path, access in rules:
            if not _add_path_rule(libc, int(ruleset_fd), path, access):
                skipped.append(str(path))
        if net_rights and policy.connect_ports is not None:
            for port in sorted(policy.connect_ports):
                _add_port_rule(libc, int(ruleset_fd), port)

        _check(libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), "prctl(PR_SET_NO_NEW_PRIVS)")
        _check(
            libc.syscall(
                ctypes.c_long(_SYS_RESTRICT_SELF), ctypes.c_int(ruleset_fd), ctypes.c_uint32(0)
            ),
            "landlock_restrict_self",
        )
    finally:
        os.close(int(ruleset_fd))
    return Status(
        abi=abi,
        filesystem=True,
        network=bool(net_rights),
        scoped=bool(scoped),
        skipped_paths=tuple(skipped),
    )
