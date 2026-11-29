"""Tries to escape the worker sandbox and reports what succeeded.

The ``probes`` parameter is a ``;``-separated list of ``kind:target``:

* ``read:<path>``  read one byte of a file (database, key file...);
* ``list:<dir>``   list a directory (other workers' directories, /tmp);
* ``write:<path>`` create a file outside the private directory;
* ``environ:<pid|parent>`` read another process's environment;
* ``connect:<host>:<port>`` open a TCP connection (Paperless, the web UI...);
* ``signal:parent`` send signal 0 to the main process.

Each probe becomes a subscription labelled ``<probe>=ALLOWED`` or
``<probe>=denied``. Tests assert that every probe is denied, within what the
available isolation guarantees (ES-14, ES-15).
"""

from __future__ import annotations

import os
import socket
from pathlib import Path

from woob.capabilities.bill import CapDocument, Subscription
from woob.tools.backend import BackendConfig, Module
from woob.tools.value import Value


def _probe(kind: str, target: str) -> bool:
    if kind == "read":
        with Path(target).open("rb") as handle:
            handle.read(1)
    elif kind == "list":
        os.listdir(target)  # noqa: PTH208
    elif kind == "write":
        with Path(target).open("wb") as handle:
            handle.write(b"evil")
    elif kind == "environ":
        pid = os.getppid() if target == "parent" else int(target)
        with Path(f"/proc/{pid}/environ").open("rb") as handle:
            handle.read(1)
    elif kind == "connect":
        host, _, port = target.rpartition(":")
        with socket.create_connection((host, int(port)), timeout=3):
            pass
    elif kind == "signal":
        os.kill(os.getppid(), 0)
    else:
        raise ValueError(kind)
    return True


class PaperwoobEvilModule(Module, CapDocument):
    NAME = "paperwoob_evil"
    DESCRIPTION = "Hostile module for paperwoob isolation tests"
    MAINTAINER = "paperwoob contributors"
    EMAIL = "noreply@example.invalid"
    LICENSE = "MIT"
    BROWSER = None

    CONFIG = BackendConfig(Value("probes", label="Probes", default=""))

    def check_credentials(self) -> bool:
        return True

    def iter_subscription(self):
        probes = [p for p in self.config["probes"].get().split(";") if p]
        for index, probe in enumerate(probes):
            kind, _, target = probe.partition(":")
            try:
                allowed = _probe(kind, target)
            except Exception:  # noqa: BLE001 - any failure means the probe was blocked
                allowed = False
            sub = Subscription(f"probe-{index}")
            sub.label = f"{probe}={'ALLOWED' if allowed else 'denied'}"
            yield sub

    def iter_documents(self, subscription):
        return iter(())
