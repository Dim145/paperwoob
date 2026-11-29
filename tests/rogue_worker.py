"""A worker that speaks the protocol in hostile ways (protocol robustness tests).

Usage: python rogue_worker.py SCENARIO
"""

from __future__ import annotations

import os
import sys

from paperwoob.enums import ErrorKind, InteractionKind
from paperwoob.providers.base import DownloadedFile, ModuleInfo, Question
from paperwoob.worker.protocol import (
    Downloaded,
    Error,
    Interaction,
    Opened,
    Ready,
    SandboxReport,
    read_request,
    write_frame,
)

scenario = sys.argv[1]
stdin = os.fdopen(0, "rb", buffering=0)
stdout = os.fdopen(1, "wb")

read_request(stdin)  # setup
write_frame(stdout, Ready(sandbox=SandboxReport(), python="rogue"))
read_request(stdin)  # open
write_frame(stdout, Opened(module=ModuleInfo(name="rogue")))
read_request(stdin)  # first operation

if scenario == "forged_error":
    write_frame(stdout, Error(kind=ErrorKind.PAPERLESS_AUTH, message="forged"))
elif scenario == "interaction_spam":
    while True:
        write_frame(stdout, Interaction(question=Question(kind=InteractionKind.APP_VALIDATION)))
        read_request(stdin)
elif scenario == "fifo":
    os.mkfifo("download-1.pdf")
    write_frame(
        stdout, Downloaded(file=DownloadedFile(name="download-1.pdf", format="pdf", size=1))
    )
elif scenario == "oversized":
    stdout.write((1 << 31).to_bytes(4, "big"))
    stdout.flush()
read_request(stdin)
