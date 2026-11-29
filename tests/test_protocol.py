from __future__ import annotations

import io

import pytest
from pydantic import ValidationError

from paperwoob.providers.base import DownloadedFile, RemoteDocument
from paperwoob.worker.protocol import (
    MAX_FRAME,
    Documents,
    ProtocolError,
    Setup,
    read_reply,
    read_request,
    write_frame,
)


def test_frame_roundtrip() -> None:
    stream = io.BytesIO()
    setup = Setup(memory_limit=128 * 1024**2, cpu_seconds=60, max_file_size=10 * 1024**2)
    write_frame(stream, setup)
    stream.seek(0)
    assert read_request(stream) == setup


def test_oversized_frame_is_refused() -> None:
    stream = io.BytesIO((MAX_FRAME + 1).to_bytes(4, "big") + b"x")
    with pytest.raises(ProtocolError, match="too large"):
        read_reply(stream)


def test_truncated_stream() -> None:
    with pytest.raises(ProtocolError, match="closed"):
        read_reply(io.BytesIO(b"\x00\x00\x00\x10{}"))


def _frame(payload: bytes) -> io.BytesIO:
    return io.BytesIO(len(payload).to_bytes(4, "big") + payload)


@pytest.mark.parametrize(
    "payload",
    [
        b"not json",
        b'{"type": "unknown"}',
        b'{"type": "closed", "session_state": {}, "extra": 1}',  # unknown field
        b'{"type": "documents", "items": [{"id": "", "subscription_id": "s"}]}',  # empty id
        b'{"type": "downloaded", "file": {"name": "../../etc/passwd", "format": "pdf", "size": 1}}',
    ],
)
def test_untrusted_replies_are_validated(payload: bytes) -> None:
    with pytest.raises(ProtocolError, match="invalid reply"):
        read_reply(_frame(payload))


def test_reply_errors_do_not_echo_worker_data() -> None:
    payload = b'{"type": "closed", "session_state": {}, "leak": "secret-from-worker"}'
    with pytest.raises(ProtocolError) as info:
        read_reply(_frame(payload))
    assert "secret-from-worker" not in str(info.value)


def test_string_bounds() -> None:
    with pytest.raises(ValidationError):
        RemoteDocument(id="x" * 256, subscription_id="s")
    with pytest.raises(ValidationError):
        RemoteDocument(id="d", subscription_id="s", label="x" * 501)
    with pytest.raises(ValidationError):
        Documents(items=[RemoteDocument(id=str(i), subscription_id="s") for i in range(10_001)])


@pytest.mark.parametrize("name", ["download-1.pdf", "download-123456.html"])
def test_download_names_accepted(name: str) -> None:
    assert DownloadedFile(name=name, format="pdf", size=1).name == name


@pytest.mark.parametrize(
    "name", ["x.pdf", "download-1.PDF", "download-1.pdf/../x", "download-1234567.pdf"]
)
def test_download_names_rejected(name: str) -> None:
    with pytest.raises(ValidationError):
        DownloadedFile(name=name, format="pdf", size=1)
