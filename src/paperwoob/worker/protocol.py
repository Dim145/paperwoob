"""Main process <-> worker protocol (spec 3.4).

Frames are a 4-byte big-endian length followed by a UTF-8 JSON document, on
the worker's stdin (requests) and stdout (replies). Secrets only ever travel
in request frames on stdin.

One worker session is one connection to a site::

    main -> setup        (non-secret: limits, sandbox, module directory)
    main <- ready        (effective confinement)
    main -> open         (module, parameters incl. secrets, session state)
    main <- result
    main -> check_credentials | list_subscriptions | list_documents | download
    main <- result | interaction | error
    main -> answer | cancel        (only after an interaction)
    main -> close
    main <- closed       (updated session state)

``describe`` and ``validate`` can be sent instead of ``open`` to read the
parameters a module declares, without connecting anywhere.
"""

from __future__ import annotations

from typing import IO, Annotated, Any, Final, Literal

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError

from paperwoob.enums import ErrorKind
from paperwoob.providers.base import (
    MAX_ITEMS,
    CheckResult,
    DownloadedFile,
    Id,
    ModuleInfo,
    Question,
    RemoteDocument,
    RemoteSubscription,
    Short,
    Text,
)

#: Largest frame accepted in either direction.
MAX_FRAME: Final = 8 * 1024 * 1024
_HEADER: Final = 4


class ProtocolError(Exception):
    """Malformed, oversized or unexpected frame, or the peer went away."""


class _Msg(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


# --------------------------------------------------------------------------- requests


#: Sub-directory of a worker's work directory holding diagnostic captures.
DIAGNOSTIC_DIR: Final = "diagnostic"


class Setup(_Msg):
    type: Literal["setup"] = "setup"
    modules_dir: str | None = None
    memory_limit: int = Field(ge=64 * 1024 * 1024)
    cpu_seconds: int = Field(ge=10)
    max_file_size: int = Field(ge=1024 * 1024)
    sandbox: Literal["auto", "required", "off"] = "auto"
    #: Allowed TCP destination ports (Landlock ABI >= 4); empty = unrestricted.
    connect_ports: list[int] = Field(default_factory=list, max_length=64)
    log_level: Literal["INFO", "WARNING", "ERROR", "DEBUG"] = "INFO"
    #: Diagnostic mode (WM-60): woob DEBUG logs; with ``capture_http`` (an
    #: explicit option), woob's HTTP capture (HAR) in ``<work dir>/diagnostic``,
    #: read by the main process after the worker exits.
    diagnostic: bool = False
    capture_http: bool = False


class Open(_Msg):
    type: Literal["open"] = "open"
    module: Id
    backend_name: Id
    params: dict[str, str]
    session_state: dict[str, Any] = Field(default_factory=dict)
    interactive: bool = False


class Describe(_Msg):
    type: Literal["describe"] = "describe"
    module: Id


class Validate(_Msg):
    type: Literal["validate"] = "validate"
    module: Id
    params: dict[str, str]


class CheckCredentials(_Msg):
    type: Literal["check_credentials"] = "check_credentials"


class ListSubscriptions(_Msg):
    type: Literal["list_subscriptions"] = "list_subscriptions"


class ListDocuments(_Msg):
    type: Literal["list_documents"] = "list_documents"
    subscription_id: Id
    types: list[Short] | None = None


class Download(_Msg):
    type: Literal["download"] = "download"
    subscription_id: Id
    document_id: Id
    prefer_pdf: bool = True


class Answer(_Msg):
    type: Literal["answer"] = "answer"
    values: dict[str, str] = Field(default_factory=dict)


class Cancel(_Msg):
    type: Literal["cancel"] = "cancel"


class Close(_Msg):
    type: Literal["close"] = "close"


Request = Annotated[
    Setup
    | Open
    | Describe
    | Validate
    | CheckCredentials
    | ListSubscriptions
    | ListDocuments
    | Download
    | Answer
    | Cancel
    | Close,
    Field(discriminator="type"),
]
REQUEST_ADAPTER: Final[TypeAdapter[Request]] = TypeAdapter(Request)


# --------------------------------------------------------------------------- replies


class SandboxReport(_Msg):
    landlock_abi: int = 0
    filesystem: bool = False
    network: bool = False
    scoped: bool = False
    non_dumpable: bool = False
    core_dumps_disabled: bool = False
    memory_limited: bool = False


class Ready(_Msg):
    type: Literal["ready"] = "ready"
    sandbox: SandboxReport
    python: Short


class Opened(_Msg):
    type: Literal["opened"] = "opened"
    module: ModuleInfo


class Described(_Msg):
    type: Literal["described"] = "described"
    module: ModuleInfo


class Validated(_Msg):
    type: Literal["validated"] = "validated"
    bad_fields: list[Id] = Field(default_factory=list, max_length=500)
    message: Text | None = None


class Checked(_Msg):
    type: Literal["checked"] = "checked"
    result: CheckResult


class Subscriptions(_Msg):
    type: Literal["subscriptions"] = "subscriptions"
    items: list[RemoteSubscription] = Field(max_length=MAX_ITEMS)


class Documents(_Msg):
    type: Literal["documents"] = "documents"
    items: list[RemoteDocument] = Field(max_length=MAX_ITEMS)


class Downloaded(_Msg):
    type: Literal["downloaded"] = "downloaded"
    file: DownloadedFile


class Interaction(_Msg):
    type: Literal["interaction"] = "interaction"
    question: Question


class Error(_Msg):
    type: Literal["error"] = "error"
    kind: ErrorKind
    message: Text = ""
    exception: Short = ""
    traceback: list[Text] | None = Field(default=None, max_length=200)
    bad_fields: list[Id] | None = Field(default=None, max_length=500)


class Closed(_Msg):
    type: Literal["closed"] = "closed"
    session_state: dict[str, Any] = Field(default_factory=dict)


Reply = Annotated[
    Ready
    | Opened
    | Described
    | Validated
    | Checked
    | Subscriptions
    | Documents
    | Downloaded
    | Interaction
    | Error
    | Closed,
    Field(discriminator="type"),
]
REPLY_ADAPTER: Final[TypeAdapter[Reply]] = TypeAdapter(Reply)


# --------------------------------------------------------------------------- framing


def write_frame(stream: IO[bytes], message: BaseModel) -> None:
    data = message.model_dump_json().encode("utf-8")
    if len(data) > MAX_FRAME:
        raise ProtocolError(f"frame too large ({len(data)} bytes)")
    stream.write(len(data).to_bytes(_HEADER, "big") + data)
    stream.flush()


def _read_exact(stream: IO[bytes], size: int) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining:
        chunk = stream.read(remaining)
        if not chunk:
            raise ProtocolError("peer closed the stream")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_frame(stream: IO[bytes]) -> bytes:
    size = int.from_bytes(_read_exact(stream, _HEADER), "big")
    if size > MAX_FRAME:
        raise ProtocolError(f"frame too large ({size} bytes)")
    return _read_exact(stream, size)


def read_request(stream: IO[bytes]) -> Request:
    try:
        return REQUEST_ADAPTER.validate_json(read_frame(stream))
    except ValidationError as exc:
        raise ProtocolError(f"invalid request: {exc.error_count()} error(s)") from None


def read_reply(stream: IO[bytes]) -> Reply:
    try:
        return REPLY_ADAPTER.validate_json(read_frame(stream))
    except ValidationError as exc:
        # The details may contain data sent by the worker: not echoed.
        raise ProtocolError(f"invalid reply from worker: {exc.error_count()} error(s)") from None
