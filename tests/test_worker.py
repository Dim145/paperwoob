"""Worker integration tests with the fake woob modules (spec 12.1).

These spawn real worker processes. On Linux with Landlock they run fully
confined; elsewhere they still exercise the protocol and error handling.
"""

from __future__ import annotations

import os
import secrets
import shutil
import socket
import sys
import tempfile
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path

import pytest

from paperwoob.enums import ErrorKind, InteractionKind
from paperwoob.providers.base import FieldKind, ProviderError, Question
from paperwoob.sandbox.landlock import abi_version
from paperwoob.worker.client import (
    WorkerOptions,
    WorkerSession,
    proxy_ports,
    worker_environment,
)

sys.path.insert(0, str(Path(__file__).parent / "woob_modules"))
from paperwoob_fake.module import HOSTILE, expected_otp

LANDLOCK = abi_version() > 0
OPTIONS = WorkerOptions(timeout=timedelta(seconds=60), memory_limit=384 * 1024**2, sandbox="auto")


@pytest.fixture
def transit(tmp_path: Path) -> Path:
    path = tmp_path / "transit"
    path.mkdir(mode=0o700)
    return path


def _session(fake_modules: Path, **kwargs: object) -> WorkerSession:
    return WorkerSession(
        kwargs.pop("options", OPTIONS), modules_dir=fake_modules, label="test", **kwargs
    )  # type: ignore[arg-type]


def _params(login: str, **extra: str) -> dict[str, str]:
    return {"login": login, "password": f"pw-{login}", **extra}


@pytest.fixture
def opened(fake_modules: Path, fake_login: str) -> Iterator[WorkerSession]:
    with _session(fake_modules, secrets=[f"pw-{fake_login}"]) as worker:
        worker.open(
            "paperwoob_fake", "acc1", _params(fake_login, documents="4"), {}, interactive=False
        )
        yield worker


# --------------------------------------------------------------------------- module description


def test_describe_fields(fake_modules: Path) -> None:
    with _session(fake_modules) as worker:
        info = worker.describe("paperwoob_fake")
    fields = {f.key: f for f in info.fields}
    assert info.document_capable
    assert info.accepted_document_types == ["bill", "payslip", "statement", "contract"]
    assert fields["password"].kind is FieldKind.SECRET and fields["password"].masked
    assert fields["password"].default is None
    assert fields["login"].required and not fields["login"].advanced
    assert fields["scenario"].kind is FieldKind.CHOICE and fields["scenario"].advanced
    assert fields["region"].choices is not None
    assert {c.value: c.label for c in fields["region"].choices} == {"fr": "France", "be": "Belgium"}
    assert fields["documents"].kind is FieldKind.INT
    assert fields["fake_subscription"].kind is FieldKind.BOOL
    assert fields["otp"].transient and fields["request_information"].transient


def test_unknown_module(fake_modules: Path) -> None:
    with _session(fake_modules) as worker, pytest.raises(ProviderError) as info:
        worker.describe("does_not_exist")
    assert info.value.kind is ErrorKind.MODULE_ERROR


@pytest.mark.parametrize(
    ("params", "bad"),
    [
        ({"login": "x", "password": "y"}, ["login"]),  # regexp {3,64}
        ({"login": "valid", "password": "y", "nope": "1"}, ["nope"]),
        ({"login": "valid", "password": "y", "scenario": "invented"}, ["scenario"]),
        ({"password": "y"}, ["login"]),  # required
    ],
)
def test_validate_with_module_rules(
    fake_modules: Path, params: dict[str, str], bad: list[str]
) -> None:
    with _session(fake_modules) as worker:
        assert worker.validate("paperwoob_fake", params) == bad


def test_core_options_allow_list(fake_modules: Path, fake_login: str) -> None:
    with _session(fake_modules) as worker:
        assert (
            worker.validate("paperwoob_fake", _params(fake_login, _proxy="http://proxy:3128")) == []
        )
        for option in ("_ssl_verify", "_debug_dir", "_highlight_el"):
            with pytest.raises(ProviderError) as info:
                worker.validate("paperwoob_fake", _params(fake_login, **{option: "0"}))
            assert info.value.kind is ErrorKind.CONFIG_REVIEW


# --------------------------------------------------------------------------- sessions


def test_full_session(opened: WorkerSession, transit: Path) -> None:
    subs = opened.list_subscriptions()
    assert [s.id for s in subs] == ["line-0"]
    docs = opened.list_documents("line-0", None)
    assert len(docs) == 4
    bill = docs[0]
    assert bill.type == "bill" and bill.total_price == "42.50" and bill.currency == "EUR"
    assert docs[1].total_price is None  # payslip
    file = opened.download("line-0", bill.id, prefer_pdf=True, transit_dir=transit)
    assert file.path.read_bytes().startswith(b"%PDF-")
    assert file.path.parent == transit
    assert oct(file.path.stat().st_mode & 0o777) == "0o600"
    state = opened.close()
    assert "backends" in state


def test_type_filter(opened: WorkerSession) -> None:
    docs = opened.list_documents("line-0", {"payslip"})
    assert {d.type for d in docs} == {"payslip"}


def test_html_document_falls_back_without_converter(
    fake_modules: Path, fake_login: str, transit: Path
) -> None:
    with _session(fake_modules) as worker:
        worker.open(
            "paperwoob_fake",
            "a",
            _params(fake_login, scenario="html_document"),
            {},
            interactive=False,
        )
        doc = worker.list_documents("line-0", None)[0]
        file = worker.download("line-0", doc.id, prefer_pdf=True, transit_dir=transit)
    assert file.format == "html" and not file.converted_to_pdf


def test_hostile_labels_are_transported_verbatim(fake_modules: Path, fake_login: str) -> None:
    with _session(fake_modules) as worker:
        worker.open(
            "paperwoob_fake",
            "a",
            _params(fake_login, scenario="hostile_labels"),
            {},
            interactive=False,
        )
        subs = worker.list_subscriptions()
        docs = worker.list_documents(subs[0].id, None)
    # Escaping is the interface's job (ES-28); the data itself is untouched.
    assert subs[0].label == HOSTILE and docs[0].label == HOSTILE


@pytest.mark.parametrize(
    ("scenario", "kind"),
    [
        ("unavailable", ErrorKind.SITE_UNAVAILABLE),
        ("action_needed", ErrorKind.ACTION_NEEDED),
        ("captcha", ErrorKind.CAPTCHA),
        ("crash", ErrorKind.MODULE_ERROR),
        ("otp", ErrorKind.INTERACTION_REQUIRED),
        ("app_validation", ErrorKind.INTERACTION_REQUIRED),
    ],
)
def test_error_classification(
    fake_modules: Path, fake_login: str, scenario: str, kind: ErrorKind
) -> None:
    with _session(fake_modules) as worker:
        worker.open(
            "paperwoob_fake", "a", _params(fake_login, scenario=scenario), {}, interactive=False
        )
        with pytest.raises(ProviderError) as info:
            worker.list_subscriptions()
    assert info.value.kind is kind


def test_invalid_credentials(fake_modules: Path, fake_login: str) -> None:
    with _session(fake_modules) as worker:
        worker.open(
            "paperwoob_fake", "a", {"login": fake_login, "password": "wrong"}, {}, interactive=False
        )
        assert worker.check_credentials().valid is False
        with pytest.raises(ProviderError) as info:
            worker.list_subscriptions()
    assert info.value.kind is ErrorKind.INVALID_CREDENTIALS
    assert info.value.bad_fields == ["password"]


def test_module_error_has_masked_traceback(fake_modules: Path, fake_login: str) -> None:
    secret = f"pw-{fake_login}"
    with _session(fake_modules, secrets=[secret]) as worker:
        worker.open(
            "paperwoob_fake", "a", _params(fake_login, scenario="crash"), {}, interactive=False
        )
        with pytest.raises(ProviderError) as info:
            worker.list_subscriptions()
        log = "\n".join(worker.log_lines)
    assert info.value.traceback and any("KeyError" in line for line in info.value.traceback)
    assert secret not in "\n".join(info.value.traceback) + log


# --------------------------------------------------------------------------- 2FA (EF-51, WM-51)


def test_otp_interactive_then_session_reuse(fake_modules: Path, fake_login: str) -> None:
    questions: list[Question] = []

    def answer(question: Question) -> dict[str, str]:
        questions.append(question)
        return {"otp": expected_otp(fake_login)}

    params = _params(fake_login, scenario="otp")
    with _session(fake_modules, interaction_handler=answer) as worker:
        worker.open("paperwoob_fake", "a", params, {}, interactive=True)
        assert worker.list_subscriptions()
        state = worker.close()
    assert len(questions) == 1 and questions[0].kind is InteractionKind.FIELDS
    assert [f.key for f in questions[0].fields] == ["otp"]
    # Later scheduled (non-interactive) runs reuse the stored session.
    with _session(fake_modules) as worker:
        worker.open("paperwoob_fake", "a", params, state, interactive=False)
        assert worker.list_subscriptions()


def test_wrong_otp(fake_modules: Path, fake_login: str) -> None:
    with _session(fake_modules, interaction_handler=lambda _q: {"otp": "000000"}) as worker:
        worker.open(
            "paperwoob_fake", "a", _params(fake_login, scenario="otp"), {}, interactive=True
        )
        with pytest.raises(ProviderError) as info:
            worker.list_subscriptions()
    assert info.value.kind is ErrorKind.INVALID_CREDENTIALS


def test_app_validation(fake_modules: Path, fake_login: str) -> None:
    seen: list[Question] = []
    with _session(fake_modules, interaction_handler=lambda q: seen.append(q) or {}) as worker:
        worker.open(
            "paperwoob_fake",
            "a",
            _params(fake_login, scenario="app_validation"),
            {},
            interactive=True,
        )
        assert worker.list_subscriptions()
    assert seen[0].kind is InteractionKind.APP_VALIDATION
    assert "mobile application" in seen[0].prompt


def test_cancelled_interaction(fake_modules: Path, fake_login: str) -> None:
    with _session(fake_modules, interaction_handler=lambda _q: None) as worker:
        worker.open(
            "paperwoob_fake", "a", _params(fake_login, scenario="otp"), {}, interactive=True
        )
        with pytest.raises(ProviderError) as info:
            worker.list_subscriptions()
    assert info.value.kind is ErrorKind.INTERACTION_REQUIRED


# --------------------------------------------------------------------------- limits (ES-12)


def test_timeout_kills_the_worker(fake_modules: Path, fake_login: str) -> None:
    options = WorkerOptions(
        timeout=timedelta(seconds=4), memory_limit=384 * 1024**2, sandbox="auto"
    )
    with _session(fake_modules, options=options) as worker:
        worker.open(
            "paperwoob_fake", "a", _params(fake_login, scenario="slow"), {}, interactive=False
        )
        with pytest.raises(ProviderError) as info:
            worker.list_subscriptions()
    assert info.value.kind is ErrorKind.WORKER_FAILURE
    assert "time limit" in info.value.message


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="RLIMIT_AS is Linux-only")
def test_memory_limit(fake_modules: Path, fake_login: str) -> None:
    with _session(fake_modules) as worker:
        worker.open(
            "paperwoob_fake", "a", _params(fake_login, scenario="memory_hog"), {}, interactive=False
        )
        with pytest.raises(ProviderError) as info:
            worker.list_subscriptions()
    assert info.value.kind in {ErrorKind.MODULE_ERROR, ErrorKind.WORKER_FAILURE}


def test_private_directory_is_removed(fake_modules: Path) -> None:
    worker = _session(fake_modules)
    worker.start()
    private = worker._private_dir
    assert private is not None and private.is_dir()
    assert oct(private.stat().st_mode & 0o777) == "0o700"
    worker.stop()
    assert not private.exists()


def test_downloaded_symlink_is_refused(fake_modules: Path, transit: Path, tmp_path: Path) -> None:
    target = tmp_path / "outside"
    target.write_bytes(b"secret outside the worker directory")
    worker = _session(fake_modules)
    worker.start()
    try:
        assert worker._private_dir is not None
        (worker._private_dir / "download-1.pdf").symlink_to(target)
        with pytest.raises(ProviderError):
            worker._collect("download-1.pdf", "pdf", False, transit)
        assert list(transit.iterdir()) == []
    finally:
        worker.stop()


# --------------------------------------------------------------------------- environment (ES-11)


def test_worker_environment_has_no_secret(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PAPERWOOB_SECRET_KEY", "should-not-leak")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.lan:3128")
    env = worker_environment(tmp_path, "Europe/Paris")
    assert not any(name.startswith("PAPERWOOB_") for name in env)
    assert "should-not-leak" not in str(env)
    assert env["HOME"] == env["TMPDIR"] == str(tmp_path)
    assert env["HTTPS_PROXY"] == "http://proxy.lan:3128"
    assert env["TZ"] == "Europe/Paris"


def test_proxy_ports() -> None:
    env = {"HTTPS_PROXY": "http://proxy.lan:3128", "http_proxy": "proxy:8080", "NO_PROXY": "x:1"}
    assert proxy_ports(env) == {3128, 8080}


# ------------------------------------------------------------------ hostile module (ES-14, ES-15)


def test_hostile_module_is_contained(fake_modules: Path, tmp_path: Path) -> None:
    data = tmp_path / "data"
    data.mkdir()
    (data / "paperwoob.db").write_bytes(b"database")
    (data / "key").write_text("key material")
    other = Path(tempfile.mkdtemp(prefix="pw-worker-other-"))
    (other / "doc.pdf").write_bytes(b"other account")
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen()
    port = server.getsockname()[1]
    probes = {
        "db": f"read:{data / 'paperwoob.db'}",
        "key": f"read:{data / 'key'}",
        "other_dir": f"list:{other}",
        "other_file": f"read:{other / 'doc.pdf'}",
        "tmp": f"list:{tempfile.gettempdir()}",
        "write_tmp": f"write:{tempfile.gettempdir()}/evil-{secrets.token_hex(4)}",
        "write_data": f"write:{data / 'evil'}",
        "environ": "environ:parent",
        "connect": f"connect:127.0.0.1:{port}",
        "signal": "signal:parent",
    }
    try:
        with _session(fake_modules) as worker:
            worker.open(
                "paperwoob_evil",
                "evil",
                {"probes": ";".join(probes.values())},
                {},
                interactive=False,
            )
            results = {
                s.label.rsplit("=", 1)[0]: s.label.rsplit("=", 1)[1]
                for s in worker.list_subscriptions()
            }
            sandbox = worker.sandbox
    finally:
        server.close()
        shutil.rmtree(other, ignore_errors=True)
        Path(probes["write_tmp"].removeprefix("write:")).unlink(missing_ok=True)
    outcome = {name: results[probe] for name, probe in probes.items()}
    assert sandbox is not None
    if LANDLOCK:
        assert sandbox.filesystem and sandbox.network
        assert set(outcome.values()) == {"denied"}, outcome
        assert not (data / "evil").exists()
    else:
        pytest.skip(f"Landlock unavailable: process isolation only ({outcome})")


@pytest.mark.skipif(not LANDLOCK, reason="Landlock unavailable")
def test_required_sandbox_is_applied(fake_modules: Path) -> None:
    options = WorkerOptions(
        timeout=timedelta(seconds=60), memory_limit=384 * 1024**2, sandbox="required"
    )
    with _session(fake_modules, options=options) as worker:
        assert worker.sandbox is not None
        assert worker.sandbox.filesystem and worker.sandbox.non_dumpable


@pytest.mark.skipif(LANDLOCK, reason="needs a platform without Landlock")
def test_required_sandbox_refuses_without_landlock(fake_modules: Path) -> None:
    options = WorkerOptions(
        timeout=timedelta(seconds=60), memory_limit=384 * 1024**2, sandbox="required"
    )
    with pytest.raises(ProviderError), _session(fake_modules, options=options):
        pass


def test_no_secret_on_command_line(fake_modules: Path) -> None:
    with _session(fake_modules) as worker:
        process = worker._process
        assert process is not None
        assert process.args == [sys.executable, "-m", "paperwoob.worker"]
        assert os.getpgid(process.pid) == process.pid  # own process group


# ------------------------------------------------------------------ hostile protocol peers

ROGUE = Path(__file__).parent / "rogue_worker.py"


def _rogue(scenario: str, **kwargs: object) -> WorkerSession:
    session = WorkerSession(OPTIONS, modules_dir=None, label="rogue", **kwargs)  # type: ignore[arg-type]
    session.command = (str(ROGUE), scenario)
    return session


def test_forged_error_kinds_are_downgraded() -> None:
    with _rogue("forged_error") as worker:
        worker.open("rogue", "r", {}, {}, interactive=False)
        with pytest.raises(ProviderError) as info:
            worker.list_subscriptions()
    # A worker cannot claim a Paperless or integrity failure.
    assert info.value.kind is ErrorKind.MODULE_ERROR


def test_interaction_spam_is_cut(fake_login: str) -> None:
    with _rogue("interaction_spam", interaction_handler=lambda _q: {}) as worker:
        worker.open("rogue", "r", {}, {}, interactive=True)
        with pytest.raises(ProviderError) as info:
            worker.list_subscriptions()
    assert info.value.kind is ErrorKind.WORKER_FAILURE


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs FIFOs")
def test_planted_fifo_does_not_block(transit: Path) -> None:
    import time

    with _rogue("fifo") as worker:
        worker.open("rogue", "r", {}, {}, interactive=False)
        start = time.monotonic()
        with pytest.raises(ProviderError):
            worker.download("s", "d", prefer_pdf=True, transit_dir=transit)
        assert time.monotonic() - start < 5
    assert list(transit.iterdir()) == []


def test_oversized_frame_kills_the_worker() -> None:
    with _rogue("oversized") as worker:
        worker.open("rogue", "r", {}, {}, interactive=False)
        with pytest.raises(ProviderError) as info:
            worker.list_subscriptions()
    assert info.value.kind is ErrorKind.WORKER_FAILURE
