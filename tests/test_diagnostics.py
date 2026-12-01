"""J4 step 6: diagnostic runs and their cleaned archive (spec 4.7, WM-60)."""

from __future__ import annotations

import base64
import io
import json
import stat
import threading
import zipfile
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from paperwoob.accounts import AccountService
from paperwoob.config import Settings, load_settings
from paperwoob.db.engine import create_db_engine
from paperwoob.db.migrate import upgrade_to_head
from paperwoob.db.models import Run
from paperwoob.diagnostics import (
    DiagnosticStore,
    bug_report_trace,
    build_archive,
    clean_har,
    render_bug_report,
    secret_variants,
)
from paperwoob.enums import RunMode, RunStatus
from paperwoob.logging_setup import MASK
from paperwoob.sync.engine import SyncEngine
from paperwoob.sync.sinks import DiagnosticSink
from paperwoob.vault import Vault

SECRET = "s3cr@t pass"


def _entry(request: dict[str, object], response: dict[str, object]) -> dict[str, object]:
    return {"startedDateTime": "2026-11-30T00:00:00Z", "request": request, "response": response}


def _har(*entries: dict[str, object]) -> bytes:
    return json.dumps({"log": {"version": "1.2", "entries": list(entries)}}).encode()


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def test_secret_variants_cover_encodings() -> None:
    variants = secret_variants([SECRET, "abc"])
    assert {SECRET, "s3cr%40t%20pass", "s3cr%40t+pass"} <= set(variants)
    assert "abc" not in variants  # too short to mask by value


def test_har_is_cleaned() -> None:
    har = _har(
        _entry(
            {
                "method": "POST",
                "url": "https://site.example/login?session_id=abc123&page=2",
                "headers": [
                    {"name": "Cookie", "value": "sid=xyz"},
                    {"name": "Authorization", "value": "Bearer tok"},
                    {"name": "Accept", "value": "text/html"},
                ],
                "queryString": [{"name": "session_id", "value": "abc123"}],
                "cookies": [{"name": "sid", "value": "xyz"}],
                "postData": {
                    "mimeType": "application/x-www-form-urlencoded",
                    "text": "login=jane&password=s3cr%40t+pass&remember=1",
                    "params": [
                        {"name": "login", "value": "jane"},
                        {"name": "password", "value": SECRET},
                    ],
                },
            },
            {
                "status": 200,
                "headers": [{"name": "Set-Cookie", "value": "sid=new"}],
                "content": {
                    "mimeType": "text/html; charset=utf-8",
                    "encoding": "base64",
                    "text": _b64(f"<p>Hello Jane, your password is {SECRET}</p>"),
                },
            },
        ),
        _entry(
            {
                "method": "POST",
                "url": "https://site.example/api",
                "headers": [],
                "postData": {
                    "mimeType": "application/json",
                    "text": json.dumps({"user": "jane", "otp_code": "123456"}),
                },
            },
            {
                "status": 200,
                "headers": [],
                "content": {
                    "mimeType": "application/json",
                    "encoding": "base64",
                    "text": _b64(json.dumps({"access_token": "eyJ.x.y", "name": "Jane"})),
                },
            },
        ),
        _entry(
            {"method": "GET", "url": "https://site.example/invoice.pdf", "headers": []},
            {
                "status": 200,
                "headers": [],
                "content": {
                    "mimeType": "application/pdf",
                    "encoding": "base64",
                    "text": _b64("%PDF-1.4 invoice of Jane"),
                },
            },
        ),
    )
    cleaned = clean_har(har, [SECRET])
    text = cleaned.decode()
    assert SECRET not in text and "s3cr%40t" not in text
    for leaked in ("xyz", "Bearer tok", "abc123", "sid=new", "123456", "eyJ.x.y", "%PDF"):
        assert leaked not in text, leaked
    log = json.loads(text)["log"]
    first, second, third = log["entries"]
    assert first["request"]["url"] == f"https://site.example/login?session_id={MASK}&page=2"
    assert {"name": "Accept", "value": "text/html"} in first["request"]["headers"]
    assert "Hello Jane" in first["response"]["content"]["text"]  # pages stay readable
    assert "encoding" not in first["response"]["content"]
    assert json.loads(second["response"]["content"]["text"])["name"] == "Jane"
    assert "binary content removed" in third["response"]["content"]["comment"]


@pytest.mark.parametrize("data", [b"not json", b"[1, 2]", b"x" * 10])
def test_unreadable_captures_are_dropped(data: bytes) -> None:
    result = json.loads(clean_har(data, []))
    assert "entries" not in json.dumps(result) or result["log"]["entries"] == []


def test_archive_contents() -> None:
    archive = build_archive(
        summary={"module": "fake", "status": "succeeded"},
        run_log=f"line with {SECRET}",
        worker_log=["DEBUG woob: password=hunter22", "INFO fine"],
        files={"fake/bundle.har": clean_har(_har(), [])},
        secrets=[SECRET],
    )
    with zipfile.ZipFile(io.BytesIO(archive)) as zipped:
        names = set(zipped.namelist())
        assert {"README.txt", "summary.json", "run.log", "worker.log"} <= names
        assert any(name.startswith("har/") for name in names)
        assert SECRET not in zipped.read("run.log").decode()
        assert "hunter22" not in zipped.read("worker.log").decode()
        assert json.loads(zipped.read("summary.json"))["module"] == "fake"
        assert "personal data" in zipped.read("README.txt").decode()


def test_store_hands_an_archive_out_once(tmp_path: Path) -> None:
    store = DiagnosticStore(ttl=60, max_items=2, root=tmp_path)
    store.put("a", b"A")
    assert store.ready("a") is not None
    [kept] = list(tmp_path.iterdir())
    assert stat.S_IMODE(kept.stat().st_mode) == 0o600
    assert store.take("a") == b"A"
    assert not list(tmp_path.iterdir())  # deleted at download
    assert store.take("a") is None and store.ready("a") is None
    store.put("a", b"A")
    store.put("b", b"B")
    store.put("c", b"C")  # the oldest is dropped: the tmpfs stays bounded
    assert store.ready("a") is None and store.take("c") == b"C"
    assert len(list(tmp_path.iterdir())) == 1


def test_store_deletes_expired_archives(tmp_path: Path) -> None:
    store = DiagnosticStore(ttl=0, root=tmp_path)
    store.put("a", b"A")
    store.purge()
    assert not list(tmp_path.iterdir())
    assert store.take("a") is None
    assert DiagnosticStore().ttl == 3600  # WM-60: one hour


def test_bug_report_keeps_no_message() -> None:
    trace = [
        "Traceback (most recent call last):",
        '  File "/data/woob/datadir/modules/3.7/woob_modules/shop/pages.py", line 12, in get',
        '    raise ValueError(f"no contract for {name}")',
        '  File "/opt/venv/lib/python3.13/site-packages/woob/browser/pages.py", line 3, in x',
        "    return obj",
        "ValueError: no contract for Jane Doe, 12 rue des Lilas",
        "",
        "During handling of the above exception, another exception occurred:",
        "woob.exceptions.ParseError: account FR76 1234 unknown",
        "    continued message line",
        "something: else with data",
    ]
    lines = bug_report_trace(trace)
    text = "\n".join(lines)
    assert "Jane" not in text and "FR76" not in text and "Lilas" not in text
    assert '  File "woob_modules/shop/pages.py", line 12, in get' in lines
    assert '  File "site-packages/woob/browser/pages.py", line 3, in x' in lines
    assert lines[-1] == "woob.exceptions.ParseError"
    assert "ValueError" in lines
    assert not any("continued" in line or "something" in line for line in lines)
    # A traceback cut at the top still keeps its frames.
    assert bug_report_trace(trace[1:3]) == [
        '  File "woob_modules/shop/pages.py", line 12, in get',
        '    raise ValueError(f"no contract for {name}")',
    ]
    report = render_bug_report(
        module="shop",
        details={"exception": "ValueError", "trace": lines, "module_version": "1", "woob": "3.7"},
        python="3.13.5",
    )
    assert report.startswith("### Module `shop` fails")
    assert "- woob: 3.7" in report and "```" in report


# --------------------------------------------------------------------------- real worker


class _Site(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode()
        page = f"<html><body>Welcome! You sent: {body}</body></html>".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Set-Cookie", "session=very-secret-cookie")
        self.send_header("Content-Length", str(len(page)))
        self.end_headers()
        self.wfile.write(page)

    def log_message(self, format: str, *args: object) -> None:
        pass


@pytest.fixture
def site() -> Iterator[str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Site)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}/login"
    server.shutdown()
    server.server_close()


def test_diagnostic_run_captures_and_cleans(
    base_env: dict[str, str], fake_modules: Path, site: str
) -> None:
    # Landlock limits worker connections to ports 53/80/443: off for a local test site.
    settings = load_settings(
        {
            **base_env,
            "PAPERWOOB_ALLOW_UNSIGNED_REPOSITORIES": "true",
            "PAPERWOOB_WORKER_SANDBOX": "off",
        }
    )
    engine: Engine = create_db_engine(settings.database_path)
    upgrade_to_head(engine)
    vault = Vault(settings.secret_keys)
    login = "diag-user"
    try:
        with Session(engine) as session:
            AccountService(session, vault).create(
                "Diag",
                "paperwoob_fake",
                {"login": login, "password": f"pw-{login}", "scenario": "http", "url": site},
            )
            session.commit()
        diagnose = SyncEngine(
            settings, engine, vault, DiagnosticSink(), extra_module_dirs=[fake_modules]
        ).sync
        # Without the explicit option, no HTTP capture at all (WM-60).
        plain = diagnose("Diag", diagnostic=True)
        assert plain.diagnostic_archive is not None
        with zipfile.ZipFile(io.BytesIO(plain.diagnostic_archive)) as zipped:
            assert not [n for n in zipped.namelist() if n.startswith("har/")]
            assert "DEBUG" in zipped.read("worker.log").decode()
        report = diagnose("Diag", diagnostic=True, capture_http=True)
        assert report.status is RunStatus.SUCCEEDED, report.error
        assert report.diagnostic_archive is not None
        with zipfile.ZipFile(io.BytesIO(report.diagnostic_archive)) as zipped:
            everything = "\n".join(
                zipped.read(name).decode("utf-8", "replace") for name in zipped.namelist()
            )
            hars = [n for n in zipped.namelist() if n.startswith("har/")]
        assert hars, "woob wrote no HTTP capture"
        assert "Welcome! You sent:" in everything
        assert f"pw-{login}" not in everything
        assert "very-secret-cookie" not in everything
        assert "DEBUG" in everything  # woob's debug log, diagnostic mode only
        with Session(engine) as session:
            run = session.scalars(select(Run).order_by(Run.id.desc())).first()
            assert run is not None
            assert run.mode is RunMode.DIAGNOSTIC
            assert "DEBUG" not in (run.log or "")
            assert "diagnostic:" in (run.log or "")
    finally:
        engine.dispose()


def test_module_errors_keep_a_bug_report(unsigned_settings: Settings, fake_modules: Path) -> None:
    engine = create_db_engine(unsigned_settings.database_path)
    upgrade_to_head(engine)
    vault = Vault(unsigned_settings.secret_keys)
    try:
        with Session(engine) as session:
            AccountService(session, vault).create(
                "Broken",
                "paperwoob_fake",
                {"login": "bug-user", "password": "pw-bug-user", "scenario": "crash"},
            )
            session.commit()
        report = SyncEngine(
            unsigned_settings, engine, vault, DiagnosticSink(), extra_module_dirs=[fake_modules]
        ).sync("Broken", dry_run=True)
        assert report.error is not None and report.error.kind.value == "module_error"
        with Session(engine) as session:
            run = session.scalars(select(Run)).one()
            assert run.bug_report is not None
            assert run.bug_report["exception"] == "KeyError"
            trace = "\n".join(run.bug_report["trace"])
        assert 'File "woob_modules/paperwoob_fake/module.py"' in trace
        assert "KeyError:" not in trace and "bug-user" not in trace
    finally:
        engine.dispose()


def test_bug_report_drops_multiline_messages_and_notes() -> None:
    import traceback

    # Personal data reaches messages from pages, never from the module's source.
    page = {"text": "Contract:\n    Bonjour M. Jean DUPONT, contrat 0123\nCustomer 42"}

    def boom() -> None:
        raise AssertionError(page["text"])

    try:
        try:
            boom()
        except AssertionError as first:
            first.add_note(page["text"])
            raise ValueError(page["text"]) from first
    except ValueError as exc:
        lines = [line for chunk in traceback.format_exception(exc) for line in chunk.splitlines()]
    kept = bug_report_trace(lines)
    text = "\n".join(kept)
    assert "Jean" not in text and "0123" not in text and "Customer" not in text
    assert "AssertionError" in kept and "ValueError" in kept
    assert any("boom()" in line for line in kept)  # source lines stay


def test_bug_report_keeps_the_status_of_http_errors() -> None:
    trace = [
        "Traceback (most recent call last):",
        '  File "/x/woob_modules/shop/browser.py", line 50, in do_login',
        "    self.login.go(json=data)",
        "woob.browser.exceptions.ClientError: 403 Client Error: Forbidden",
        "During handling of the above exception, another exception occurred:",
        "requests.exceptions.HTTPError: 500 Server Error: Jane Doe for url: https://x/?a=1",
        "During handling of the above exception, another exception occurred:",
        "ValueError: 4031 Client Errors for Jane",
    ]
    kept = bug_report_trace(trace)
    assert "woob.browser.exceptions.ClientError: HTTP 403" in kept
    assert "requests.exceptions.HTTPError: HTTP 500" in kept
    assert kept[-1] == "ValueError"
    assert "Jane" not in "\n".join(kept)


def test_module_error_messages_lose_credentials_quoted_in_addresses() -> None:
    from requests.exceptions import ConnectionError as RequestsConnectionError

    from paperwoob.enums import ErrorKind
    from paperwoob.providers.woob_errors import classify

    exc = RequestsConnectionError(
        "HTTPSConnectionPool(host='sso.example', port=443): Max retries exceeded with url:"
        " /callback?code=AbC123xyz&state=s1 (Caused by NameResolutionError)"
    )
    error = classify(exc)
    assert error.kind is ErrorKind.SITE_UNAVAILABLE
    assert "AbC123xyz" not in error.message and "state=s1" in error.message

    def module_code() -> None:
        raise AssertionError("unexpected page https://cas.example/login?ticket=ST-1-AbC123xyz")

    try:
        module_code()
    except AssertionError as failure:
        error = classify(failure)
    assert error.kind is ErrorKind.MODULE_ERROR
    assert "AbC123xyz" not in error.message
    assert not any("AbC123xyz" in line for line in error.traceback or [])


def test_tokens_are_masked_everywhere_they_can_be_recognised() -> None:
    from paperwoob.diagnostics import clean_text

    har = _har(
        _entry(
            {
                "method": "GET",
                "url": "https://site.example/home",
                "headers": [{"name": "Referer", "value": "https://sso.example/cb?code=AbC&x=1"}],
            },
            {
                "status": 302,
                "headers": [{"name": "Location", "value": "/next?ticket=T-1&PHPSESSID=s1&page=2"}],
                "content": {
                    "mimeType": "application/json",
                    "text": json.dumps(
                        {"tokens": {"access": "acc-1", "refresh": ["ref-1"]}, "session": {"id": 7}}
                    ),
                },
            },
        )
    )
    text = clean_har(har, []).decode()
    for leaked in ("AbC", "T-1", "s1", "acc-1", "ref-1", '"id": 7'):
        assert leaked not in text, leaked
    assert "x=1" in text and "page=2" in text
    line = "DEBUG urllib3: https://site.example:443 GET /cb?code=X1&state=ok HTTP/1.1"
    assert "X1" not in clean_text(line, []) and "state=ok" in clean_text(line, [])


def test_deeply_nested_json_does_not_break_the_cleaning() -> None:
    deep = "[" * 100_000 + "]" * 100_000
    assert "unreadable" in clean_har(deep.encode(), []).decode()
    body = _har(
        _entry(
            {"method": "GET", "url": "https://site.example/", "headers": []},
            {
                "status": 200,
                "headers": [],
                "content": {"mimeType": "application/json", "text": deep},
            },
        )
    )
    assert json.loads(clean_har(body, []))["log"]["entries"]
