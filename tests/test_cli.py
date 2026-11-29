from __future__ import annotations

import base64
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from paperwoob.cli import generate_key, healthcheck, main


def test_generate_key_prints_a_valid_key(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["generate-key"]) == 0
    captured = capsys.readouterr()
    key = captured.out.strip()
    assert len(base64.b64decode(key, validate=True)) == 32
    # Guidance goes to stderr so that `generate-key > file` stores only the key.
    assert "PAPERWOOB_SECRET_KEY" in captured.err
    assert key not in captured.err


def test_generate_key_is_random() -> None:
    assert generate_key() != generate_key()


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["version"]) == 0
    out = capsys.readouterr().out
    assert "paperwoob " in out
    assert "woob 3." in out


def test_command_is_required(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as info:
        main([])
    assert info.value.code == 2


class _Handler(BaseHTTPRequestHandler):
    body = b"ok"
    status = 200
    seen_hosts: list[str] = []  # noqa: RUF012 - test helper

    def do_GET(self) -> None:
        self.seen_hosts.append(self.headers.get("Host", ""))
        self.send_response(self.status)
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, format: str, *args: object) -> None:
        pass


@pytest.fixture
def fake_server() -> Iterator[tuple[ThreadingHTTPServer, type[_Handler]]]:
    handler = type("Handler", (_Handler,), {"seen_hosts": []})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server, handler
    server.shutdown()
    server.server_close()


def test_healthcheck_success(fake_server: tuple[ThreadingHTTPServer, type[_Handler]]) -> None:
    server, handler = fake_server
    assert healthcheck(server.server_address[1]) is True
    assert handler.seen_hosts == ["localhost"]


def test_healthcheck_failure_status(
    fake_server: tuple[ThreadingHTTPServer, type[_Handler]],
) -> None:
    server, handler = fake_server
    handler.status = 503
    handler.body = b"unavailable"
    assert healthcheck(server.server_address[1]) is False


def test_healthcheck_nothing_listening() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    server.server_close()
    assert healthcheck(port, timeout=0.5) is False


def test_healthcheck_command_ignores_secrets(
    monkeypatch: pytest.MonkeyPatch, fake_server: tuple[ThreadingHTTPServer, type[_Handler]]
) -> None:
    server, _ = fake_server
    monkeypatch.setenv("PAPERWOOB_PORT", str(server.server_address[1]))
    monkeypatch.delenv("PAPERWOOB_SECRET_KEY", raising=False)
    assert main(["healthcheck"]) == 0


def test_healthcheck_command_bad_port(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PAPERWOOB_PORT", "not-a-port")
    assert main(["healthcheck"]) == 1
