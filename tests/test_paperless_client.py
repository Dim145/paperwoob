from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
import respx

from fake_paperless import BASE, TOKEN, FakePaperless
from paperwoob.enums import ErrorKind
from paperwoob.paperless.client import (
    PaperlessClient,
    PaperlessError,
    PaperlessRejected,
    Target,
    UploadMetadata,
    is_private_host,
    transport_warnings,
)
from paperwoob.sensitive import Secret


@pytest.fixture
def fake() -> Iterator[FakePaperless]:
    paperless = FakePaperless()
    with respx.mock(assert_all_called=False) as router:
        paperless.install(router)
        yield paperless


@pytest.fixture
def client(fake: FakePaperless) -> Iterator[PaperlessClient]:
    with PaperlessClient(Target(BASE, "https://paperless.example", Secret(TOKEN))) as c:
        yield c


# --------------------------------------------------------------------------- access (ES-31)


def test_access_report_minimal_user(client: PaperlessClient) -> None:
    """Without view_uisettings, permissions are probed without side effects."""
    report = client.access_report()
    assert report.usable and not report.is_admin
    assert report.paperless_version == "3.5.1"
    assert report.optional_missing == {}
    assert report.warnings == []


def test_probes_create_nothing(fake: FakePaperless, client: PaperlessClient) -> None:
    before = (dict(fake.tags), dict(fake.correspondents))
    client.access_report()
    assert (fake.tags, fake.correspondents) == before
    assert fake.uploads == [] and fake.created_objects == []


def test_access_report_with_ui_settings(fake: FakePaperless, client: PaperlessClient) -> None:
    fake.permissions.append("view_uisettings")
    report = client.access_report()
    assert report.usable and report.username == "paperwoob"


def test_admin_token_is_flagged(fake: FakePaperless, client: PaperlessClient) -> None:
    fake.superuser = True
    report = client.access_report()
    assert report.is_admin and any("administration" in w for w in report.warnings)
    fake.superuser = False
    fake.permissions.append("view_user")
    assert client.access_report().is_admin  # probed through /api/users/


def test_missing_permissions(fake: FakePaperless, client: PaperlessClient) -> None:
    fake.permissions = ["add_document", "view_tag"]
    report = client.access_report()
    assert not report.usable
    assert "view_paperlesstask" in report.missing
    assert "add_tag" in report.optional_missing


@pytest.mark.parametrize(
    ("host", "private"),
    [
        ("webserver", True),
        ("192.168.1.10", True),
        ("127.0.0.1", True),
        ("[::1]", True),
        ("paperless.home.lan", True),
        ("paperless.example.org", False),
        ("8.8.8.8", False),
    ],
)
def test_private_hosts(host: str, private: bool) -> None:
    assert is_private_host(host) is private


def test_plain_http_warning() -> None:
    assert transport_warnings("http://paperless.example.org")
    assert not transport_warnings("http://webserver:8000")
    assert not transport_warnings("https://paperless.example.org")


# --------------------------------------------------------------------------- errors (section 10)


def test_unreachable(fake: FakePaperless, client: PaperlessClient) -> None:
    fake.down = True
    with pytest.raises(PaperlessError) as info:
        client.list_objects("tags")
    assert info.value.kind is ErrorKind.PAPERLESS_UNREACHABLE


def test_bad_token(fake: FakePaperless, client: PaperlessClient) -> None:
    fake.reject_token = True
    with pytest.raises(PaperlessError) as info:
        client.access_report()
    assert info.value.kind is ErrorKind.PAPERLESS_AUTH
    assert TOKEN not in str(info.value)


@pytest.mark.parametrize(
    ("status", "kind", "text"),
    [
        (500, ErrorKind.PAPERLESS_UNREACHABLE, "HTTP 500"),
        (302, ErrorKind.PAPERLESS_UNREACHABLE, "redirect"),
        (406, ErrorKind.PAPERLESS_UNREACHABLE, "3.x is required"),
        (403, ErrorKind.PAPERLESS_AUTH, "refused"),
    ],
)
def test_http_errors(status: int, kind: ErrorKind, text: str) -> None:
    with respx.mock() as router:
        router.get(f"{BASE}/api/tags/").respond(
            status, headers={"Location": "http://evil.example/"}
        )
        with (
            PaperlessClient(Target(BASE, BASE, Secret(TOKEN))) as c,
            pytest.raises(PaperlessError) as info,
        ):
            c.list_objects("tags")
    assert info.value.kind is kind and text in info.value.message


def test_unexpected_payload() -> None:
    with respx.mock() as router:
        router.get(f"{BASE}/api/ui_settings/").respond(200, text="<html>not json</html>")
        with PaperlessClient(Target(BASE, BASE, Secret(TOKEN))) as c, pytest.raises(PaperlessError):
            c.access_report()


def test_environment_proxies_are_ignored(
    monkeypatch: pytest.MonkeyPatch, fake: FakePaperless
) -> None:
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.invalid:3128")
    monkeypatch.setenv("ALL_PROXY", "http://proxy.invalid:3128")
    with PaperlessClient(Target(BASE, BASE, Secret(TOKEN))) as c:
        assert c.access_report().usable  # would fail through the bogus proxy


# --------------------------------------------------------------------------- objects (EF-22)


def test_pagination(fake: FakePaperless, client: PaperlessClient) -> None:
    fake.tags = {i: f"tag-{i}" for i in range(1, 251)}
    tags = client.list_objects("tags")
    assert len(tags) == 250 and tags[-1].name == "tag-250"


def test_created_objects_never_auto_match(fake: FakePaperless, client: PaperlessClient) -> None:
    created = client.create_object("correspondents", "PayFit")
    assert created.name == "PayFit"
    assert fake.created_objects == [("correspondents", {"name": "PayFit", "matching_algorithm": 0})]


def test_custom_field_types(client: PaperlessClient) -> None:
    fields = {f.name: f.data_type for f in client.list_objects("custom_fields")}
    assert fields["Amount"] == "monetary"


# --------------------------------------------------------------- documents (EF-40, EF-43)


def test_upload_sends_metadata(
    fake: FakePaperless, client: PaperlessClient, tmp_path: Path
) -> None:
    doc = tmp_path / "doc.pdf"
    doc.write_bytes(b"%PDF-1.4 test")
    meta = UploadMetadata(
        title="Phone – Invoice",
        created="2026-10-01",
        correspondent=1,
        document_type=1,
        tags=(1, 2),
        custom_fields={1: "EUR42.50", 2: "2026-10-15"},
    )
    task_id = client.upload(doc, "Phone - Invoice.pdf", "pdf", meta)
    upload = fake.uploads[0]
    assert upload.task_id == task_id
    assert upload.fields["title"] == ["Phone – Invoice"]
    assert upload.fields["created"] == ["2026-10-01"]
    assert upload.fields["tags"] == ["1", "2"]
    assert json.loads(upload.fields["custom_fields"][0]) == {"1": "EUR42.50", "2": "2026-10-15"}
    assert "storage_path" not in upload.fields
    task = client.task(task_id)
    assert task is not None and task.status == "success" and task.document_id == 101


def test_unsupported_format(client: PaperlessClient, tmp_path: Path) -> None:
    doc = tmp_path / "doc.html"
    doc.write_bytes(b"<html></html>")
    with pytest.raises(PaperlessRejected) as info:
        client.upload(doc, "doc.html", "html", UploadMetadata(title="x"))
    assert info.value.kind is ErrorKind.UNSUPPORTED_FORMAT
    assert "not supported" in info.value.message


def test_duplicate_task(fake: FakePaperless, client: PaperlessClient, tmp_path: Path) -> None:
    fake.duplicate_policy = True
    doc = tmp_path / "doc.pdf"
    doc.write_bytes(b"%PDF same content")
    first = client.task(client.upload(doc, "a.pdf", "pdf", UploadMetadata(title="a")))
    second = client.task(client.upload(doc, "b.pdf", "pdf", UploadMetadata(title="b")))
    assert first is not None and second is not None
    assert second.status == "failure" and second.duplicate_of == first.document_id
    assert second.document_id is None


def test_find_by_checksum(fake: FakePaperless, client: PaperlessClient, tmp_path: Path) -> None:
    import hashlib

    doc = tmp_path / "doc.pdf"
    doc.write_bytes(b"%PDF known")
    client.task(client.upload(doc, "a.pdf", "pdf", UploadMetadata(title="a")))
    digest = hashlib.sha256(b"%PDF known").hexdigest()
    assert client.find_by_checksum(digest) == 101
    fake.permissions.remove("view_document")
    assert client.find_by_checksum(digest) is None  # 403: optional permission


def test_task_unknown(client: PaperlessClient) -> None:
    assert client.task("00000000-0000-0000-0000-000000000000") is None


def test_invalid_task_id_answer() -> None:
    with respx.mock() as router:
        router.post(f"{BASE}/api/documents/post_document/").respond(200, json={"oops": 1})
        with PaperlessClient(Target(BASE, BASE, Secret(TOKEN))) as c, pytest.raises(PaperlessError):
            c.upload(Path(__file__), "x.pdf", "pdf", UploadMetadata(title="x"))


def test_document_url_uses_public_address(client: PaperlessClient) -> None:
    assert client.document_url(7) == "https://paperless.example/documents/7"


def test_tls_verification_is_always_on() -> None:
    with PaperlessClient(Target("https://paperless.example", "https://x", Secret(TOKEN))) as c:
        transport = c._http._transport
        context = transport._pool._ssl_context  # type: ignore[attr-defined]
    import ssl

    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname


def test_private_ca_bundle(tmp_path: Path) -> None:
    bundle = tmp_path / "ca.pem"
    bundle.write_text("not a certificate")
    with pytest.raises(Exception):  # noqa: B017 - ssl raises its own error type
        PaperlessClient(Target(BASE, BASE, Secret(TOKEN), ca_bundle=bundle))


def test_requests_carry_no_secret_in_url() -> None:
    with respx.mock() as router:
        route = router.get(f"{BASE}/api/tags/").respond(200, json={"count": 0, "results": []})
        with PaperlessClient(Target(BASE, BASE, Secret(TOKEN))) as c:
            c.list_objects("tags")
    request = route.calls.last.request
    assert TOKEN not in str(request.url)
    assert request.headers["Authorization"] == f"Token {TOKEN}"
    assert isinstance(request, httpx.Request)
