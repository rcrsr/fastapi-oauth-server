"""Tests for client metadata documents: URL checks, address vetting, pinned fetch, cache, resolution."""

import asyncio
import gc
import json
import logging
import socket
import threading
import weakref
from collections.abc import AsyncGenerator, Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Unpack
from urllib.parse import parse_qs, urlsplit

import httpx
import httpx2
import pytest
import pytest_asyncio
from fastapi import FastAPI

from fastapi_oauth_server import MetadataResponse, OAuthServer, cimd
from fastapi_oauth_server.cimd import (
    cache_lifetime,
    fetch_client_document,
    is_document_client_id,
    is_globally_routable,
    resolve_client,
)
from fastapi_oauth_server.config import ClientMetadataConfig, ServerSettings, validate_config
from fastapi_oauth_server.constants import AuthMethod, ErrorCode, GrantType
from fastapi_oauth_server.crypto import encode_jwt, tls_context
from fastapi_oauth_server.errors import ERROR_DESCRIPTIONS, OAuthError
from fastapi_oauth_server.models import CachedClientMetadata, ClientRecord, serialize_record, utc_now
from fastapi_oauth_server.stores import InMemoryClientStore, InMemoryEphemeralStore
from tests.conftest import ServerKwargs

_URL = "https://client.example.com/metadata.json"
_PUBLIC_IP = "93.184.216.34"


def _document(**overrides: object) -> dict[str, object]:
    document: dict[str, object] = {
        "client_id": _URL,
        "client_name": "Example client",
        "redirect_uris": ["https://client.example.com/cb"],
    }
    document.update(overrides)
    return document


def _padded_body(size: int) -> bytes:
    base = json.dumps(_document(pad=""))
    padding = "x" * (size - len(base.encode()))
    return json.dumps(_document(pad=padding)).encode()


class _Remote:
    """What the mock transport serves and what reached it."""

    def __init__(self) -> None:
        self.status = 200
        self.body = json.dumps(_document()).encode()
        self.headers: dict[str, str] = {}
        self.delay = 0.0
        self.requests: list[httpx.Request] = []
        self.addresses: dict[str, list[str]] = {"client.example.com": [_PUBLIC_IP]}
        self.lookups: list[str] = []

    def serve(self, document: dict[str, object]) -> None:
        self.body = json.dumps(document).encode()

    async def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.delay:
            await asyncio.sleep(self.delay)
        return httpx.Response(self.status, content=self.body, headers=self.headers)

    def getaddrinfo(self, host: str, port: int) -> list[tuple[object, ...]]:
        self.lookups.append(host)
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port)) for address in self.addresses.get(host, [host])
        ]


@pytest_asyncio.fixture(name="remote")
async def remote_fixture(monkeypatch: pytest.MonkeyPatch) -> AsyncGenerator[_Remote]:
    remote = _Remote()
    monkeypatch.setattr(cimd, "_lookup", remote.getaddrinfo)
    monkeypatch.setattr(cimd, "_make_transport", lambda: httpx.MockTransport(remote.handle))
    yield remote


@pytest.fixture(name="config")
def config_fixture() -> ClientMetadataConfig:
    return ClientMetadataConfig()


@pytest.fixture(name="cache")
def cache_fixture() -> InMemoryEphemeralStore:
    return InMemoryEphemeralStore()


async def _refusal(config: ClientMetadataConfig, cache: InMemoryEphemeralStore, url: str = _URL) -> OAuthError:
    with pytest.raises(OAuthError) as raised:
        await fetch_client_document(url, config, cache)
    return raised.value


@pytest.mark.unit
@pytest.mark.parametrize(
    "address",
    ["93.184.216.34", "8.8.8.8", "2606:4700:4700::1111", "2001:4860:4860::8888", "::ffff:8.8.8.8"],
)
def test_is_globally_routable_accepts_public_address(address: str) -> None:
    assert is_globally_routable(address) is True


@pytest.mark.unit
@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.5.5",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "255.255.255.255",
        "::1",
        "::",
        "fe80::1",
        "fe80::1%eth0",
        "fc00::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:7f00:1",
        "64:ff9b::7f00:1",
        "2002:7f00:1::1",
        "::7f00:1",
        "::127.0.0.1",
        "::a00:1",
        "::ffff:0:7f00:1",
        "0:0:0:0:ffff:0:7f00:1",
        "5f00::1",
        "2001:db8::1",
        "not-an-ip",
    ],
)
def test_is_globally_routable_refuses_special_use_address(address: str) -> None:
    assert is_globally_routable(address) is False


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "url",
    [
        "http://client.example.com/metadata.json",
        "https://user:pw@client.example.com/metadata.json",
        "https://client.example.com/metadata.json#frag",
        "https://client.example.com/a/../metadata.json",
        "https://client.example.com/a/./metadata.json",
        "https://client.example.com/a/%2e%2e/metadata.json",
        "https://client.example.com/",
        "https://client.example.com",
        "https://client.example.com:notaport/x",
        "ftp://client.example.com/x",
    ],
)
async def test_fetch_client_document_refuses_bad_url_without_fetch(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore, url: str
) -> None:
    error = await _refusal(config, cache, url)

    assert error.code == ErrorCode.INVALID_CLIENT
    assert remote.lookups == []
    assert remote.requests == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_requests_path_and_query_on_custom_port(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore
) -> None:
    url = "https://client.example.com:8443/a/b.json?v=1"
    remote.serve(_document(client_id=url))

    await fetch_client_document(url, config, cache)

    (request,) = remote.requests
    assert (request.url.path, request.url.query, request.url.port) == ("/a/b.json", b"v=1", 8443)


@pytest.mark.unit
@pytest.mark.parametrize(
    ("client_id", "expected"),
    [
        ("https://client.example.com/metadata.json", True),
        ("http://client.example.com/metadata.json", False),
        ("https://client.example.com/", False),
        ("client-1", False),
    ],
)
def test_is_document_client_id_accepts_only_checked_https_urls(client_id: str, expected: bool) -> None:
    assert is_document_client_id(client_id) is expected


@pytest.mark.unit
@pytest.mark.parametrize(
    ("header", "expected"),
    [
        ("max-age=300", timedelta(seconds=300)),
        ("public, max-age=300", timedelta(seconds=300)),
        ("max-age=172800", timedelta(hours=24)),
        ("max-age=86400", timedelta(hours=24)),
        ("max-age=99999999999999999999", timedelta(hours=24)),
        ("no-store", None),
        ("no-cache", None),
        ("max-age=300, no-store", None),
        ("no-cache, max-age=300", None),
        ("max-age=0", None),
        ("max-age=abc", None),
        ("public", timedelta(minutes=5)),
        (None, timedelta(minutes=5)),
    ],
)
def test_cache_lifetime_follows_cache_control(header: str | None, expected: timedelta | None) -> None:
    assert cache_lifetime(header) == expected


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_returns_record_from_valid_document(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore
) -> None:
    record = await fetch_client_document(_URL, config, cache)

    assert record.client_id == _URL
    assert record.client_name == "Example client"
    assert record.redirect_uris == ["https://client.example.com/cb"]
    assert record.token_endpoint_auth_method == AuthMethod.NONE
    assert record.claimed is True


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_ignores_declared_scope(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore
) -> None:
    remote.serve(_document(scope="read write"))

    record = await fetch_client_document(_URL, config, cache)

    assert record.scope is None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_connects_to_vetted_ip_with_hostname_identity(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore
) -> None:
    await fetch_client_document(_URL, config, cache)

    (request,) = remote.requests
    assert request.url.host == _PUBLIC_IP
    assert request.url.path == "/metadata.json"
    assert request.headers["host"] == "client.example.com"
    assert request.extensions["sni_hostname"] == "client.example.com"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_brackets_ipv6_literal_and_keeps_port_in_host(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore
) -> None:
    remote.addresses["client.example.com"] = ["2606:4700:4700::1111"]
    url = "https://client.example.com:8443/metadata.json"
    remote.serve(_document(client_id=url))

    await fetch_client_document(url, config, cache)

    (request,) = remote.requests
    assert request.url.host == "2606:4700:4700::1111"
    assert request.url.port == 8443
    assert request.headers["host"] == "client.example.com:8443"


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("address", ["127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.0.1"])
async def test_fetch_client_document_opens_no_connection_to_special_use_host(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore, address: str
) -> None:
    remote.addresses["client.example.com"] = [address]

    error = await _refusal(config, cache)

    assert error.code == ErrorCode.INVALID_CLIENT
    assert remote.requests == []


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "url",
    ["https://127.0.0.1/x", "https://[::1]/x", "https://169.254.169.254/x", "https://localhost/x"],
)
async def test_fetch_client_document_opens_no_connection_to_special_use_host_in_url(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore, url: str
) -> None:
    remote.addresses["localhost"] = ["127.0.0.1"]

    error = await _refusal(config, cache, url)

    assert error.code == ErrorCode.INVALID_CLIENT
    assert remote.requests == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_refuses_when_any_resolved_address_is_special_use(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore
) -> None:
    remote.addresses["client.example.com"] = [_PUBLIC_IP, "::ffff:127.0.0.1"]

    await _refusal(config, cache)

    assert remote.requests == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_refuses_unresolvable_host(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    def failing(host: str, port: int) -> list[tuple[object, ...]]:
        raise socket.gaierror("no such host")

    monkeypatch.setattr(cimd, "_lookup", failing)

    error = await _refusal(config, cache)

    assert error.code == ErrorCode.INVALID_CLIENT
    assert remote.requests == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_accepts_body_at_size_limit(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore
) -> None:
    remote.body = _padded_body(5120)
    assert len(remote.body) == 5120

    record = await fetch_client_document(_URL, config, cache)

    assert record.client_id == _URL


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_refuses_body_over_size_limit_without_parsing(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    remote.body = _padded_body(5121)
    parsed: list[object] = []
    monkeypatch.setattr(cimd.json, "loads", lambda *args, **kwargs: parsed.append(args))

    await _refusal(config, cache)

    assert parsed == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_refuses_content_encoded_response(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore
) -> None:
    remote.headers = {"Content-Encoding": "gzip"}

    await _refusal(config, cache)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_applies_configured_size_limit_to_app_fetch(
    cache: InMemoryEphemeralStore, remote: _Remote
) -> None:
    async def fetch(url: str, address: str) -> MetadataResponse:
        return MetadataResponse(200, json.dumps(_document()).encode())

    error = await _refusal(ClientMetadataConfig(max_bytes=20, fetch=fetch), cache)

    assert error.code == ErrorCode.INVALID_CLIENT


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_abandons_slow_fetch_at_timeout(
    remote: _Remote, cache: InMemoryEphemeralStore
) -> None:
    remote.delay = 5.0
    config = ClientMetadataConfig(timeout=timedelta(milliseconds=50))

    started = asyncio.get_running_loop().time()
    error = await _refusal(config, cache)

    assert error.code == ErrorCode.INVALID_CLIENT
    assert asyncio.get_running_loop().time() - started < 2.0


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_abandons_slow_app_fetch_at_timeout(
    remote: _Remote, cache: InMemoryEphemeralStore, caplog: pytest.LogCaptureFixture
) -> None:
    async def slow(url: str, address: str) -> MetadataResponse:
        await asyncio.sleep(5)
        return MetadataResponse(200, json.dumps(_document()).encode())

    caplog.set_level(logging.WARNING, logger="fastapi_oauth_server.cimd")

    started = asyncio.get_running_loop().time()
    error = await _refusal(ClientMetadataConfig(timeout=timedelta(milliseconds=50), fetch=slow), cache)

    assert error.code == ErrorCode.INVALID_CLIENT
    assert asyncio.get_running_loop().time() - started < 2.0
    assert any("timed out" in r.getMessage() for r in caplog.records)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_passes_vetted_address_to_app_fetch(
    remote: _Remote, cache: InMemoryEphemeralStore
) -> None:
    calls: list[tuple[str, str]] = []

    async def fetch(url: str, address: str) -> MetadataResponse:
        calls.append((url, address))
        return MetadataResponse(200, json.dumps(_document()).encode())

    record = await fetch_client_document(_URL, ClientMetadataConfig(fetch=fetch), cache)

    assert record.client_id == _URL
    assert calls == [(_URL, _PUBLIC_IP)]
    assert remote.requests == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_refuses_when_app_fetch_raises(
    remote: _Remote, cache: InMemoryEphemeralStore
) -> None:
    async def fetch(url: str, address: str) -> MetadataResponse:
        raise RuntimeError("boom secret detail")

    error = await _refusal(ClientMetadataConfig(fetch=fetch), cache)

    assert error.code == ErrorCode.INVALID_CLIENT
    assert "boom" not in str(error)


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("status", [201, 204, 301, 302, 404, 500])
async def test_fetch_client_document_refuses_status_other_than_200(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore, status: int
) -> None:
    remote.status = status
    remote.headers = {"Location": "https://other.example.com/x", "Cache-Control": "max-age=300"}

    await _refusal(config, cache)

    assert len(remote.requests) == 1
    assert await cache.get(cimd._cache_key(_URL)) is None


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("body", [b"not json", b"[1, 2]", b'"text"', b""])
async def test_fetch_client_document_refuses_invalid_json(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore, body: bytes
) -> None:
    remote.body = body

    await _refusal(config, cache)


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "document",
    [
        _document(client_id="https://client.example.com/other.json"),
        _document(client_id=_URL + "/"),
        {k: v for k, v in _document().items() if k != "client_name"},
        _document(client_name=""),
        {k: v for k, v in _document().items() if k != "redirect_uris"},
        _document(redirect_uris=[]),
        _document(redirect_uris="https://client.example.com/cb"),
        _document(redirect_uris=["http://client.example.com/cb"]),
        _document(redirect_uris=["https://client.example.com/c b"]),
        _document(redirect_uris=["https://client.example.com/cb\x00"]),
        _document(redirect_uris=["https://client.example.com/cb\t"]),
        _document(client_secret="s3cret"),
        _document(client_secret_expires_at=0),
        _document(jwks={"keys": []}),
        _document(jwks_uri="https://client.example.com/jwks"),
        _document(token_endpoint_auth_method="client_secret_basic"),
        _document(token_endpoint_auth_method="private_key_jwt"),
    ],
    ids=[
        "client_id_differs",
        "client_id_trailing_slash",
        "client_name_missing",
        "client_name_empty",
        "redirect_uris_missing",
        "redirect_uris_empty",
        "redirect_uris_not_list",
        "redirect_uri_insecure",
        "redirect_uri_space",
        "redirect_uri_nul",
        "redirect_uri_tab",
        "client_secret",
        "client_secret_expires_at",
        "jwks",
        "jwks_uri",
        "auth_client_secret_basic",
        "auth_private_key_jwt",
    ],
)
async def test_fetch_client_document_refuses_invalid_document(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore, document: dict[str, object]
) -> None:
    remote.serve(document)
    remote.headers = {"Cache-Control": "max-age=300"}

    error = await _refusal(config, cache)

    assert error.code == ErrorCode.INVALID_CLIENT
    assert await cache.get(cimd._cache_key(_URL)) is None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_accepts_explicit_none_auth_method(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore
) -> None:
    remote.serve(_document(token_endpoint_auth_method="none"))

    record = await fetch_client_document(_URL, config, cache)

    assert record.token_endpoint_auth_method == AuthMethod.NONE


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_refuses_bad_url_without_lookup(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore
) -> None:
    await _refusal(config, cache, "https://client.example.com/")

    assert remote.lookups == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_logs_reason_without_body(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore, caplog: pytest.LogCaptureFixture
) -> None:
    remote.body = b'{"client_secret": "leak-me"'
    caplog.set_level(logging.WARNING, logger="fastapi_oauth_server.cimd")

    await _refusal(config, cache)

    assert "refused" in caplog.text
    assert "leak-me" not in caplog.text


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_caches_for_max_age(
    remote: _Remote,
    config: ClientMetadataConfig,
    cache: InMemoryEphemeralStore,
    frozen_clock: list[datetime],
) -> None:
    remote.headers = {"Cache-Control": "max-age=300"}

    await fetch_client_document(_URL, config, cache)
    await fetch_client_document(_URL, config, cache)
    assert len(remote.requests) == 1

    frozen_clock[0] = frozen_clock[0] + timedelta(seconds=301)
    await fetch_client_document(_URL, config, cache)

    assert len(remote.requests) == 2


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_caches_document_without_max_age_for_five_minutes(
    remote: _Remote,
    config: ClientMetadataConfig,
    cache: InMemoryEphemeralStore,
    frozen_clock: list[datetime],
) -> None:
    remote.headers = {}

    await fetch_client_document(_URL, config, cache)
    frozen_clock[0] = frozen_clock[0] + timedelta(seconds=299)
    await fetch_client_document(_URL, config, cache)
    assert len(remote.requests) == 1

    frozen_clock[0] = frozen_clock[0] + timedelta(seconds=2)
    await fetch_client_document(_URL, config, cache)

    assert len(remote.requests) == 2


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("max_age", [10 * 24 * 3600, 99999999999999999999])
async def test_fetch_client_document_caps_cache_at_24_hours(
    max_age: int,
    remote: _Remote,
    config: ClientMetadataConfig,
    cache: InMemoryEphemeralStore,
    frozen_clock: list[datetime],
) -> None:
    remote.headers = {"Cache-Control": f"max-age={max_age}"}

    await fetch_client_document(_URL, config, cache)
    frozen_clock[0] = frozen_clock[0] + timedelta(hours=23)
    await fetch_client_document(_URL, config, cache)
    assert len(remote.requests) == 1

    frozen_clock[0] = frozen_clock[0] + timedelta(hours=2)
    await fetch_client_document(_URL, config, cache)

    assert len(remote.requests) == 2


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "headers",
    [{"Cache-Control": "no-store"}, {"Cache-Control": "no-cache"}, {"Cache-Control": "max-age=0"}],
)
async def test_fetch_client_document_does_not_cache_without_cacheable_header(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore, headers: dict[str, str]
) -> None:
    remote.headers = headers

    await fetch_client_document(_URL, config, cache)
    await fetch_client_document(_URL, config, cache)

    assert len(remote.requests) == 2
    assert await cache.get(cimd._cache_key(_URL)) is None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_stores_cache_entry_under_hashed_key(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore
) -> None:
    remote.headers = {"Cache-Control": "max-age=60"}

    await fetch_client_document(_URL, config, cache)

    key = cimd._cache_key(_URL)
    assert key.startswith("cimd:")
    assert _URL not in key
    assert await cache.get(key) is not None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_leaves_no_cache_entry_after_failed_fetch(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore
) -> None:
    remote.status = 500
    remote.headers = {"Cache-Control": "max-age=300"}
    await _refusal(config, cache)

    remote.status = 200
    record = await fetch_client_document(_URL, config, cache)

    assert record.client_id == _URL
    assert len(remote.requests) == 2


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_refuses_content_encoded_response_before_reading_body(
    config: ClientMetadataConfig,
    cache: InMemoryEphemeralStore,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def vetted(hostname: str, port: int) -> list[str]:
        return [_PUBLIC_IP]

    def encoded(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"Content-Encoding": "gzip"}, stream=httpx.ByteStream(b"not gzip"))

    monkeypatch.setattr(cimd, "_vetted_address", vetted)
    monkeypatch.setattr(cimd, "_make_transport", lambda: httpx.MockTransport(encoded))
    caplog.set_level(logging.WARNING, logger="fastapi_oauth_server.cimd")

    error = await _refusal(config, cache)

    assert error.code == ErrorCode.INVALID_CLIENT
    assert any("response is content-encoded" in r.getMessage() for r in caplog.records)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_refuses_host_that_resolves_to_no_address(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore, caplog: pytest.LogCaptureFixture
) -> None:
    remote.addresses["client.example.com"] = []
    caplog.set_level(logging.WARNING, logger="fastapi_oauth_server.cimd")

    error = await _refusal(config, cache)

    assert error.code == ErrorCode.INVALID_CLIENT
    assert remote.requests == []
    assert any("host does not resolve" in r.getMessage() for r in caplog.records)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_refetches_when_cached_document_is_no_longer_valid(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore, caplog: pytest.LogCaptureFixture
) -> None:
    stale = CachedClientMetadata(document={"client_id": _URL}, expires_at=utc_now() + timedelta(seconds=60))
    await cache.set(cimd._cache_key(_URL), serialize_record(stale), timedelta(seconds=60))
    caplog.set_level(logging.WARNING, logger="fastapi_oauth_server.cimd")

    record = await fetch_client_document(_URL, config, cache)

    assert record.client_id == _URL
    assert len(remote.requests) == 1
    assert any("no longer valid" in r.getMessage() for r in caplog.records)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_refuses_document_whose_record_is_invalid(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore, caplog: pytest.LogCaptureFixture
) -> None:
    long_url = f"https://client.example.com/{'a' * 250}.json"
    remote.serve(_document(client_id=long_url))
    remote.headers = {"Cache-Control": "max-age=60"}
    caplog.set_level(logging.WARNING, logger="fastapi_oauth_server.cimd")

    error = await _refusal(config, cache, long_url)

    assert error.code == ErrorCode.INVALID_CLIENT
    assert any("record is invalid" in r.getMessage() for r in caplog.records)
    assert await cache.get(cimd._cache_key(long_url)) is None


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("declared", ["web", "native", "other"])
async def test_fetch_client_document_keeps_known_application_type_only(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore, declared: str
) -> None:
    remote.serve(_document(application_type=declared))

    record = await fetch_client_document(_URL, config, cache)

    assert record.application_type == (declared if declared in ("web", "native") else None)


@pytest.mark.unit
def test_ssl_context_is_built_once_and_shared() -> None:
    assert tls_context() is tls_context()


@pytest.mark.unit
def test_make_transport_selects_the_default_network_transport() -> None:
    assert cimd._make_transport() is None


@pytest.fixture(name="settings_factory")
def settings_factory_fixture(server_kwargs: ServerKwargs) -> Callable[..., ServerSettings]:
    def make(**overrides: Unpack[ServerKwargs]) -> ServerSettings:
        return validate_config(**(server_kwargs | overrides))

    return make


def _stored_client(client_id: str = "dyn-1", **changes: object) -> ClientRecord:
    fields: dict[str, object] = {"client_id": client_id, "redirect_uris": ["https://app.example.com/cb"]}
    fields.update(changes)
    return ClientRecord.model_validate(fields)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_resolve_client_returns_stored_client(settings_factory: Callable[..., ServerSettings]) -> None:
    store = InMemoryClientStore()
    store.add(_stored_client(claimed=True))

    client = await resolve_client(settings_factory(client_store=store), "dyn-1")

    assert client.client_id == "dyn-1"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_resolve_client_deletes_expired_unclaimed_client_and_treats_it_as_unknown(
    settings_factory: Callable[..., ServerSettings],
) -> None:
    store = InMemoryClientStore(unclaimed_lifetime=timedelta(days=365))
    store.add(_stored_client(claimed=False, created_at=utc_now() - timedelta(hours=25)))

    with pytest.raises(OAuthError) as raised:
        await resolve_client(settings_factory(client_store=store), "dyn-1")

    assert raised.value.code == ErrorCode.INVALID_CLIENT
    assert await store.get_client("dyn-1") is None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_resolve_client_keeps_unclaimed_client_within_lifetime(
    settings_factory: Callable[..., ServerSettings],
) -> None:
    store = InMemoryClientStore()
    store.add(_stored_client(claimed=False, created_at=utc_now() - timedelta(hours=1)))

    client = await resolve_client(settings_factory(client_store=store), "dyn-1")

    assert client.client_id == "dyn-1"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_resolve_client_never_expires_claimed_client(settings_factory: Callable[..., ServerSettings]) -> None:
    store = InMemoryClientStore(unclaimed_lifetime=timedelta(days=365))
    store.add(_stored_client(claimed=True, created_at=utc_now() - timedelta(days=100)))

    client = await resolve_client(settings_factory(client_store=store), "dyn-1")

    assert client.client_id == "dyn-1"
    assert await store.get_client("dyn-1") is not None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_resolve_client_treats_disabled_client_as_unknown(
    settings_factory: Callable[..., ServerSettings],
) -> None:
    store = InMemoryClientStore()
    store.add(_stored_client(disabled=True))

    with pytest.raises(OAuthError) as raised:
        await resolve_client(settings_factory(client_store=store), "dyn-1")

    assert raised.value.code == ErrorCode.INVALID_CLIENT


@pytest.mark.integration
@pytest.mark.asyncio
async def test_resolve_client_treats_unknown_id_as_invalid_client(
    settings_factory: Callable[..., ServerSettings],
) -> None:
    with pytest.raises(OAuthError) as raised:
        await resolve_client(settings_factory(), "nobody")

    assert raised.value.code == ErrorCode.INVALID_CLIENT


@pytest.mark.integration
@pytest.mark.asyncio
async def test_resolve_client_treats_url_id_as_unknown_when_documents_disabled(
    remote: _Remote,
    settings_factory: Callable[..., ServerSettings],
) -> None:
    with pytest.raises(OAuthError) as raised:
        await resolve_client(settings_factory(), _URL)

    assert raised.value.code == ErrorCode.INVALID_CLIENT
    assert remote.lookups == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_resolve_client_resolves_url_id_through_document_when_enabled(
    remote: _Remote,
    settings_factory: Callable[..., ServerSettings],
) -> None:
    client = await resolve_client(settings_factory(client_metadata=ClientMetadataConfig()), _URL)

    assert client.client_id == _URL
    assert client.scope is None
    assert len(remote.requests) == 1


@pytest.mark.integration
@pytest.mark.asyncio
async def test_resolve_client_refuses_url_id_whose_document_fails(
    remote: _Remote,
    settings_factory: Callable[..., ServerSettings],
) -> None:
    remote.status = 404

    with pytest.raises(OAuthError) as raised:
        await resolve_client(settings_factory(client_metadata=ClientMetadataConfig()), _URL)

    assert raised.value.code == ErrorCode.INVALID_CLIENT


_DOC_REDIRECT = "https://client.example.com/cb"


def _authorize_query(client_id: str = _URL, **overrides: str) -> dict[str, str]:
    query = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": _DOC_REDIRECT,
        "state": "st-1",
        "code_challenge": "a" * 43,
        "code_challenge_method": "S256",
    }
    query.update(overrides)
    return query


@pytest.fixture(name="document_client")
def document_client_fixture(
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> httpx2.AsyncClient:
    return make_client(make_app(client_metadata=ClientMetadataConfig()))


def _assert_page_without_redirect(response: httpx2.Response) -> None:
    assert response.status_code == 400
    assert response.headers["content-type"].startswith("text/html")
    assert "<code>invalid_client</code>" in response.text
    assert "location" not in response.headers


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_document_client_reaches_consent_and_second_request_uses_cache(
    remote: _Remote, document_client: httpx2.AsyncClient, frozen_clock: list[datetime]
) -> None:
    remote.headers = {"Cache-Control": "max-age=300"}

    first = await document_client.get("/oauth/authorize", params=_authorize_query())
    frozen_clock[0] += timedelta(seconds=299)
    second = await document_client.get("/oauth/authorize", params=_authorize_query())

    assert first.status_code == 302
    assert first.headers["location"].startswith("https://app.example.com/consent?request_id=")
    assert second.status_code == 302
    assert len(remote.requests) == 1


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_document_is_fetched_again_after_cache_lifetime(
    remote: _Remote, document_client: httpx2.AsyncClient, frozen_clock: list[datetime]
) -> None:
    remote.headers = {"Cache-Control": "max-age=300"}

    await document_client.get("/oauth/authorize", params=_authorize_query())
    frozen_clock[0] += timedelta(seconds=301)
    await document_client.get("/oauth/authorize", params=_authorize_query())

    assert len(remote.requests) == 2


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_failed_document_fetch_is_not_cached_and_is_retried(
    remote: _Remote, document_client: httpx2.AsyncClient
) -> None:
    remote.headers = {"Cache-Control": "max-age=300"}
    remote.status = 503

    failed = await document_client.get("/oauth/authorize", params=_authorize_query())
    remote.status = 200
    recovered = await document_client.get("/oauth/authorize", params=_authorize_query())

    _assert_page_without_redirect(failed)
    assert recovered.status_code == 302
    assert len(remote.requests) == 2


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_url_client_id_is_unknown_when_documents_disabled(
    remote: _Remote,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    response = await make_client(make_app()).get("/oauth/authorize", params=_authorize_query())

    _assert_page_without_redirect(response)
    assert remote.lookups == []


def _serve_status(remote: _Remote) -> None:
    remote.status = 404


def _serve_malformed_json(remote: _Remote) -> None:
    remote.body = b"{not json"


def _serve_other_client_id(remote: _Remote) -> None:
    remote.serve(_document(client_id="https://other.example.com/metadata.json"))


def _serve_private_address(remote: _Remote) -> None:
    remote.addresses["client.example.com"] = ["10.0.0.5"]


def _serve_oversized_body(remote: _Remote) -> None:
    remote.body = _padded_body(6000)


def _serve_missing_redirect_uris(remote: _Remote) -> None:
    remote.body = json.dumps({"client_id": _URL}).encode()


def _serve_refresh_only_grant_types(remote: _Remote) -> None:
    remote.body = json.dumps(_document(grant_types=["refresh_token"])).encode()


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "break_document",
    [
        _serve_status,
        _serve_malformed_json,
        _serve_other_client_id,
        _serve_private_address,
        _serve_oversized_body,
        _serve_missing_redirect_uris,
        _serve_refresh_only_grant_types,
    ],
)
async def test_authorize_document_failure_renders_page_without_redirect_and_caches_nothing(
    remote: _Remote,
    document_client: httpx2.AsyncClient,
    break_document: Callable[[_Remote], None],
) -> None:
    remote.headers = {"Cache-Control": "max-age=300"}
    break_document(remote)

    response = await document_client.get("/oauth/authorize", params=_authorize_query())
    healthy = _Remote()
    remote.status, remote.body, remote.addresses = healthy.status, healthy.body, healthy.addresses
    retried = await document_client.get("/oauth/authorize", params=_authorize_query())

    _assert_page_without_redirect(response)
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["content-security-policy"] == "default-src 'none'"
    assert retried.status_code == 302


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_document_redirect_uri_not_in_document_renders_page(
    remote: _Remote, document_client: httpx2.AsyncClient
) -> None:
    response = await document_client.get(
        "/oauth/authorize", params=_authorize_query(redirect_uri="https://client.example.com/elsewhere")
    )

    assert response.status_code == 400
    assert "<code>invalid_redirect_uri</code>" in response.text
    assert "location" not in response.headers


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_refuses_deeply_nested_document_and_caches_nothing(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore
) -> None:
    remote.body = b"[" * 3000

    refusal = await _refusal(config, cache)

    assert refusal.code == ErrorCode.INVALID_CLIENT
    assert await cache.get(cimd._cache_key(_URL)) is None


def _nested_document_body(depth: int) -> bytes:
    return (
        json.dumps(_document(extra="[" * depth))
        .encode()
        .replace(b'"' + b"[" * depth + b'"', b"[" * depth + b"]" * depth)
    )


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("depth", [220, 250, 500])
async def test_fetch_client_document_refuses_nested_cacheable_document_and_caches_nothing(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore, depth: int
) -> None:
    remote.body = _nested_document_body(depth)
    remote.headers = {"Cache-Control": "max-age=60"}

    refusal = await _refusal(config, cache)

    assert refusal.code == ErrorCode.INVALID_CLIENT
    assert await cache.get(cimd._cache_key(_URL)) is None


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("depth", [220, 250, 500])
async def test_authorize_nested_cacheable_document_renders_page_without_redirect(
    remote: _Remote, document_client: httpx2.AsyncClient, depth: int
) -> None:
    remote.body = _nested_document_body(depth)
    remote.headers = {"Cache-Control": "max-age=60"}

    response = await document_client.get("/oauth/authorize", params=_authorize_query())

    _assert_page_without_redirect(response)


@pytest.mark.unit
def test_validate_response_refuses_document_when_json_parser_exceeds_recursion_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def too_deep(data: object) -> object:
        raise RecursionError

    monkeypatch.setattr(cimd.json, "loads", too_deep)

    with pytest.raises(cimd._DocumentError):
        cimd._validate_response(_URL, MetadataResponse(200, b"{}"), 1024)


_RESOURCE = "https://api.example.com/mcp"


@pytest.fixture(name="document_server")
def document_server_fixture(server_kwargs: ServerKwargs) -> OAuthServer:
    return OAuthServer(**(server_kwargs | {"client_metadata": ClientMetadataConfig()}))


async def _document_token(
    remote: _Remote,
    server: OAuthServer,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> tuple[httpx2.AsyncClient, str]:
    app = FastAPI()
    app.include_router(server.router)
    http = make_client(app)
    code, verifier = await issue_code(http, _URL, redirect_uri=_DOC_REDIRECT)
    response = await exchange_code(http, code, verifier, _URL, redirect_uri=_DOC_REDIRECT)
    assert response.status_code == 200, response.text
    return http, str(response.json()["access_token"])


@pytest.mark.integration
@pytest.mark.asyncio
async def test_verify_access_token_of_document_client_never_fetches_the_document(
    remote: _Remote,
    document_server: OAuthServer,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    _, token = await _document_token(remote, document_server, make_client, issue_code, exchange_code)
    remote.requests.clear()
    remote.lookups.clear()

    claims = await document_server.verify_access_token(token, resource=_RESOURCE)

    assert claims is not None
    assert claims["client_id"] == _URL
    assert remote.requests == []
    assert remote.lookups == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_revoke_access_token_of_document_client_resolves_client_only_to_authenticate(
    remote: _Remote,
    document_server: OAuthServer,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    remote.headers = {"Cache-Control": "max-age=300"}
    http, token = await _document_token(remote, document_server, make_client, issue_code, exchange_code)
    remote.requests.clear()
    resolved: list[str] = []
    original = cimd.resolve_client

    async def counting(settings: ServerSettings, client_id: str) -> ClientRecord:
        resolved.append(client_id)
        return await original(settings, client_id)

    monkeypatch.setattr(cimd, "resolve_client", counting)

    response = await http.post("/oauth/revoke", data={"token": token, "client_id": _URL})

    assert response.status_code == 200
    assert resolved == [_URL]
    assert remote.requests == []
    assert await document_server.verify_access_token(token, resource=_RESOURCE) is None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_ignores_unreadable_cached_value_and_refetches(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore
) -> None:
    remote.headers = {"Cache-Control": "max-age=60"}
    await cache.set(cimd._cache_key(_URL), "not json", timedelta(seconds=60))

    record = await fetch_client_document(_URL, config, cache)

    assert record.client_id == _URL
    assert len(remote.requests) == 1


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_tries_next_vetted_address_after_connect_error(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    second = "93.184.216.35"
    remote.addresses["client.example.com"] = [_PUBLIC_IP, second]

    async def handle(request: httpx.Request) -> httpx.Response:
        if request.url.host == _PUBLIC_IP:
            raise httpx.ConnectError("unreachable", request=request)
        return await remote.handle(request)

    monkeypatch.setattr(cimd, "_make_transport", lambda: httpx.MockTransport(handle))

    record = await fetch_client_document(_URL, config, cache)

    assert record.client_id == _URL
    assert [request.url.host for request in remote.requests] == [second]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_refuses_when_every_vetted_address_is_unreachable(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    remote.addresses["client.example.com"] = [_PUBLIC_IP, "93.184.216.35"]
    attempts: list[str] = []

    async def handle(request: httpx.Request) -> httpx.Response:
        attempts.append(request.url.host)
        raise httpx.ConnectError("unreachable", request=request)

    monkeypatch.setattr(cimd, "_make_transport", lambda: httpx.MockTransport(handle))

    error = await _refusal(config, cache)

    assert error.code == ErrorCode.INVALID_CLIENT
    assert attempts == [_PUBLIC_IP, "93.184.216.35"]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_brackets_ipv6_literal_document_host(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore
) -> None:
    literal = "2606:4700:4700::1111"
    remote.addresses[literal] = [literal]
    url = f"https://[{literal}]/metadata.json"
    remote.serve(_document(client_id=url))

    await fetch_client_document(url, config, cache)

    (request,) = remote.requests
    assert request.headers["host"] == f"[{literal}]"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_keeps_port_with_bracketed_ipv6_literal_host(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore
) -> None:
    literal = "2606:4700:4700::1111"
    remote.addresses[literal] = [literal]
    url = f"https://[{literal}]:8443/metadata.json"
    remote.serve(_document(client_id=url))

    await fetch_client_document(url, config, cache)

    (request,) = remote.requests
    assert request.headers["host"] == f"[{literal}]:8443"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_stops_reading_at_size_limit_plus_one(
    cache: InMemoryEphemeralStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    served: list[int] = []

    class _Endless(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncGenerator[bytes]:
            for _ in range(1000):
                served.append(1)
                yield b"x" * 100

    def getaddrinfo(host: str, port: int) -> list[tuple[object, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (_PUBLIC_IP, port))]

    monkeypatch.setattr(cimd, "_lookup", getaddrinfo)
    monkeypatch.setattr(
        cimd,
        "_make_transport",
        lambda: httpx.MockTransport(lambda request: httpx.Response(200, stream=_Endless())),
    )

    error = await _refusal(ClientMetadataConfig(max_bytes=250), cache)

    assert error.code == ErrorCode.INVALID_CLIENT
    assert len(served) == 3


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_logs_url_without_query(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore, caplog: pytest.LogCaptureFixture
) -> None:
    remote.status = 404
    caplog.set_level(logging.WARNING, logger="fastapi_oauth_server.cimd")

    await _refusal(config, cache, f"{_URL}?token=attacker-chosen")

    assert _URL in caplog.text
    assert "attacker-chosen" not in caplog.text


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_logs_failed_fetch_once(
    remote: _Remote, cache: InMemoryEphemeralStore, caplog: pytest.LogCaptureFixture
) -> None:
    async def fetch(url: str, address: str) -> MetadataResponse:
        raise RuntimeError("boom")

    caplog.set_level(logging.WARNING, logger="fastapi_oauth_server.cimd")

    await _refusal(ClientMetadataConfig(fetch=fetch), cache)

    assert len(caplog.records) == 1
    assert "RuntimeError" in caplog.text


@pytest.mark.integration
@pytest.mark.asyncio
async def test_verify_access_token_rejects_http_client_id_while_documents_are_enabled(
    document_server: OAuthServer,
) -> None:
    grant = await document_server.settings.grant_store.upsert_grant(
        "u1", "http://client.example.com/metadata.json", _RESOURCE, ["read"], {}
    )
    now = int(utc_now().timestamp())
    access_token = encode_jwt(
        {
            "iss": document_server.settings.issuer,
            "sub": "u1",
            "aud": _RESOURCE,
            "client_id": grant.client_id,
            "scope": "read",
            "jti": "jti-1",
            "iat": now,
            "exp": now + 3600,
            "grant_id": grant.grant_id,
            "sub_type": "user",
        },
        document_server.settings.loaded_key,
    )

    claims = await document_server.verify_access_token(access_token, resource=_RESOURCE)

    assert claims is None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_verify_access_token_rejects_url_client_when_documents_disabled_and_not_stored(
    remote: _Remote,
    document_server: OAuthServer,
    server_kwargs: ServerKwargs,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    _, token = await _document_token(remote, document_server, make_client, issue_code, exchange_code)
    plain = OAuthServer(**(server_kwargs | {"grant_store": document_server.settings.grant_store}))
    remote.requests.clear()

    claims = await plain.verify_access_token(token, resource=_RESOURCE)

    assert claims is None
    assert remote.requests == []


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("document", "reason"),
    [
        pytest.param(
            _document(grant_types=["client_credentials"]), "grant_types has no supported value", id="grant-unsupported"
        ),
        pytest.param(_document(grant_types=[]), "grant_types has no supported value", id="grant-empty"),
        pytest.param(
            _document(grant_types=["refresh_token"]), "grant_types lacks authorization_code", id="grant-refresh-only"
        ),
        pytest.param(
            _document(grant_types=["refresh_token", "client_credentials"]),
            "grant_types lacks authorization_code",
            id="grant-refresh-and-unsupported",
        ),
        pytest.param(_document(grant_types="authorization_code"), "grant_types is not an array", id="grant-string"),
        pytest.param(
            _document(response_types=["token"]), "response_types has no supported value", id="response-unsupported"
        ),
        pytest.param(_document(response_types=[]), "response_types has no supported value", id="response-empty"),
        pytest.param(_document(response_types="code"), "response_types is not an array", id="response-string"),
        pytest.param(
            _document(token_endpoint_auth_methods_supported=["client_secret_basic"]),
            "token_endpoint_auth_methods_supported names a shared-secret method",
            id="methods-basic",
        ),
        pytest.param(
            _document(token_endpoint_auth_methods_supported=["none", "client_secret_post"]),
            "token_endpoint_auth_methods_supported names a shared-secret method",
            id="methods-none-and-post",
        ),
        pytest.param(
            _document(token_endpoint_auth_methods_supported=["client_secret_jwt"]),
            "token_endpoint_auth_methods_supported names a shared-secret method",
            id="methods-jwt-secret",
        ),
        pytest.param(
            _document(token_endpoint_auth_methods_supported=["private_key_jwt"]),
            "token_endpoint_auth_methods_supported lacks none",
            id="methods-lack-none",
        ),
        pytest.param(
            _document(token_endpoint_auth_methods_supported="none"),
            "token_endpoint_auth_methods_supported is not an array",
            id="methods-string",
        ),
        pytest.param(
            _document(token_endpoint_auth_method="private_key_jwt", token_endpoint_auth_methods_supported=["none"]),
            "token_endpoint_auth_method is not in token_endpoint_auth_methods_supported",
            id="method-not-in-list",
        ),
        pytest.param(
            _document(
                token_endpoint_auth_method="private_key_jwt",
                token_endpoint_auth_methods_supported=["none", "private_key_jwt"],
            ),
            "auth method is not none",
            id="method-private-key-jwt",
        ),
    ],
)
async def test_fetch_client_document_refuses_unsupported_grant_or_response_types(
    remote: _Remote,
    config: ClientMetadataConfig,
    cache: InMemoryEphemeralStore,
    caplog: pytest.LogCaptureFixture,
    document: dict[str, object],
    reason: str,
) -> None:
    remote.serve(document)
    remote.headers = {"Cache-Control": "max-age=300"}
    caplog.set_level(logging.WARNING, logger="fastapi_oauth_server.cimd")

    error = await _refusal(config, cache)

    assert error.code == ErrorCode.INVALID_CLIENT
    assert await cache.get(cimd._cache_key(_URL)) is None
    assert any(reason in r.getMessage() for r in caplog.records)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_keeps_only_supported_grant_types(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore
) -> None:
    remote.serve(
        _document(grant_types=["authorization_code", "client_credentials", 5], response_types=["code", "token"])
    )

    record = await fetch_client_document(_URL, config, cache)

    assert record.grant_types == [GrantType.AUTHORIZATION_CODE]


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "document",
    [
        pytest.param(_document(token_endpoint_auth_methods_supported=["none"]), id="methods-none-method-absent"),
        pytest.param(
            _document(
                token_endpoint_auth_method="none", token_endpoint_auth_methods_supported=["none", "private_key_jwt"]
            ),
            id="method-none-in-list",
        ),
    ],
)
async def test_fetch_client_document_accepts_public_auth_method_declarations(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore, document: dict[str, object]
) -> None:
    remote.serve(document)

    record = await fetch_client_document(_URL, config, cache)

    assert record.token_endpoint_auth_method == AuthMethod.NONE


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_defaults_grant_types_when_absent(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore
) -> None:
    record = await fetch_client_document(_URL, config, cache)

    assert record.grant_types == [GrantType.AUTHORIZATION_CODE, GrantType.REFRESH_TOKEN]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_exchange_code_for_document_client_without_refresh_grant_omits_refresh_token(
    remote: _Remote,
    document_server: OAuthServer,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    remote.serve(_document(grant_types=["authorization_code"], redirect_uris=[_DOC_REDIRECT]))
    app = FastAPI()
    app.include_router(document_server.router)
    http = make_client(app)
    code, verifier = await issue_code(http, _URL, redirect_uri=_DOC_REDIRECT)

    response = await exchange_code(http, code, verifier, _URL, redirect_uri=_DOC_REDIRECT)

    assert response.status_code == 200, response.text
    assert "refresh_token" not in response.json()


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_refuses_cached_document_with_unsupported_grant_types(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore, caplog: pytest.LogCaptureFixture
) -> None:
    bad = _document(grant_types=["client_credentials"])
    remote.serve(bad)
    seeded = CachedClientMetadata(document=bad, expires_at=utc_now() + timedelta(seconds=60))
    await cache.set(cimd._cache_key(_URL), serialize_record(seeded), timedelta(seconds=60))
    caplog.set_level(logging.WARNING, logger="fastapi_oauth_server.cimd")

    error = await _refusal(config, cache)

    assert error.code == ErrorCode.INVALID_CLIENT
    assert any("no longer valid" in r.getMessage() for r in caplog.records)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_bounds_hung_lookups_to_dedicated_pool(
    cache: InMemoryEphemeralStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    release = threading.Event()
    guard = threading.Lock()
    active = 0
    peak = 0
    thread_names: list[str] = []

    def hung(host: str, port: int) -> list[tuple[object, ...]]:
        nonlocal active, peak
        with guard:
            active += 1
            peak = max(peak, active)
            thread_names.append(threading.current_thread().name)
        try:
            release.wait(timeout=30)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (_PUBLIC_IP, port))]
        finally:
            with guard:
                active -= 1

    monkeypatch.setattr(cimd, "_lookup", hung)
    config = ClientMetadataConfig(timeout=timedelta(milliseconds=100))

    try:
        for _ in range(2):
            errors = await asyncio.gather(*(_refusal(config, cache) for _ in range(10)))
            assert all(error.code == ErrorCode.INVALID_CLIENT for error in errors)
    finally:
        release.set()

    assert peak <= 8
    assert thread_names
    assert all(name.startswith("cimd-dns") for name in thread_names)


def _serve_each_path(monkeypatch: pytest.MonkeyPatch, remote: _Remote, delay: float = 0.0) -> dict[str, int]:
    """Serve a valid document per request path; return the live and peak concurrent request counts."""
    counts = {"active": 0, "peak": 0}

    async def handle(request: httpx.Request) -> httpx.Response:
        remote.requests.append(request)
        counts["active"] += 1
        counts["peak"] = max(counts["peak"], counts["active"])
        try:
            if delay:
                await asyncio.sleep(delay)
            url = f"https://client.example.com{request.url.path}"
            return httpx.Response(remote.status, content=json.dumps(_document(client_id=url)).encode())
        finally:
            counts["active"] -= 1

    monkeypatch.setattr(cimd, "_make_transport", lambda: httpx.MockTransport(handle))
    return counts


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_caps_concurrent_fetches_at_eight(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    counts = _serve_each_path(monkeypatch, remote, delay=0.05)
    urls = [f"https://client.example.com/c{i}.json" for i in range(12)]

    records = await asyncio.gather(*(fetch_client_document(url, config, cache) for url in urls))

    assert [record.client_id for record in records] == urls
    assert len(remote.requests) == 12
    assert counts["peak"] <= 8


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_shares_one_fetch_between_concurrent_callers(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore
) -> None:
    remote.delay = 0.05

    records = await asyncio.gather(*(fetch_client_document(_URL, config, cache) for _ in range(10)))

    assert len(remote.requests) == 1
    assert len({id(record) for record in records}) == 10
    assert all(record.client_id == _URL for record in records)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_validates_shared_document_once(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    builds: list[str] = []
    original = cimd._build_record

    def counting(url: str, document: dict[str, object]) -> ClientRecord:
        builds.append(url)
        return original(url, document)

    monkeypatch.setattr(cimd, "_build_record", counting)
    remote.delay = 0.05

    records = await asyncio.gather(*(fetch_client_document(_URL, config, cache) for _ in range(3)))

    assert len(builds) == 1
    assert len({id(record) for record in records}) == 3
    assert records[0] == records[1] == records[2]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_shares_one_refusal_between_concurrent_callers(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore, caplog: pytest.LogCaptureFixture
) -> None:
    remote.status = 404
    remote.delay = 0.05
    caplog.set_level(logging.WARNING, logger="fastapi_oauth_server.cimd")

    errors = await asyncio.gather(*(_refusal(config, cache) for _ in range(10)))

    assert len(remote.requests) == 1
    assert all(error.code == ErrorCode.INVALID_CLIENT for error in errors)
    assert len([r for r in caplog.records if "refused" in r.getMessage()]) == 1

    await _refusal(config, cache)

    assert len(remote.requests) == 2


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_keeps_shared_fetch_when_first_caller_is_cancelled(
    remote: _Remote, config: ClientMetadataConfig, cache: InMemoryEphemeralStore
) -> None:
    remote.delay = 0.1
    first = asyncio.create_task(fetch_client_document(_URL, config, cache))
    await asyncio.sleep(0.02)
    second = asyncio.create_task(fetch_client_document(_URL, config, cache))
    await asyncio.sleep(0.02)

    first.cancel()
    record = await second

    assert record.client_id == _URL
    assert len(remote.requests) == 1
    with pytest.raises(asyncio.CancelledError):
        await first


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_returns_document_uncached_when_cache_is_full(
    remote: _Remote,
    config: ClientMetadataConfig,
    cache: InMemoryEphemeralStore,
    frozen_clock: list[datetime],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _serve_each_path(monkeypatch, remote)
    monkeypatch.setattr(cimd, "_MAX_CACHED_DOCUMENTS", 2)
    caplog.set_level(logging.WARNING, logger="fastapi_oauth_server.cimd")
    url1, url2, url3 = (f"https://client.example.com/c{i}.json" for i in (1, 2, 3))

    await fetch_client_document(url1, config, cache)
    await fetch_client_document(url2, config, cache)
    record = await fetch_client_document(url3, config, cache)
    await fetch_client_document(url3, config, cache)

    assert record.client_id == url3
    assert await cache.get(cimd._cache_key(url3)) is None
    assert await cache.get(cimd._cache_key(url1)) is not None
    assert await cache.get(cimd._cache_key(url2)) is not None
    assert len(remote.requests) == 4
    assert len([r for r in caplog.records if "cache is full" in r.getMessage()]) == 1
    assert "c3.json" not in caplog.text

    stale = CachedClientMetadata(document={"client_id": url1}, expires_at=utc_now() + timedelta(seconds=60))
    await cache.set(cimd._cache_key(url1), serialize_record(stale), timedelta(seconds=60))
    await fetch_client_document(url1, config, cache)
    await fetch_client_document(url1, config, cache)
    assert len(remote.requests) == 5

    frozen_clock[0] = frozen_clock[0] + timedelta(seconds=301)
    await fetch_client_document(url3, config, cache)
    await fetch_client_document(url3, config, cache)

    assert await cache.get(cimd._cache_key(url3)) is not None
    assert len(remote.requests) == 6


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_refuses_within_timeout_when_every_slot_is_held(
    remote: _Remote, cache: InMemoryEphemeralStore, caplog: pytest.LogCaptureFixture
) -> None:
    release = asyncio.Event()
    entered: list[str] = []

    async def fetch(url: str, address: str) -> MetadataResponse:
        if "hold" in url:
            entered.append(url)
            await release.wait()
        return MetadataResponse(200, json.dumps(_document(client_id=url)).encode())

    caplog.set_level(logging.WARNING, logger="fastapi_oauth_server.cimd")
    holders = [
        asyncio.create_task(
            fetch_client_document(f"https://client.example.com/hold{i}.json", ClientMetadataConfig(fetch=fetch), cache)
        )
        for i in range(8)
    ]
    try:
        while len(entered) < 8:
            await asyncio.sleep(0.01)

        started = asyncio.get_running_loop().time()
        with pytest.raises(OAuthError) as raised:
            await fetch_client_document(
                "https://client.example.com/ninth.json",
                ClientMetadataConfig(timeout=timedelta(milliseconds=100), fetch=fetch),
                cache,
            )
        elapsed = asyncio.get_running_loop().time() - started
    finally:
        release.set()
        await asyncio.gather(*holders)

    assert raised.value.code == ErrorCode.INVALID_CLIENT
    assert elapsed < 2.0
    assert any("fetch timed out" in r.getMessage() for r in caplog.records)


@pytest.mark.integration
def test_fetch_client_document_releases_loop_after_contended_fetches_close(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        cimd,
        "_lookup",
        lambda host, port: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (_PUBLIC_IP, port))],
    )
    peak = 0

    async def scenario() -> tuple[weakref.ref[asyncio.AbstractEventLoop], weakref.ref[InMemoryEphemeralStore]]:
        nonlocal peak
        running = 0

        async def fetch(url: str, address: str) -> MetadataResponse:
            nonlocal peak, running
            running += 1
            peak = max(peak, running)
            await asyncio.sleep(0.05)
            running -= 1
            return MetadataResponse(200, json.dumps(_document(client_id=url)).encode())

        store = InMemoryEphemeralStore()
        config = ClientMetadataConfig(fetch=fetch)
        urls = [f"https://client.example.com/c{i}.json" for i in range(9)]
        await asyncio.gather(*(fetch_client_document(url, config, store) for url in urls))
        return weakref.ref(asyncio.get_running_loop()), weakref.ref(store)

    loop_ref, store_ref = asyncio.run(scenario())
    gc.collect()

    assert peak == 8
    assert loop_ref() is None
    assert store_ref() is None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_keeps_cap_when_one_held_slot_frees(
    remote: _Remote, cache: InMemoryEphemeralStore
) -> None:
    gates = {i: asyncio.Event() for i in range(10)}
    running = 0
    peak = 0
    entered: list[int] = []

    async def fetch(url: str, address: str) -> MetadataResponse:
        nonlocal running, peak
        index = int(url.rsplit("/h", 1)[1].removesuffix(".json"))
        running += 1
        peak = max(peak, running)
        entered.append(index)
        try:
            await gates[index].wait()
        finally:
            running -= 1
        return MetadataResponse(200, json.dumps(_document(client_id=url)).encode())

    config = ClientMetadataConfig(fetch=fetch)
    tasks = [
        asyncio.create_task(fetch_client_document(f"https://client.example.com/h{i}.json", config, cache))
        for i in range(8)
    ]
    try:
        while len(entered) < 8:
            await asyncio.sleep(0.01)
        gates[0].set()
        await tasks[0]
        tasks += [
            asyncio.create_task(fetch_client_document(f"https://client.example.com/h{i}.json", config, cache))
            for i in (8, 9)
        ]
        while len(entered) < 9:
            await asyncio.sleep(0.01)
        await asyncio.sleep(0.05)
        assert peak <= 8
        assert running == 8
    finally:
        for gate in gates.values():
            gate.set()
        await asyncio.gather(*tasks)

    assert peak <= 8


@dataclass
class _CountingFetcher:
    """Eq dataclass, so instances are unhashable; counts calls."""

    calls: int = 0

    async def __call__(self, url: str, address: str) -> MetadataResponse:
        self.calls += 1
        await asyncio.sleep(0.05)
        return MetadataResponse(200, json.dumps(_document(client_id=url)).encode())


class _UnhashableStore(InMemoryEphemeralStore):
    """Identity equality with no `__hash__`, so instances are unhashable."""

    def __eq__(self, other: object) -> bool:
        return self is other


@pytest.mark.unit
@pytest.mark.asyncio
@pytest.mark.parametrize("unhashable", ["fetcher", "store"])
async def test_fetch_client_document_accepts_unhashable_fetcher_and_store(unhashable: str, remote: _Remote) -> None:
    with pytest.raises(TypeError):
        hash(_UnhashableStore())
    fetcher = _CountingFetcher()
    store: InMemoryEphemeralStore = _UnhashableStore() if unhashable == "store" else InMemoryEphemeralStore()
    config = ClientMetadataConfig(fetch=fetcher)

    records = await asyncio.gather(*(fetch_client_document(_URL, config, store) for _ in range(3)))
    cached_record = await fetch_client_document(_URL, config, store)

    assert [r.client_id for r in (*records, cached_record)] == [_URL] * 4
    assert fetcher.calls == 1
    assert await store.get(cimd._cache_key(_URL)) is not None


class _FailingSetStore(InMemoryEphemeralStore):
    def __init__(self) -> None:
        super().__init__()
        self.fail_set = True

    async def set(self, key: str, value: str, ttl: timedelta) -> None:
        if self.fail_set:
            raise RuntimeError("store write failed")
        await super().set(key, value, ttl)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_fetch_client_document_releases_cache_slot_when_store_write_fails(
    remote: _Remote, config: ClientMetadataConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    _serve_each_path(monkeypatch, remote, delay=0.05)
    monkeypatch.setattr(cimd, "_MAX_CACHED_DOCUMENTS", 1)
    store = _FailingSetStore()
    url_a = "https://client.example.com/a.json"
    url_b = "https://client.example.com/b.json"

    results = await asyncio.gather(
        *(fetch_client_document(url_a, config, store) for _ in range(3)), return_exceptions=True
    )

    assert isinstance(results[0], RuntimeError)
    assert results[1] is results[0]
    assert results[2] is results[0]
    assert len(remote.requests) == 1

    store.fail_set = False
    await fetch_client_document(url_b, config, store)

    assert await store.get(cimd._cache_key(url_b)) is not None


class _OneFailingWriteStore(InMemoryEphemeralStore):
    """Fail the write whose call index equals `fail_call`, once the other write has landed."""

    def __init__(self, fail_call: int) -> None:
        super().__init__()
        self.fail_call = fail_call
        self.calls = 0
        self.written = asyncio.Event()

    async def set(self, key: str, value: str, ttl: timedelta) -> None:
        index = self.calls
        self.calls += 1
        if index == self.fail_call:
            await self.written.wait()
            raise RuntimeError("store write failed")
        await super().set(key, value, ttl)
        self.written.set()


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("fail_call", [1, 0], ids=["fails_after_other_write", "fails_while_other_write_lands"])
async def test_fetch_client_document_keeps_cache_slot_when_write_fails_beside_live_entry(
    fail_call: int, remote: _Remote, config: ClientMetadataConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    _serve_each_path(monkeypatch, remote, delay=0.05)
    monkeypatch.setattr(cimd, "_MAX_CACHED_DOCUMENTS", 1)
    store = _OneFailingWriteStore(fail_call)
    other_config = ClientMetadataConfig()
    url_a = "https://client.example.com/a.json"
    url_b = "https://client.example.com/b.json"

    async with asyncio.timeout(5):
        results = await asyncio.gather(
            fetch_client_document(url_a, config, store),
            fetch_client_document(url_a, other_config, store),
            return_exceptions=True,
        )
    await fetch_client_document(url_b, config, store)

    failures = [result for result in results if isinstance(result, RuntimeError)]
    records = [result for result in results if isinstance(result, ClientRecord)]
    assert len(failures) == 1
    assert [record.client_id for record in records] == [url_a]
    assert await store.get(cimd._cache_key(url_a)) is not None
    assert await store.get(cimd._cache_key(url_b)) is None
    assert len(remote.requests) == 3


@pytest.mark.unit
def test_lookup_resolves_literal_ip_to_stream_addresses() -> None:
    infos = cimd._lookup(_PUBLIC_IP, 8443)

    assert infos
    for info in infos:
        assert info[0] == socket.AF_INET
        assert info[1] == socket.SOCK_STREAM
        assert info[4] == (_PUBLIC_IP, 8443)


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "document",
    [
        pytest.param(_document(), id="grant-types-omitted"),
        pytest.param(_document(grant_types=["authorization_code", "client_credentials"]), id="grant-types-listed"),
    ],
)
async def test_client_credentials_refuses_document_client_with_unauthorized_client(
    document: dict[str, object],
    remote: _Remote,
    document_server: OAuthServer,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> None:
    remote.serve(document)
    app = FastAPI()
    app.include_router(document_server.router)
    http = make_client(app)

    response = await http.post("/oauth/token", data={"grant_type": "client_credentials", "client_id": _URL})

    assert response.status_code == 400
    assert response.json() == {
        "error": "unauthorized_client",
        "error_description": ERROR_DESCRIPTIONS[ErrorCode.UNAUTHORIZED_CLIENT],
    }
    assert "access_token" not in response.json()
    grant_store = document_server.settings.grant_store
    assert await grant_store.find_grant(None, _URL, _RESOURCE) is None


class _Approval:
    """An `approve_registration` hook that records what it saw and answers with a switchable verdict."""

    def __init__(self) -> None:
        self.verdict: bool | ClientRecord | OAuthError = True
        self.seen: list[ClientRecord] = []
        self.names: list[str | None] = []
        self.mutate_name: str | None = None
        self.update: dict[str, object] | None = None

    async def __call__(self, record: ClientRecord) -> ClientRecord | bool:
        self.seen.append(record)
        self.names.append(record.client_name)
        if self.mutate_name is not None:
            record.client_name = self.mutate_name
            self.mutate_name = None
        if self.update is not None:
            return record.model_copy(update=self.update)
        if isinstance(self.verdict, OAuthError):
            raise self.verdict
        return self.verdict


@pytest.fixture(name="approval")
def approval_fixture() -> _Approval:
    return _Approval()


@pytest.fixture(name="approved_client")
def approved_client_fixture(
    approval: _Approval,
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
) -> httpx2.AsyncClient:
    app = make_app(
        client_metadata=ClientMetadataConfig(),
        approve_registration=approval,
        scopes={"read": "Read", "write": "Write"},
    )
    return make_client(app)


def _hook_settings(settings_factory: Callable[..., ServerSettings], approval: _Approval) -> ServerSettings:
    return settings_factory(client_metadata=ClientMetadataConfig(), approve_registration=approval)


_REFUSALS = [
    pytest.param(False, id="false"),
    pytest.param(
        OAuthError(ErrorCode.INVALID_CLIENT_METADATA, 403, {"X-Hook-Header": "leak", "Retry-After": "9"}),
        id="invalid_client_metadata_with_status_and_headers",
    ),
    pytest.param(OAuthError(ErrorCode.INVALID_REDIRECT_URI), id="invalid_redirect_uri"),
]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_resolve_client_returns_document_record_when_hook_accepts(
    remote: _Remote, settings_factory: Callable[..., ServerSettings], approval: _Approval
) -> None:
    client = await resolve_client(_hook_settings(settings_factory, approval), _URL)

    assert client.client_id == _URL
    assert client.client_name == "Example client"
    assert [seen.client_id for seen in approval.seen] == [_URL]
    assert approval.seen[0].claimed is True


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("verdict", _REFUSALS)
async def test_resolve_client_refuses_document_as_plain_invalid_client_when_hook_refuses(
    remote: _Remote,
    settings_factory: Callable[..., ServerSettings],
    approval: _Approval,
    verdict: bool | OAuthError,
) -> None:
    approval.verdict = verdict

    with pytest.raises(OAuthError) as raised:
        await resolve_client(_hook_settings(settings_factory, approval), _URL)

    assert len(approval.seen) == 1
    assert raised.value.code == ErrorCode.INVALID_CLIENT
    assert raised.value.status_code == 400
    assert not raised.value.headers


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("verdict", _REFUSALS)
async def test_oauth_endpoints_refuse_document_client_when_hook_refuses(
    remote: _Remote,
    approved_client: httpx2.AsyncClient,
    approval: _Approval,
    verdict: bool | OAuthError,
) -> None:
    approval.verdict = verdict

    authorize = await approved_client.get("/oauth/authorize", params=_authorize_query())
    token = await approved_client.post(
        "/oauth/token",
        data={"grant_type": "authorization_code", "code": "c", "code_verifier": "v" * 43, "client_id": _URL},
    )
    revoke = await approved_client.post("/oauth/revoke", data={"token": "t", "client_id": _URL})

    _assert_page_without_redirect(authorize)
    for response in (token, revoke):
        assert response.status_code == 401
        assert response.json()["error"] == "invalid_client"
        assert "x-hook-header" not in response.headers
        assert "retry-after" not in response.headers


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("verdict", _REFUSALS)
async def test_consent_steps_treat_request_as_unknown_when_hook_later_refuses(
    remote: _Remote,
    approved_client: httpx2.AsyncClient,
    approval: _Approval,
    verdict: bool | OAuthError,
) -> None:
    started = await approved_client.get("/oauth/authorize", params=_authorize_query())
    request_id = parse_qs(urlsplit(started.headers["location"]).query)["request_id"][0]
    approval.verdict = verdict

    details = await approved_client.get(f"/oauth/authorize/requests/{request_id}")
    decision = await approved_client.post(
        "/oauth/authorize/decision", json={"request_id": request_id, "approved": True}
    )

    assert started.status_code == 302
    for response in (details, decision):
        assert response.status_code == 404
        assert response.json()["error"] == "invalid_request"
        assert "x-hook-header" not in response.headers


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_runs_hook_on_every_cache_hit_and_never_caches_verdict(
    remote: _Remote, approved_client: httpx2.AsyncClient, approval: _Approval
) -> None:
    remote.headers = {"Cache-Control": "max-age=300"}

    first = await approved_client.get("/oauth/authorize", params=_authorize_query())
    second = await approved_client.get("/oauth/authorize", params=_authorize_query())
    approval.verdict = False
    third = await approved_client.get("/oauth/authorize", params=_authorize_query())

    assert first.status_code == 302
    assert second.status_code == 302
    assert len(remote.requests) == 1
    assert len(approval.seen) == 3
    _assert_page_without_redirect(third)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_hook_amended_record_reaches_consent_details_and_caps_scopes(
    remote: _Remote, approved_client: httpx2.AsyncClient, approval: _Approval
) -> None:
    approval.update = {"client_name": "Renamed", "scope": "read"}

    started = await approved_client.get("/oauth/authorize", params=_authorize_query(scope="read"))
    request_id = parse_qs(urlsplit(started.headers["location"]).query)["request_id"][0]
    details = await approved_client.get(f"/oauth/authorize/requests/{request_id}")
    capped = await approved_client.get("/oauth/authorize", params=_authorize_query(scope="write"))

    assert details.json()["client_name"] == "Renamed"
    assert capped.status_code == 302
    assert parse_qs(urlsplit(capped.headers["location"]).query)["error"] == ["invalid_scope"]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_resolve_client_keeps_hook_in_place_mutation_out_of_the_cache(
    remote: _Remote, settings_factory: Callable[..., ServerSettings], approval: _Approval
) -> None:
    remote.headers = {"Cache-Control": "max-age=300"}
    approval.mutate_name = "Mutated"
    settings = _hook_settings(settings_factory, approval)

    first = await resolve_client(settings, _URL)
    second = await resolve_client(settings, _URL)

    assert len(remote.requests) == 1
    assert first.client_name == "Mutated"
    assert approval.names == ["Example client", "Example client"]
    assert second.client_name == "Example client"


def _protected_changes() -> list[object]:
    return [
        pytest.param({"client_id": "https://other.example.com/m.json"}, "client_id", id="client_id"),
        pytest.param({"redirect_uris": ["https://evil.example.com/cb"]}, "redirect_uris", id="redirect_uris"),
        pytest.param(
            {"grant_types": [GrantType.AUTHORIZATION_CODE, GrantType.CLIENT_CREDENTIALS]},
            "grant_types",
            id="grant_types",
        ),
        pytest.param({"claimed": False}, "claimed", id="claimed"),
        pytest.param({"disabled": True}, "disabled", id="disabled"),
        pytest.param(
            {"token_endpoint_auth_method": AuthMethod.CLIENT_SECRET_POST},
            "token_endpoint_auth_method",
            id="token_endpoint_auth_method",
        ),
    ]


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(("changes", "field"), _protected_changes())
async def test_resolve_client_fails_with_server_error_when_hook_changes_protected_field(
    remote: _Remote,
    settings_factory: Callable[..., ServerSettings],
    approval: _Approval,
    caplog: pytest.LogCaptureFixture,
    changes: dict[str, object],
    field: str,
) -> None:
    caplog.set_level(logging.ERROR, logger="fastapi_oauth_server.client_approval")
    approval.update = changes

    with pytest.raises(OAuthError) as raised:
        await resolve_client(_hook_settings(settings_factory, approval), _URL)

    assert raised.value.code == ErrorCode.SERVER_ERROR
    assert raised.value.status_code == 500
    assert field in caplog.text


@pytest.mark.integration
@pytest.mark.asyncio
async def test_resolve_client_logs_sanitized_url_when_hook_returns_server_error(
    remote: _Remote,
    settings_factory: Callable[..., ServerSettings],
    approval: _Approval,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.ERROR, logger="fastapi_oauth_server.cimd")
    approval.update = {"claimed": False}

    with pytest.raises(OAuthError) as raised:
        await resolve_client(_hook_settings(settings_factory, approval), _URL)

    assert raised.value.code == ErrorCode.SERVER_ERROR
    assert any(_URL in r.getMessage() for r in caplog.records if r.name == "fastapi_oauth_server.cimd")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_authorize_returns_server_error_page_when_hook_changes_protected_field(
    remote: _Remote, approved_client: httpx2.AsyncClient, approval: _Approval
) -> None:
    approval.update = {"token_endpoint_auth_method": AuthMethod.CLIENT_SECRET_POST}

    response = await approved_client.get("/oauth/authorize", params=_authorize_query())

    assert response.status_code == 500
    assert "location" not in response.headers


@pytest.mark.integration
@pytest.mark.asyncio
async def test_resolve_client_fails_with_server_error_when_hook_returns_invalid_scope(
    remote: _Remote, settings_factory: Callable[..., ServerSettings], approval: _Approval
) -> None:
    approval.update = {"scope": "admin"}
    settings = settings_factory(
        client_metadata=ClientMetadataConfig(),
        approve_registration=approval,
        scopes={"read": "Read"},
    )

    with pytest.raises(OAuthError) as raised:
        await resolve_client(settings, _URL)

    assert raised.value.code == ErrorCode.SERVER_ERROR
    assert raised.value.status_code == 500


@pytest.mark.integration
@pytest.mark.asyncio
async def test_resolve_client_does_not_run_hook_for_stored_client(
    settings_factory: Callable[..., ServerSettings], approval: _Approval
) -> None:
    store = InMemoryClientStore()
    store.add(_stored_client(claimed=True))
    approval.verdict = False

    client = await resolve_client(settings_factory(client_store=store, approve_registration=approval), "dyn-1")

    assert client.client_id == "dyn-1"
    assert approval.seen == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_verify_access_token_accepts_token_issued_before_hook_refuses(
    remote: _Remote,
    approval: _Approval,
    server_kwargs: ServerKwargs,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    server = OAuthServer(
        **(server_kwargs | {"client_metadata": ClientMetadataConfig(), "approve_registration": approval})
    )
    _, token = await _document_token(remote, server, make_client, issue_code, exchange_code)
    approval.verdict = False

    claims = await server.verify_access_token(token, resource=_RESOURCE)

    assert claims is not None
    assert claims["client_id"] == _URL
