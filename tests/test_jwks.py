"""Tests for JwksVerifier and the JWK Set helpers in crypto it relies on."""

import asyncio
import base64
import hmac
import json
import logging
import subprocess
import sys
from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta
from pathlib import Path

import httpx
import httpx2
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fastapi import FastAPI

from fastapi_oauth_server import ClientRecord, InMemoryClientStore, JwksVerifier, OAuthError, OAuthServer
from fastapi_oauth_server import jwks as jwks_module
from fastapi_oauth_server.config import jwks_url_for
from fastapi_oauth_server.constants import ErrorCode
from fastapi_oauth_server.crypto import (
    JwkSetError,
    LoadedKey,
    build_jwks,
    decode_jwt,
    encode_jwt,
    load_jwks,
    load_signing_key,
    unverified_kid,
)
from tests.conftest import REDIRECT_URI, ServerKwargs

ROOT = Path(__file__).resolve().parent.parent
ISSUER = "https://auth.example.com"
RESOURCE = "https://api.example.com/mcp"
JWKS_URL = f"{ISSUER}/oauth/jwks.json"


@pytest.fixture(name="frozen_clock")
def frozen_clock_fixture(frozen_clock: list[datetime], monkeypatch: pytest.MonkeyPatch) -> list[datetime]:
    """Drive the key set lifetime and cooldown clock from the same instant the claim clock reads."""
    start = frozen_clock[0]
    monkeypatch.setattr(jwks_module, "_monotonic", lambda: (frozen_clock[0] - start).total_seconds())
    return frozen_clock


@pytest.fixture(name="rsa_key", scope="module")
def rsa_key_fixture() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(name="other_rsa_key", scope="module")
def other_rsa_key_fixture() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(name="signing")
def signing_fixture(rsa_key: rsa.RSAPrivateKey) -> LoadedKey:
    return load_signing_key(rsa_key)


class _Remote:
    """A stand-in JWKS endpoint that records every request and can hold the response open."""

    def __init__(self, body: dict[str, object]) -> None:
        self.requests: list[httpx.Request] = []
        self.respond: Callable[[httpx.Request], httpx.Response] = lambda _request: httpx.Response(200, json=body)
        self.gate = asyncio.Event()
        self.gate.set()

    async def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        await self.gate.wait()
        return self.respond(request)


@pytest.fixture(name="remote")
def remote_fixture(signing: LoadedKey, monkeypatch: pytest.MonkeyPatch) -> _Remote:
    remote = _Remote(build_jwks(signing))
    monkeypatch.setattr(jwks_module, "_make_transport", lambda: httpx.MockTransport(remote.handle))
    return remote


@pytest.fixture(name="verifier")
def verifier_fixture() -> JwksVerifier:
    return JwksVerifier(issuer=ISSUER, resource=RESOURCE)


def _claims(now: datetime, overrides: dict[str, object] | None = None, drop: tuple[str, ...] = ()) -> dict[str, object]:
    issued_at = int(now.timestamp())
    claims: dict[str, object] = {
        "iss": ISSUER,
        "sub": "u1",
        "aud": RESOURCE,
        "client_id": "c1",
        "scope": "read",
        "jti": "j1",
        "iat": issued_at,
        "exp": issued_at + 3600,
        "grant_id": "g1",
        "sub_type": "user",
    }
    claims.update(overrides or {})
    for name in drop:
        del claims[name]
    return claims


def _segment(value: dict[str, object]) -> str:
    return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()


def _forge(header: dict[str, object], claims: dict[str, object], signature: bytes = b"sig") -> str:
    encoded_signature = base64.urlsafe_b64encode(signature).rstrip(b"=").decode()
    return f"{_segment(header)}.{_segment(claims)}.{encoded_signature}"


def _sign_rs256(header: dict[str, object], claims: dict[str, object], signing: LoadedKey) -> str:
    """Build a token with a valid RS256 signature over an arbitrary header."""
    signing_input = f"{_segment(header)}.{_segment(claims)}"
    assert signing.private_key is not None
    signature = signing.private_key.sign(signing_input.encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
    return f"{signing_input}.{base64.urlsafe_b64encode(signature).rstrip(b'=').decode()}"


async def _until(predicate: Callable[[], bool]) -> None:
    for _ in range(200):
        if predicate():
            return
        await asyncio.sleep(0)
    raise AssertionError("condition not reached")


async def _fetch_failure(verifier: JwksVerifier, token: str) -> OAuthError:
    with pytest.raises(OAuthError) as exc_info:
        await verifier.verify(token)
    return exc_info.value


# --- provenance end to end ---


class _RecordingTransport(httpx.AsyncBaseTransport):
    def __init__(self, inner: httpx.AsyncBaseTransport) -> None:
        self.inner = inner
        self.requests: list[httpx.Request] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return await self.inner.handle_async_request(request)


@pytest.fixture(name="served")
def served_fixture(
    server_kwargs: ServerKwargs, rsa_key: rsa.RSAPrivateKey, monkeypatch: pytest.MonkeyPatch
) -> tuple[OAuthServer, FastAPI, _RecordingTransport]:
    clients = InMemoryClientStore()
    clients.add(ClientRecord(client_id="c1", redirect_uris=[REDIRECT_URI]))
    server = OAuthServer(**(server_kwargs | {"signing_key": rsa_key, "client_store": clients}))
    app = FastAPI()
    app.include_router(server.router)
    transport = _RecordingTransport(httpx.ASGITransport(app=app))
    monkeypatch.setattr(jwks_module, "_make_transport", lambda: transport)
    return server, app, transport


async def _mint(
    http: httpx2.AsyncClient,
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> str:
    code, verifier = await issue_code(http, "c1")
    response = await exchange_code(http, code, verifier, "c1")
    assert response.status_code == 200, response.text
    return str(response.json()["access_token"])


@pytest.mark.integration
@pytest.mark.asyncio
async def test_verify_returns_server_claims_for_token_from_real_server_over_asgi(
    served: tuple[OAuthServer, FastAPI, _RecordingTransport],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
    verifier: JwksVerifier,
) -> None:
    server, app, transport = served
    token = await _mint(make_client(app), issue_code, exchange_code)

    claims = await verifier.verify(token)

    assert claims is not None
    assert claims == await server.verify_access_token(token, resource=RESOURCE)
    assert [(request.method, str(request.url)) for request in transport.requests] == [("GET", JWKS_URL)]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_verify_keeps_accepting_revoked_token_until_it_expires(
    served: tuple[OAuthServer, FastAPI, _RecordingTransport],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
    verifier: JwksVerifier,
) -> None:
    server, app, _transport = served
    http = make_client(app)
    token = await _mint(http, issue_code, exchange_code)

    revoked = await http.post("/oauth/revoke", data={"token": token, "client_id": "c1"})

    assert revoked.status_code == 200
    assert await server.verify_access_token(token, resource=RESOURCE) is None
    assert await verifier.verify(token) is not None


def test_jwks_url_for_issuer_equals_the_server_published_jwks_url(
    server_kwargs: ServerKwargs, rsa_key: rsa.RSAPrivateKey
) -> None:
    server = OAuthServer(**(server_kwargs | {"signing_key": rsa_key}))

    assert jwks_url_for(ISSUER) == server.settings.jwks_url == JWKS_URL


# --- signature ---


@pytest.mark.unit
@pytest.mark.asyncio
async def test_verify_accepts_valid_token_and_returns_extra_claims(
    remote: _Remote, verifier: JwksVerifier, signing: LoadedKey, frozen_clock: list[datetime]
) -> None:
    claims = _claims(frozen_clock[0], {"tenant": "t1"})

    result = await verifier.verify(encode_jwt(claims, signing))

    assert result == claims
    assert len(remote.requests) == 1


@pytest.mark.unit
@pytest.mark.asyncio
@pytest.mark.parametrize("case", ["other-key", "alg-none", "hs256", "typ-jwt"])
async def test_verify_returns_none_for_token_failing_signature_or_header_checks(
    case: str,
    remote: _Remote,
    verifier: JwksVerifier,
    signing: LoadedKey,
    other_rsa_key: rsa.RSAPrivateKey,
    frozen_clock: list[datetime],
) -> None:
    claims = _claims(frozen_clock[0])
    header: dict[str, object] = {"alg": "RS256", "typ": "at+jwt", "kid": signing.kid}
    tokens = {
        "other-key": encode_jwt(
            claims, LoadedKey("RS256", None, other_rsa_key, other_rsa_key.public_key(), signing.kid)
        ),
        "alg-none": _forge(header | {"alg": "none"}, claims, b""),
        "hs256": _forge(header | {"alg": "HS256"}, claims, hmac.digest(b"k" * 32, b"x", "sha256")),
        "typ-jwt": _sign_rs256(header | {"typ": "JWT"}, claims, signing),
    }

    assert await verifier.verify(tokens[case]) is None


# --- claims ---


@pytest.mark.unit
@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("overrides", "drop"),
    [
        (lambda now: {"iss": "https://evil.example.com"}, ()),
        (lambda now: {"aud": "https://other.example.com/mcp"}, ()),
        (lambda now: {"exp": now}, ()),
        (lambda now: {"nbf": now + 1}, ()),
        (lambda now: {"nbf": str(now)}, ()),
        (lambda now: {"nbf": float(now)}, ()),
        (lambda now: {"nbf": True}, ()),
        (lambda now: {}, ("sub_type",)),
        (lambda now: {"sub_type": "robot"}, ()),
    ],
    ids=[
        "iss",
        "aud",
        "exp-now",
        "nbf-future",
        "nbf-str",
        "nbf-float",
        "nbf-bool",
        "sub-type-missing",
        "sub-type-unknown",
    ],
)
async def test_verify_returns_none_for_claims_it_must_not_accept(
    overrides: Callable[[int], dict[str, object]],
    drop: tuple[str, ...],
    remote: _Remote,
    verifier: JwksVerifier,
    signing: LoadedKey,
    frozen_clock: list[datetime],
) -> None:
    now = int(frozen_clock[0].timestamp())
    token = encode_jwt(_claims(frozen_clock[0], overrides(now), drop), signing)

    assert await verifier.verify(token) is None


@pytest.mark.unit
@pytest.mark.asyncio
@pytest.mark.parametrize("nbf_offset", [None, 0, -10])
async def test_verify_accepts_token_without_nbf_or_with_nbf_not_after_now(
    nbf_offset: int | None,
    remote: _Remote,
    verifier: JwksVerifier,
    signing: LoadedKey,
    frozen_clock: list[datetime],
) -> None:
    now = int(frozen_clock[0].timestamp())
    overrides: dict[str, object] = {} if nbf_offset is None else {"nbf": now + nbf_offset}

    assert await verifier.verify(encode_jwt(_claims(frozen_clock[0], overrides), signing)) is not None


# --- limits ---


@pytest.mark.unit
@pytest.mark.asyncio
async def test_verify_fetches_once_for_one_hundred_verifications(
    remote: _Remote, verifier: JwksVerifier, signing: LoadedKey, frozen_clock: list[datetime]
) -> None:
    token = encode_jwt(_claims(frozen_clock[0]), signing)

    results = [await verifier.verify(token) for _ in range(100)]

    assert all(result is not None for result in results)
    assert len(remote.requests) == 1


@pytest.mark.unit
@pytest.mark.asyncio
async def test_verify_limits_refreshes_for_unknown_kid_to_one_per_cooldown(
    remote: _Remote,
    verifier: JwksVerifier,
    signing: LoadedKey,
    other_rsa_key: rsa.RSAPrivateKey,
    frozen_clock: list[datetime],
) -> None:
    valid = encode_jwt(_claims(frozen_clock[0]), signing)
    unknown = encode_jwt(
        _claims(frozen_clock[0]), LoadedKey("RS256", None, other_rsa_key, other_rsa_key.public_key(), "unknown-kid")
    )
    await verifier.verify(valid)

    frozen_clock[0] += timedelta(seconds=29)
    assert [await verifier.verify(unknown) for _ in range(3)] == [None] * 3
    assert len(remote.requests) == 1

    frozen_clock[0] += timedelta(seconds=2)
    assert [await verifier.verify(unknown) for _ in range(5)] == [None] * 5
    assert len(remote.requests) == 2

    frozen_clock[0] += timedelta(seconds=30)
    assert await verifier.verify(unknown) is None
    assert len(remote.requests) == 3


@pytest.mark.unit
@pytest.mark.asyncio
async def test_verify_refetches_key_set_after_three_hundred_seconds(
    remote: _Remote, verifier: JwksVerifier, signing: LoadedKey, frozen_clock: list[datetime]
) -> None:
    token = encode_jwt(_claims(frozen_clock[0]), signing)
    await verifier.verify(token)

    frozen_clock[0] += timedelta(seconds=299)
    await verifier.verify(token)
    assert len(remote.requests) == 1

    frozen_clock[0] += timedelta(seconds=1)
    assert await verifier.verify(token) is not None
    assert len(remote.requests) == 2


@pytest.mark.unit
@pytest.mark.asyncio
async def test_verify_shares_one_fetch_between_concurrent_first_calls(
    remote: _Remote, verifier: JwksVerifier, signing: LoadedKey, frozen_clock: list[datetime]
) -> None:
    token = encode_jwt(_claims(frozen_clock[0]), signing)
    remote.gate.clear()
    calls = [asyncio.create_task(verifier.verify(token)) for _ in range(5)]
    await _until(lambda: len(remote.requests) >= 1)

    remote.gate.set()
    results = await asyncio.gather(*calls)

    assert all(result is not None for result in results)
    assert len(remote.requests) == 1


@pytest.mark.unit
@pytest.mark.asyncio
async def test_verify_cancelling_one_caller_does_not_cancel_the_shared_fetch(
    remote: _Remote, verifier: JwksVerifier, signing: LoadedKey, frozen_clock: list[datetime]
) -> None:
    token = encode_jwt(_claims(frozen_clock[0]), signing)
    remote.gate.clear()
    cancelled = asyncio.create_task(verifier.verify(token))
    survivor = asyncio.create_task(verifier.verify(token))
    await _until(lambda: len(remote.requests) >= 1)

    cancelled.cancel()
    remote.gate.set()

    assert await survivor is not None
    with pytest.raises(asyncio.CancelledError):
        await cancelled
    assert await verifier.verify(token) is not None
    assert len(remote.requests) == 1


# --- no fetch for bad input ---


@pytest.mark.unit
@pytest.mark.asyncio
@pytest.mark.parametrize("case", ["oversize", "non-ascii", "no-kid"])
async def test_verify_returns_none_without_fetching_for_unusable_token(
    case: str, remote: _Remote, verifier: JwksVerifier, signing: LoadedKey, frozen_clock: list[datetime]
) -> None:
    claims = _claims(frozen_clock[0])
    tokens = {
        "oversize": "a" * 8193,
        "non-ascii": encode_jwt(claims, signing) + "\u00e9",
        "no-kid": _forge({"alg": "RS256", "typ": "at+jwt"}, claims),
    }

    assert await verifier.verify(tokens[case]) is None
    assert remote.requests == []


# --- fail closed ---


def _fail_with(case: str) -> Callable[[httpx.Request], httpx.Response]:
    def respond(request: httpx.Request) -> httpx.Response:
        match case:
            case "404":
                return httpx.Response(404)
            case "invalid-json":
                return httpx.Response(200, content=b"not json")
            case "oversize":
                return httpx.Response(200, content=b"x" * (16 * 1024 + 1))
            case "redirect":
                return httpx.Response(302, headers={"location": "https://evil.example.com/jwks.json"})
            case "timeout":
                raise httpx.ConnectTimeout("timed out", request=request)
            case _:
                return httpx.Response(200, json={"keys": []})

    return respond


FAILURES = ["404", "invalid-json", "oversize", "redirect", "timeout", "no-usable-key"]


@pytest.mark.unit
@pytest.mark.asyncio
@pytest.mark.parametrize("case", FAILURES)
async def test_verify_raises_temporarily_unavailable_when_key_set_cannot_be_fetched(
    case: str,
    remote: _Remote,
    verifier: JwksVerifier,
    signing: LoadedKey,
    frozen_clock: list[datetime],
    caplog: pytest.LogCaptureFixture,
) -> None:
    remote.respond = _fail_with(case)
    token = encode_jwt(_claims(frozen_clock[0]), signing)

    with caplog.at_level(logging.WARNING, logger=jwks_module.__name__):
        error = await _fetch_failure(verifier, token)

    assert (error.code, error.status_code) == (ErrorCode.TEMPORARILY_UNAVAILABLE, 503)
    assert [record.getMessage() for record in caplog.records if JWKS_URL in record.getMessage()] != []
    assert token not in caplog.text


def _jwk_for(signing: LoadedKey) -> dict[str, object]:
    keys = build_jwks(signing)["keys"]
    assert isinstance(keys, list)
    return keys[0]


@pytest.mark.unit
@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("case", "kind"),
    [
        ("invalid-utf8", "invalid JSON"),
        ("not-json", "invalid JSON"),
        ("not-a-set", "not a JWK Set"),
        ("duplicate", "duplicate kid"),
        ("empty", "no usable key"),
        ("deep", "invalid JSON"),
        ("huge-integer", "invalid JSON"),
    ],
)
async def test_verify_logs_fixed_failure_kind_for_bad_key_set_document(
    case: str,
    kind: str,
    remote: _Remote,
    verifier: JwksVerifier,
    signing: LoadedKey,
    frozen_clock: list[datetime],
    caplog: pytest.LogCaptureFixture,
) -> None:
    jwk = _jwk_for(signing)
    bodies: dict[str, bytes] = {
        "invalid-utf8": b'{"keys":[]}\xff',
        "not-json": b"not json",
        "not-a-set": json.dumps(["sentinel-body-marker"]).encode(),
        "duplicate": json.dumps({"keys": [jwk, jwk]}).encode(),
        "empty": json.dumps({"keys": []}).encode(),
        "deep": b"[" * 16000,
        "huge-integer": b"[" + b"1" * 5000 + b"]",
    }
    remote.respond = lambda _request: httpx.Response(200, content=bodies[case])
    token = encode_jwt(_claims(frozen_clock[0]), signing)

    with caplog.at_level(logging.WARNING, logger=jwks_module.__name__):
        error = await _fetch_failure(verifier, token)

    assert (error.code, error.status_code) == (ErrorCode.TEMPORARILY_UNAVAILABLE, 503)
    assert [record.args for record in caplog.records if record.name == jwks_module.__name__] == [(JWKS_URL, kind)]
    assert "sentinel-body-marker" not in caplog.text
    assert token not in caplog.text


@pytest.mark.unit
@pytest.mark.asyncio
async def test_verify_logs_exception_type_only_for_unexpected_key_set_failure(
    remote: _Remote,
    verifier: JwksVerifier,
    signing: LoadedKey,
    frozen_clock: list[datetime],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    def explode(_document: object) -> dict[str, LoadedKey]:
        raise RuntimeError("sentinel-exception-text")

    monkeypatch.setattr(jwks_module, "load_jwks", explode)
    token = encode_jwt(_claims(frozen_clock[0]), signing)

    with caplog.at_level(logging.WARNING, logger=jwks_module.__name__):
        error = await _fetch_failure(verifier, token)

    assert (error.code, error.status_code) == (ErrorCode.TEMPORARILY_UNAVAILABLE, 503)
    assert [record.args for record in caplog.records] == [(JWKS_URL, "RuntimeError")]
    assert "sentinel-exception-text" not in caplog.text


@pytest.mark.unit
@pytest.mark.asyncio
async def test_verify_raises_during_cooldown_without_fetching_again(
    remote: _Remote, verifier: JwksVerifier, signing: LoadedKey, frozen_clock: list[datetime]
) -> None:
    remote.respond = _fail_with("404")
    token = encode_jwt(_claims(frozen_clock[0]), signing)
    await _fetch_failure(verifier, token)

    error = await _fetch_failure(verifier, token)

    assert (error.code, error.status_code) == (ErrorCode.TEMPORARILY_UNAVAILABLE, 503)
    assert len(remote.requests) == 1


@pytest.mark.unit
@pytest.mark.asyncio
async def test_verify_recovers_when_fetch_succeeds_after_cooldown(
    remote: _Remote, verifier: JwksVerifier, signing: LoadedKey, frozen_clock: list[datetime]
) -> None:
    good = remote.respond
    remote.respond = _fail_with("404")
    token = encode_jwt(_claims(frozen_clock[0]), signing)
    await _fetch_failure(verifier, token)
    remote.respond = good

    frozen_clock[0] += timedelta(seconds=30)

    assert await verifier.verify(token) is not None


@pytest.mark.unit
@pytest.mark.asyncio
async def test_verify_raises_when_held_key_set_expired_and_refetch_fails(
    remote: _Remote, verifier: JwksVerifier, signing: LoadedKey, frozen_clock: list[datetime]
) -> None:
    token = encode_jwt(_claims(frozen_clock[0], {"exp": int(frozen_clock[0].timestamp()) + 3600}), signing)
    assert await verifier.verify(token) is not None
    remote.respond = _fail_with("404")
    frozen_clock[0] += timedelta(seconds=301)

    error = await _fetch_failure(verifier, token)

    assert (error.code, error.status_code) == (ErrorCode.TEMPORARILY_UNAVAILABLE, 503)
    assert len(remote.requests) == 2


@pytest.mark.unit
@pytest.mark.asyncio
async def test_verify_keeps_unexpired_key_set_when_refresh_fails(
    remote: _Remote, verifier: JwksVerifier, signing: LoadedKey, frozen_clock: list[datetime]
) -> None:
    token = encode_jwt(_claims(frozen_clock[0]), signing)
    await verifier.verify(token)
    remote.respond = _fail_with("404")
    frozen_clock[0] += timedelta(seconds=31)
    unknown = _forge({"alg": "RS256", "typ": "at+jwt", "kid": "unknown-kid"}, _claims(frozen_clock[0]))

    assert await verifier.verify(unknown) is None

    assert len(remote.requests) == 2
    assert await verifier.verify(token) is not None


# --- logging ---


@pytest.mark.unit
@pytest.mark.asyncio
async def test_verify_never_logs_the_token(
    remote: _Remote,
    verifier: JwksVerifier,
    signing: LoadedKey,
    frozen_clock: list[datetime],
    caplog: pytest.LogCaptureFixture,
) -> None:
    token = encode_jwt(_claims(frozen_clock[0], {"iss": "https://evil.example.com"}), signing)

    with caplog.at_level(logging.DEBUG):
        await verifier.verify(token)
        remote.respond = _fail_with("404")
        frozen_clock[0] += timedelta(seconds=300)
        await _fetch_failure(verifier, token)

    assert token not in caplog.text


# --- construction ---


@pytest.mark.unit
@pytest.mark.parametrize(
    ("issuer", "resource"),
    [
        (f"{ISSUER}/", RESOURCE),
        ("http://auth.example.com", RESOURCE),
        (ISSUER, f"{RESOURCE}#fragment"),
    ],
    ids=["issuer-trailing-slash", "issuer-http-non-loopback", "resource-fragment"],
)
def test_jwks_verifier_rejects_issuer_or_resource_the_server_would_reject(issuer: str, resource: str) -> None:
    with pytest.raises(ValueError):
        JwksVerifier(issuer=issuer, resource=resource)


@pytest.mark.unit
def test_jwks_verifier_names_the_rs256_extra_when_httpx_is_missing() -> None:
    code = (
        "import sys\n"
        "sys.modules['httpx'] = None\n"
        "from fastapi_oauth_server import JwksVerifier\n"
        "try:\n"
        f"    JwksVerifier(issuer={ISSUER!r}, resource={RESOURCE!r})\n"
        "except ValueError as e:\n"
        "    print(e)\n"
        "else:\n"
        "    raise SystemExit('no ValueError')\n"
    )

    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=ROOT, check=False)

    assert result.returncode == 0, result.stderr
    assert "rs256" in result.stdout


# --- crypto: JWK Set helpers ---


def _jwk(key: rsa.RSAPrivateKey, **changes: object) -> dict[str, object]:
    jwk = dict(build_jwks(load_signing_key(key))["keys"][0])  # type: ignore[index]
    jwk.update(changes)
    return jwk


@pytest.mark.unit
def test_load_jwks_round_trips_build_jwks_and_decode_jwt_accepts_signed_token(
    signing: LoadedKey, frozen_clock: list[datetime]
) -> None:
    loaded = load_jwks(build_jwks(signing))[str(signing.kid)]
    claims = _claims(frozen_clock[0])

    assert loaded.private_key is None
    assert decode_jwt(encode_jwt(claims, signing), loaded) == claims


@pytest.mark.unit
@pytest.mark.parametrize(
    "changes",
    [
        {"kty": "EC"},
        {"alg": "RS512"},
        {"use": "enc"},
        {"kid": None},
        {"kid": 5},
        {"kid": ""},
        {"n": 7},
        {"e": None},
    ],
    ids=["kty", "alg", "use", "kid-missing", "kid-not-string", "kid-empty", "n-not-string", "e-not-string"],
)
def test_load_jwks_skips_unusable_jwk_and_keeps_the_rest(
    changes: dict[str, object], rsa_key: rsa.RSAPrivateKey, other_rsa_key: rsa.RSAPrivateKey
) -> None:
    bad = _jwk(other_rsa_key, **changes)
    if bad.get("kid") is None:
        del bad["kid"]

    keys = load_jwks({"keys": [bad, _jwk(rsa_key)]})

    assert set(keys) == {str(load_signing_key(rsa_key).kid)}


@pytest.mark.unit
def test_load_jwks_skips_jwk_with_non_canonical_modulus(
    rsa_key: rsa.RSAPrivateKey, other_rsa_key: rsa.RSAPrivateKey
) -> None:
    padded = _jwk(other_rsa_key)
    padded["n"] = f"{padded['n']}="
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    trailing_bits = _jwk(other_rsa_key, kid="trailing")
    modulus = str(trailing_bits["n"])
    trailing_bits["n"] = modulus[:-1] + alphabet[alphabet.index(modulus[-1]) + 1]

    keys = load_jwks({"keys": [padded, trailing_bits, _jwk(rsa_key)]})

    assert set(keys) == {str(load_signing_key(rsa_key).kid)}


def _b64url(value: int, length: int) -> str:
    return base64.urlsafe_b64encode(value.to_bytes(length, "big")).rstrip(b"=").decode()


@pytest.mark.unit
@pytest.mark.parametrize("oversize", ["modulus", "exponent"])
def test_load_jwks_skips_jwk_with_oversize_modulus_or_exponent(
    oversize: str, rsa_key: rsa.RSAPrivateKey, other_rsa_key: rsa.RSAPrivateKey
) -> None:
    changes = {"n": _b64url(1 << 8192, 1025)} if oversize == "modulus" else {"e": _b64url(1 << 32, 5)}

    keys = load_jwks({"keys": [_jwk(other_rsa_key, **changes), _jwk(rsa_key)]})

    assert set(keys) == {str(load_signing_key(rsa_key).kid)}


@pytest.mark.unit
def test_load_jwks_refuses_a_1024_bit_key() -> None:
    weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)

    with pytest.raises(ValueError, match="no usable"):
        load_jwks({"keys": [_jwk(weak)]})


@pytest.mark.unit
def test_load_jwks_raises_for_duplicate_kid(rsa_key: rsa.RSAPrivateKey) -> None:
    with pytest.raises(ValueError, match="duplicate"):
        load_jwks({"keys": [_jwk(rsa_key), _jwk(rsa_key)]})


@pytest.mark.unit
@pytest.mark.parametrize(
    "document", [[], {"keys": "x"}, {"keys": []}, "text"], ids=["list", "keys-str", "empty", "str"]
)
def test_load_jwks_raises_for_document_without_usable_keys(document: object) -> None:
    with pytest.raises(ValueError):
        load_jwks(document)


@pytest.mark.unit
@pytest.mark.parametrize("bits", [2048, 3072])
def test_load_jwks_key_size_is_the_modulus_length(bits: int) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)

    loaded = load_jwks(build_jwks(load_signing_key(key)))[str(load_signing_key(key).kid)]

    assert loaded.size == key.key_size


@pytest.mark.unit
@pytest.mark.parametrize(
    ("document", "kind"),
    [
        ([], "not a JWK Set"),
        ({"keys": "sentinel-value"}, "not a JWK Set"),
        ("duplicate", "duplicate kid"),
        ({"keys": []}, "no usable key"),
    ],
    ids=["list", "keys-str", "duplicate", "empty"],
)
def test_load_jwks_raises_jwk_set_error_with_kind(document: object, kind: str, rsa_key: rsa.RSAPrivateKey) -> None:
    if document == "duplicate":
        document = {"keys": [_jwk(rsa_key), _jwk(rsa_key)]}

    with pytest.raises(JwkSetError) as excinfo:
        load_jwks(document)

    assert excinfo.value.kind == kind
    assert str(excinfo.value) == kind
    assert "sentinel-value" not in str(excinfo.value)


@pytest.mark.unit
@pytest.mark.parametrize(
    "token",
    ["", "a.b", "a.b.c.d", "!!!.e30.c2ln", f"{_segment({'alg': 'RS256'})}.e30.c2ln", "WyJhIl0.e30.c2ln"],
    ids=["empty", "two-parts", "four-parts", "not-base64", "no-kid", "header-not-object"],
)
def test_unverified_kid_returns_none_for_malformed_token(token: str) -> None:
    assert unverified_kid(token) is None


@pytest.mark.unit
def test_unverified_kid_returns_the_header_kid(signing: LoadedKey, frozen_clock: list[datetime]) -> None:
    assert unverified_kid(encode_jwt(_claims(frozen_clock[0]), signing)) == signing.kid
