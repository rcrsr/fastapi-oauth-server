"""Latency profiles for the token endpoint and access-token verification, with in-memory stores."""

import asyncio
import math
import time
from collections.abc import Awaitable, Callable, Sequence
from typing import TypeVar

import httpx2
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI, Header

from fastapi_oauth_server import ClientRecord, InMemoryClientStore, OAuthServer
from tests.conftest import ServerKwargs

_T = TypeVar("_T")

_RESOURCE = "https://api.example.com/mcp"
_ISSUER = "https://auth.example.com"
_CONCURRENCY = 10
_TOKEN_REQUESTS = 500
_VERIFY_GRANTS = 100
_VERIFY_CALLS = 10_000
_TOKEN_P95_LIMIT_SECONDS = 0.200
_VERIFY_P95_LIMIT_SECONDS = 0.005


async def _header_user(x_user: str | None = Header(default=None)) -> str | None:
    return x_user


def _p95(samples: Sequence[float]) -> float:
    """Return the nearest-rank 95th percentile over every sample."""
    ordered = sorted(samples)
    return ordered[math.ceil(0.95 * len(ordered)) - 1]


async def _run_concurrently(jobs: Sequence[Callable[[], Awaitable[_T]]]) -> list[_T]:
    """Run every job on ten concurrent worker tasks and return the results in job order."""
    results: list[_T | None] = [None] * len(jobs)
    queue = iter(enumerate(jobs))

    async def worker() -> None:
        for index, job in queue:
            results[index] = await job()

    await asyncio.gather(*(worker() for _ in range(_CONCURRENCY)))
    return [result for result in results if result is not None]


@pytest.fixture(name="rsa_pem", scope="module")
def rsa_pem_fixture() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()


@pytest.fixture(name="server", params=["hs256", "rs256-pem"])
def server_fixture(request: pytest.FixtureRequest, server_kwargs: ServerKwargs, rsa_pem: str) -> OAuthServer:
    if request.param == "rs256-pem":
        server_kwargs = server_kwargs | {"signing_key": rsa_pem}
    clients = InMemoryClientStore()
    clients.add(ClientRecord(client_id="c1", redirect_uris=["https://app.example.com/cb"]))
    return OAuthServer(
        **(
            server_kwargs
            | {
                "client_store": clients,
                "scopes": {"read": "Read", "write": "Write"},
                "current_user": _header_user,
            }
        )
    )


@pytest.fixture(name="http")
def http_fixture(server: OAuthServer, make_client: Callable[[FastAPI], httpx2.AsyncClient]) -> httpx2.AsyncClient:
    app = FastAPI()
    app.include_router(server.router)
    return make_client(app)


async def _resolve_client_id(http: httpx2.AsyncClient, registration: str) -> str:
    """Return the pre-registered client id, or register a public client dynamically and return its id."""
    if registration == "preregistered":
        return "c1"
    response = await http.post("/oauth/register", json={"redirect_uris": ["https://app.example.com/cb"]})
    assert response.status_code == 201, response.text
    return str(response.json()["client_id"])


async def _prepare_tokens(
    http: httpx2.AsyncClient,
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
    users: Sequence[str],
    client_id: str = "c1",
) -> list[dict[str, object]]:
    """Run the consent flow and the code exchange for each user and return the token responses."""

    def job(user: str) -> Callable[[], Awaitable[dict[str, object]]]:
        async def run() -> dict[str, object]:
            code, verifier = await issue_code(http, client_id, headers={"x-user": user})
            response = await exchange_code(http, code, verifier, client_id)
            assert response.status_code == 200
            return response.json()

        return run

    return await _run_concurrently([job(user) for user in users])


async def _prepare_codes(
    http: httpx2.AsyncClient,
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    users: Sequence[str],
    client_id: str = "c1",
) -> list[tuple[str, str]]:
    """Run the consent flow for each user and return the (code, verifier) pairs."""

    def job(user: str) -> Callable[[], Awaitable[tuple[str, str]]]:
        async def run() -> tuple[str, str]:
            return await issue_code(http, client_id, headers={"x-user": user})

        return run

    return await _run_concurrently([job(user) for user in users])


@pytest.mark.perf
@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("registration", ["preregistered", "dynamic"])
async def test_token_endpoint_p95_latency_is_under_200_ms_over_500_requests(
    http: httpx2.AsyncClient,
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
    registration: str,
) -> None:
    client_id = await _resolve_client_id(http, registration)
    half = _TOKEN_REQUESTS // 2
    refresh_tokens = [
        str(tokens["refresh_token"])
        for tokens in await _prepare_tokens(
            http, issue_code, exchange_code, [f"refresh-{n}" for n in range(half)], client_id
        )
    ]
    codes = await _prepare_codes(http, issue_code, [f"code-{n}" for n in range(half)], client_id)
    forms: list[dict[str, str]] = []
    for (code, verifier), refresh_token in zip(codes, refresh_tokens, strict=True):
        forms.append(
            {
                "grant_type": "authorization_code",
                "code": code,
                "code_verifier": verifier,
                "redirect_uri": "https://app.example.com/cb",
                "client_id": client_id,
            }
        )
        forms.append({"grant_type": "refresh_token", "refresh_token": refresh_token, "client_id": client_id})

    def job(form: dict[str, str]) -> Callable[[], Awaitable[float]]:
        async def run() -> float:
            start = time.perf_counter()
            response = await http.post("/oauth/token", data=form)
            elapsed = time.perf_counter() - start
            assert response.status_code == 200
            return elapsed

        return run

    samples = await _run_concurrently([job(form) for form in forms])

    assert len(samples) == _TOKEN_REQUESTS
    p95 = _p95(samples)
    assert p95 < _TOKEN_P95_LIMIT_SECONDS, f"token endpoint p95 was {p95 * 1000:.2f} ms, limit 200 ms"


@pytest.mark.perf
@pytest.mark.integration
@pytest.mark.asyncio
async def test_verify_access_token_p95_latency_is_under_5_ms_over_10000_calls(
    http: httpx2.AsyncClient,
    server: OAuthServer,
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    users = [f"user-{n}" for n in range(_VERIFY_GRANTS)]
    tokens = [
        str(response["access_token"]) for response in await _prepare_tokens(http, issue_code, exchange_code, users)
    ]

    def job(token: str) -> Callable[[], Awaitable[float]]:
        async def run() -> float:
            start = time.perf_counter()
            claims = await server.verify_access_token(token, resource=_RESOURCE)
            elapsed = time.perf_counter() - start
            assert claims is not None
            assert claims["iss"] == _ISSUER
            return elapsed

        return run

    samples = await _run_concurrently([job(tokens[n % _VERIFY_GRANTS]) for n in range(_VERIFY_CALLS)])

    assert len(samples) == _VERIFY_CALLS
    p95 = _p95(samples)
    assert p95 < _VERIFY_P95_LIMIT_SECONDS, f"verify_access_token p95 was {p95 * 1000:.3f} ms, limit 5 ms"
