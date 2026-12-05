"""Tests for crypto primitives (comparison, hashing, PKCE, JWT, JWKS) and for access-token verification."""

import base64
import copy
import hashlib
import hmac
import json
from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta

import httpx2
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.types import PrivateKeyTypes
from fastapi import FastAPI

from fastapi_oauth_server import (
    ClientRecord,
    GrantRecord,
    InMemoryClientStore,
    InMemoryGrantStore,
    OAuthServer,
    SubjectType,
    crypto,
)
from fastapi_oauth_server.crypto import (
    LoadedKey,
    build_jwks,
    constant_time_equals,
    decode_jwt,
    encode_jwt,
    generate_id,
    generate_token,
    hash_token,
    is_valid_code_challenge,
    key_algorithm,
    load_signing_key,
    verify_pkce_s256,
)
from fastapi_oauth_server.models import utc_now
from fastapi_oauth_server.tokens import _INTEGER_CLAIMS, _STRING_CLAIMS, MAX_ACCESS_TOKEN_BYTES

HS_SECRET = "s" * 32
CLAIMS: dict[str, object] = {"iss": "https://issuer.test", "sub": "user-1", "aud": "https://rs.test", "exp": 2000000000}


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _forge(header: dict[str, object], payload: dict[str, object], secret: bytes) -> str:
    signing_input = f"{_b64(json.dumps(header).encode())}.{_b64(json.dumps(payload).encode())}"
    signature = hmac.new(secret, signing_input.encode(), hashlib.sha256).digest()
    return f"{signing_input}.{_b64(signature)}"


@pytest.fixture(name="rsa_key", scope="module")
def rsa_key_fixture() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(name="other_rsa_key", scope="module")
def other_rsa_key_fixture() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _first_jwk(key: LoadedKey) -> dict[str, object]:
    """Return the first JWK of the key's published JWK Set."""
    keys = build_jwks(key)["keys"]
    assert isinstance(keys, list)
    jwk = keys[0]
    assert isinstance(jwk, dict)
    return jwk


def _pem(key: rsa.RSAPrivateKey) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()


@pytest.mark.unit
def test_constant_time_equals_compares_str_and_bytes() -> None:
    assert constant_time_equals("abc", "abc")
    assert constant_time_equals(b"abc", b"abc")
    assert constant_time_equals("abc", b"abc")
    assert not constant_time_equals("abc", "abd")
    assert not constant_time_equals(b"abc", b"abcd")


@pytest.mark.unit
def test_generate_token_returns_distinct_tokens_of_at_least_43_characters() -> None:
    tokens = {generate_token() for _ in range(20)}

    assert len(tokens) == 20
    assert all(len(t) >= 43 for t in tokens)
    assert len(generate_id()) == 22


@pytest.mark.unit
def test_verify_pkce_s256_accepts_rfc7636_appendix_b_vector() -> None:
    verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

    assert is_valid_code_challenge(challenge)
    assert verify_pkce_s256(verifier, challenge)


@pytest.mark.unit
def test_verify_pkce_s256_rejects_wrong_or_malformed_verifier() -> None:
    challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

    assert not verify_pkce_s256("x" * 43, challenge)
    assert not verify_pkce_s256("short", challenge)
    assert not is_valid_code_challenge("short")
    assert not is_valid_code_challenge("+" * 43)


@pytest.mark.unit
def test_key_algorithm_selects_by_key_type(rsa_key: rsa.RSAPrivateKey) -> None:
    assert key_algorithm(HS_SECRET) == "HS256"
    assert key_algorithm(HS_SECRET.encode()) == "HS256"
    assert key_algorithm(rsa_key) == "RS256"
    assert key_algorithm(_pem(rsa_key)) == "RS256"
    assert key_algorithm(_pem(rsa_key).encode()) == "RS256"


@pytest.mark.unit
@pytest.mark.parametrize("label", ["PUBLIC KEY", "CERTIFICATE", "RSA PUBLIC KEY"])
def test_load_signing_key_refuses_pem_text_that_is_not_a_private_key(label: str) -> None:
    pem = f"-----BEGIN {label}-----\n" + "A" * 64 + f"\n-----END {label}-----\n"

    for key in (pem, pem.encode(), "  \n" + pem):
        with pytest.raises(ValueError, match="not a loadable RSA private key") as raised:
            load_signing_key(key)
        assert "AAAA" not in str(raised.value)


@pytest.mark.unit
def test_load_signing_key_reports_size_in_bytes_for_hs256_and_bits_for_rs256(rsa_key: rsa.RSAPrivateKey) -> None:
    assert load_signing_key("k" * 40).size == 40
    assert load_signing_key(rsa_key).size == 2048
    assert load_signing_key(_pem(rsa_key)).size == 2048


@pytest.mark.unit
def test_jwt_round_trip_hs256_returns_exact_claims() -> None:
    token = encode_jwt(CLAIMS, load_signing_key(HS_SECRET))

    header = json.loads(_unb64(token.split(".")[0]))
    assert header == {"alg": "HS256", "typ": "at+jwt"}
    assert decode_jwt(token, load_signing_key(HS_SECRET)) == CLAIMS


@pytest.mark.unit
def test_jwt_round_trip_rs256_returns_exact_claims(rsa_key: rsa.RSAPrivateKey) -> None:
    token = encode_jwt(CLAIMS, load_signing_key(rsa_key))

    header = json.loads(_unb64(token.split(".")[0]))
    assert header["alg"] == "RS256"
    assert header["typ"] == "at+jwt"
    assert header["kid"] == _first_jwk(load_signing_key(rsa_key))["kid"]
    assert decode_jwt(token, load_signing_key(rsa_key)) == CLAIMS
    assert decode_jwt(token, load_signing_key(_pem(rsa_key))) == CLAIMS


@pytest.mark.unit
def test_decode_jwt_refuses_hs256_alg_none_other_alg_and_wrong_key(rsa_key: rsa.RSAPrivateKey) -> None:
    secret = HS_SECRET.encode()
    none_header = _b64(json.dumps({"alg": "none", "typ": "at+jwt"}).encode())
    none_token = f"{none_header}.{_b64(json.dumps(CLAIMS).encode())}."

    assert decode_jwt(none_token, load_signing_key(HS_SECRET)) is None
    assert decode_jwt(encode_jwt(CLAIMS, load_signing_key(rsa_key)), load_signing_key(HS_SECRET)) is None
    assert decode_jwt(encode_jwt(CLAIMS, load_signing_key("z" * 32)), load_signing_key(HS_SECRET)) is None
    assert decode_jwt(_forge({"alg": "HS256", "typ": "JWT"}, CLAIMS, secret), load_signing_key(HS_SECRET)) is None


@pytest.mark.unit
def test_decode_jwt_refuses_alg_none_in_rs256_mode(rsa_key: rsa.RSAPrivateKey) -> None:
    none_header = _b64(json.dumps({"alg": "none", "typ": "at+jwt"}).encode())
    none_token = f"{none_header}.{_b64(json.dumps(CLAIMS).encode())}."

    assert decode_jwt(none_token, load_signing_key(rsa_key)) is None


@pytest.mark.unit
def test_loaded_key_rejects_assignment_and_deletion_and_copies_to_itself(rsa_key: rsa.RSAPrivateKey) -> None:
    key = load_signing_key(rsa_key)

    with pytest.raises(AttributeError):
        key.__setattr__("algorithm", "HS256")
    with pytest.raises(AttributeError):
        del key.kid
    assert copy.copy(key) is key


@pytest.mark.unit
def test_decode_jwt_refuses_hs256_token_in_rs256_mode(
    rsa_key: rsa.RSAPrivateKey, other_rsa_key: rsa.RSAPrivateKey
) -> None:
    public_pem = rsa_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )

    forged = _forge({"alg": "HS256", "typ": "at+jwt"}, CLAIMS, public_pem)

    assert decode_jwt(forged, load_signing_key(rsa_key)) is None
    assert decode_jwt(encode_jwt(CLAIMS, load_signing_key("a" * 32)), load_signing_key(rsa_key)) is None
    assert decode_jwt(encode_jwt(CLAIMS, load_signing_key(other_rsa_key)), load_signing_key(rsa_key)) is None


@pytest.mark.unit
@pytest.mark.parametrize("token", ["", "a.b", "a.b.c.d", "!!!.!!!.!!!", "é.é.é"])
def test_decode_jwt_returns_none_for_malformed_token(token: str) -> None:
    assert decode_jwt(token, load_signing_key(HS_SECRET)) is None


@pytest.mark.unit
def test_decode_jwt_returns_none_for_non_object_payload() -> None:
    header = {"alg": "HS256", "typ": "at+jwt"}
    signing_input = f"{_b64(json.dumps(header).encode())}.{_b64(b'[1]')}"
    signature = hmac.new(HS_SECRET.encode(), signing_input.encode(), hashlib.sha256).digest()

    assert decode_jwt(f"{signing_input}.{_b64(signature)}", load_signing_key(HS_SECRET)) is None


@pytest.mark.unit
def test_thumbprint_matches_rfc7638_example() -> None:
    n = (
        "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknj"
        "hMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQv"
        "RL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKn"
        "qDKgw"
    )
    numbers = rsa.RSAPublicNumbers(e=65537, n=int.from_bytes(_unb64(n), "big"))

    thumbprint = crypto._thumbprint(numbers.public_key())

    assert thumbprint == "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"


@pytest.mark.unit
def test_build_jwks_kid_equals_rfc7638_thumbprint_of_loaded_key(rsa_key: rsa.RSAPrivateKey) -> None:
    numbers = rsa_key.public_key().public_numbers()
    canonical = json.dumps(
        {
            "e": _b64(numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")),
            "kty": "RSA",
            "n": _b64(numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")),
        },
        separators=(",", ":"),
    )
    expected = _b64(hashlib.sha256(canonical.encode()).digest())

    loaded = load_signing_key(rsa_key)

    assert _first_jwk(loaded)["kid"] == expected
    assert loaded.kid == expected


@pytest.mark.unit
def test_build_jwks_publishes_public_members_only(rsa_key: rsa.RSAPrivateKey) -> None:
    jwk = _first_jwk(load_signing_key(rsa_key))
    numbers = rsa_key.public_key().public_numbers()
    assert jwk["kty"] == "RSA"
    assert jwk["alg"] == "RS256"
    assert jwk["use"] == "sig"
    assert int.from_bytes(_unb64(jwk["n"]), "big") == numbers.n
    assert int.from_bytes(_unb64(jwk["e"]), "big") == numbers.e
    assert "d" not in jwk


@pytest.mark.unit
def test_build_jwks_raises_for_hs256_key() -> None:
    with pytest.raises(ValueError, match="RS256"):
        build_jwks(load_signing_key(HS_SECRET))


_ISSUER = "https://auth.example.com"
_RESOURCE_A = "https://api.example.com/mcp"
_RESOURCE_B = "https://api.example.com/other"


class _Harness:
    """A server with its stores; tokens come from the token endpoint or from signing claims directly."""

    def __init__(
        self,
        signing_key: "str | bytes | rsa.RSAPrivateKey",
        clients: InMemoryClientStore | None = None,
        grants: InMemoryGrantStore | None = None,
    ) -> None:
        self.signing_key = signing_key
        self.clients = clients or InMemoryClientStore()
        self.clients.add(ClientRecord(client_id="c1", redirect_uris=["https://app.example.com/cb"]))
        self.grants = grants or InMemoryGrantStore()
        self.server = OAuthServer(
            issuer=_ISSUER,
            resources=[_RESOURCE_A, _RESOURCE_B],
            signing_key=signing_key,
            consent_url="https://app.example.com/consent",
            current_user=_default_user,
            scopes={"read": "Read", "write": "Write"},
            client_store=self.clients,
            grant_store=self.grants,
        )
        self.app = FastAPI()
        self.app.include_router(self.server.router)
        self._mint: Callable[[str], Awaitable[str]] | None = None

    def attach_flow(
        self,
        make_client: Callable[[FastAPI], httpx2.AsyncClient],
        issue_code: Callable[..., Awaitable[tuple[str, str]]],
        exchange_code: Callable[..., Awaitable[httpx2.Response]],
    ) -> "_Harness":
        """Let ``access_token`` mint through the authorize and token endpoints."""
        http = make_client(self.app)

        async def mint(resource: str) -> str:
            code, verifier = await issue_code(http, "c1", resource=resource)
            response = await exchange_code(http, code, verifier, "c1")
            assert response.status_code == 200, response.text
            return str(response.json()["access_token"])

        self._mint = mint
        return self

    async def grant(
        self, resource: str = _RESOURCE_A, user_id: str | None = "u1", scopes: tuple[str, ...] = ("read", "write")
    ) -> GrantRecord:
        return await self.grants.upsert_grant(user_id, "c1", resource, list(scopes), {})

    def sign_access_token(self, grant: GrantRecord) -> str:
        """Sign an access token for a grant shape the authorization flow cannot produce."""
        issued_at = int(utc_now().timestamp())
        claims: dict[str, object] = {
            "iss": _ISSUER,
            "sub": grant.user_id if grant.user_id is not None else grant.client_id,
            "aud": grant.resource,
            "client_id": grant.client_id,
            "scope": " ".join(grant.scopes),
            "jti": generate_id(),
            "iat": issued_at,
            "exp": issued_at + 3600,
            "grant_id": grant.grant_id,
            "sub_type": "user" if grant.user_id is not None else "client",
        }
        return encode_jwt(claims, self.server.settings.loaded_key)

    async def access_token(self, resource: str = _RESOURCE_A) -> str:
        """Mint an access token for user u1 and client c1 through the token endpoint."""
        assert self._mint is not None
        return await self._mint(resource)

    def resign(self, token: str, **changes: object) -> str:
        claims = decode_jwt(token, load_signing_key(self.signing_key))
        assert claims is not None
        return encode_jwt({**claims, **changes}, load_signing_key(self.signing_key))


async def _default_user() -> str | None:
    return "u1"


async def _flow_tokens(
    harness: _Harness,
    http: httpx2.AsyncClient,
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> dict[str, object]:
    """Mint a token response for user u1 and client c1 through the authorize and token endpoints."""
    code, verifier = await issue_code(http, "c1", resource=_RESOURCE_A)
    response = await exchange_code(http, code, verifier, "c1")
    assert response.status_code == 200, response.text
    return response.json()


@pytest.fixture(name="hs_harness")
def hs_harness_fixture(
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> _Harness:
    return _Harness(HS_SECRET).attach_flow(make_client, issue_code, exchange_code)


@pytest.fixture(name="rs_harness")
def rs_harness_fixture(
    rsa_key: rsa.RSAPrivateKey,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> _Harness:
    return _Harness(rsa_key).attach_flow(make_client, issue_code, exchange_code)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_verify_access_token_returns_claims_with_user_subject_and_scope_order(hs_harness: _Harness) -> None:
    grant = await hs_harness.grant(scopes=("write", "read"))
    token = hs_harness.sign_access_token(grant)

    claims = await hs_harness.server.verify_access_token(token, resource=_RESOURCE_A)

    assert claims is not None
    assert type(claims) is dict
    assert set(claims) == {"iss", "sub", "aud", "client_id", "scope", "jti", "iat", "exp", "grant_id", "sub_type"}
    assert claims["iss"] == _ISSUER
    assert claims["sub"] == "u1"
    assert claims["sub"] != claims["client_id"]
    assert claims["sub_type"] == SubjectType.USER
    assert claims["aud"] == _RESOURCE_A
    assert claims["client_id"] == "c1"
    assert claims["scope"] == "write read"
    assert claims["grant_id"] == grant.grant_id
    assert claims["exp"] - claims["iat"] == 3600


@pytest.mark.integration
@pytest.mark.asyncio
async def test_verify_access_token_accepts_configured_scope_order(hs_harness: _Harness) -> None:
    token = await hs_harness.access_token()

    claims = await hs_harness.server.verify_access_token(token, resource=_RESOURCE_A)

    assert claims is not None
    assert set(claims) == {"iss", "sub", "aud", "client_id", "scope", "jti", "iat", "exp", "grant_id", "sub_type"}
    assert claims["iss"] == _ISSUER
    assert claims["sub"] == "u1"
    assert claims["aud"] == _RESOURCE_A
    assert claims["client_id"] == "c1"
    assert claims["scope"] == "read write"
    assert claims["exp"] - claims["iat"] == 3600


@pytest.mark.integration
@pytest.mark.asyncio
async def test_verify_access_token_returns_none_for_expired_token(
    hs_harness: _Harness, frozen_clock: list[datetime]
) -> None:
    token = await hs_harness.access_token()
    frozen_clock[0] += timedelta(hours=2)

    assert await hs_harness.server.verify_access_token(token, resource=_RESOURCE_A) is None


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "changes",
    [{"iss": "https://evil.example.com"}, {"aud": _RESOURCE_B}, {"sub": 5}, {"exp": "soon"}, {"exp": True}],
)
async def test_verify_access_token_returns_none_for_wrong_claim(
    hs_harness: _Harness, changes: dict[str, object]
) -> None:
    token = hs_harness.resign(await hs_harness.access_token(), **changes)

    assert await hs_harness.server.verify_access_token(token, resource=_RESOURCE_A) is None


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("claim", [*_STRING_CLAIMS, *_INTEGER_CLAIMS])
async def test_verify_access_token_returns_none_for_missing_claim(hs_harness: _Harness, claim: str) -> None:
    claims = decode_jwt(await hs_harness.access_token(), load_signing_key(HS_SECRET))
    assert claims is not None
    del claims[claim]

    token = encode_jwt(claims, load_signing_key(HS_SECRET))

    assert await hs_harness.server.verify_access_token(token, resource=_RESOURCE_A) is None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_verify_access_token_returns_none_for_token_of_another_resource(hs_harness: _Harness) -> None:
    token = await hs_harness.access_token(_RESOURCE_A)

    assert await hs_harness.server.verify_access_token(token, resource=_RESOURCE_B) is None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_verify_access_token_returns_none_for_deleted_grant(hs_harness: _Harness) -> None:
    token = await hs_harness.access_token()
    claims = await hs_harness.server.verify_access_token(token, resource=_RESOURCE_A)
    assert claims is not None

    await hs_harness.grants.delete_grant(claims["grant_id"])

    assert await hs_harness.server.verify_access_token(token, resource=_RESOURCE_A) is None


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("changes", [{"client_id": "other"}, {"aud": _RESOURCE_B}])
async def test_verify_access_token_returns_none_when_grant_disagrees_with_claims(
    hs_harness: _Harness, changes: dict[str, object]
) -> None:
    token = hs_harness.resign(await hs_harness.access_token(), **changes)
    resource = str(changes.get("aud", _RESOURCE_A))

    assert await hs_harness.server.verify_access_token(token, resource=resource) is None


def _padded_token(harness: _Harness, token: str, length: int) -> str:
    """Re-sign ``token`` with a filler claim so its length is the first one at or above ``length``."""
    padding = 0
    while True:
        padded = harness.resign(token, pad="a" * padding)
        if len(padded) >= length:
            return padded
        padding += 1


@pytest.mark.integration
@pytest.mark.asyncio
async def test_verify_access_token_accepts_token_of_exactly_the_length_bound_and_refuses_longer(
    hs_harness: _Harness,
) -> None:
    token = await hs_harness.access_token()
    at_bound = _padded_token(hs_harness, token, MAX_ACCESS_TOKEN_BYTES)
    over_bound = _padded_token(hs_harness, token, MAX_ACCESS_TOKEN_BYTES + 1)

    assert len(at_bound) == MAX_ACCESS_TOKEN_BYTES == 8192
    assert len(over_bound) > MAX_ACCESS_TOKEN_BYTES
    assert await hs_harness.server.verify_access_token(at_bound, resource=_RESOURCE_A) is not None
    assert await hs_harness.server.verify_access_token(over_bound, resource=_RESOURCE_A) is None


class _FailingGrantStore(InMemoryGrantStore):
    async def get_grant(self, grant_id: str) -> GrantRecord | None:
        raise RuntimeError("grant store down")


class _FailingClientStore(InMemoryClientStore):
    async def get_client(self, client_id: str) -> ClientRecord | None:
        raise RuntimeError("client store down")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_verify_access_token_propagates_grant_store_exception_unchanged() -> None:
    harness = _Harness(HS_SECRET, grants=_FailingGrantStore())
    token = harness.sign_access_token(await harness.grant())

    with pytest.raises(RuntimeError, match="grant store down"):
        await harness.server.verify_access_token(token, resource=_RESOURCE_A)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_verify_access_token_propagates_client_store_exception_unchanged() -> None:
    harness = _Harness(HS_SECRET, clients=_FailingClientStore())
    token = harness.sign_access_token(await harness.grant())

    with pytest.raises(RuntimeError, match="client store down"):
        await harness.server.verify_access_token(token, resource=_RESOURCE_A)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_verify_access_token_returns_none_for_missing_client(hs_harness: _Harness) -> None:
    token = await hs_harness.access_token()
    await hs_harness.clients.delete_client("c1")

    assert await hs_harness.server.verify_access_token(token, resource=_RESOURCE_A) is None


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["hs", "rs"])
async def test_verify_access_token_returns_none_for_disabled_client(
    mode: str, hs_harness: _Harness, rs_harness: _Harness
) -> None:
    harness = hs_harness if mode == "hs" else rs_harness
    token = await harness.access_token()
    assert await harness.server.verify_access_token(token, resource=_RESOURCE_A) is not None
    harness.clients.add(ClientRecord(client_id="c1", redirect_uris=["https://app.example.com/cb"], disabled=True))

    assert await harness.server.verify_access_token(token, resource=_RESOURCE_A) is None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_verify_access_token_raises_value_error_for_unconfigured_resource(hs_harness: _Harness) -> None:
    token = await hs_harness.access_token()

    with pytest.raises(ValueError, match="resource"):
        await hs_harness.server.verify_access_token(token, resource="https://unknown.example.com")


@pytest.mark.integration
@pytest.mark.asyncio
async def test_verify_access_token_returns_none_for_oversized_token_before_decoding(
    hs_harness: _Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(*_args: object) -> None:
        raise AssertionError("decoded an oversized token")

    monkeypatch.setattr("fastapi_oauth_server.tokens.decode_jwt", fail)

    assert await hs_harness.server.verify_access_token("a" * (MAX_ACCESS_TOKEN_BYTES + 1), resource=_RESOURCE_A) is None


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("token", ["", "garbage", "a.b.c"])
async def test_verify_access_token_returns_none_for_malformed_token(hs_harness: _Harness, token: str) -> None:
    assert await hs_harness.server.verify_access_token(token, resource=_RESOURCE_A) is None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_verify_access_token_hs256_mode_refuses_none_rs256_and_foreign_key_tokens(
    hs_harness: _Harness, rsa_key: rsa.RSAPrivateKey
) -> None:
    valid = decode_jwt(await hs_harness.access_token(), load_signing_key(HS_SECRET))
    assert valid is not None
    none_header = _b64(json.dumps({"alg": "none", "typ": "at+jwt"}).encode())
    none_token = f"{none_header}.{_b64(json.dumps(valid).encode())}."
    verify = hs_harness.server.verify_access_token

    assert await verify(none_token, resource=_RESOURCE_A) is None
    assert await verify(encode_jwt(valid, load_signing_key(rsa_key)), resource=_RESOURCE_A) is None
    assert await verify(encode_jwt(valid, load_signing_key("z" * 32)), resource=_RESOURCE_A) is None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_verify_access_token_rs256_mode_refuses_alg_none_token(
    rs_harness: _Harness, rsa_key: rsa.RSAPrivateKey
) -> None:
    valid = decode_jwt(await rs_harness.access_token(), load_signing_key(rsa_key))
    assert valid is not None
    none_header = _b64(json.dumps({"alg": "none", "typ": "at+jwt"}).encode())

    none_token = f"{none_header}.{_b64(json.dumps(valid).encode())}."

    assert await rs_harness.server.verify_access_token(none_token, resource=_RESOURCE_A) is None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_verify_access_token_rs256_mode_refuses_hs256_tokens_including_public_key_secret(
    rs_harness: _Harness, rsa_key: rsa.RSAPrivateKey
) -> None:
    valid = decode_jwt(await rs_harness.access_token(), load_signing_key(rsa_key))
    assert valid is not None
    public_pem = rsa_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    verify = rs_harness.server.verify_access_token

    assert await verify(encode_jwt(valid, load_signing_key(HS_SECRET)), resource=_RESOURCE_A) is None
    assert await verify(_forge({"alg": "HS256", "typ": "at+jwt"}, valid, public_pem), resource=_RESOURCE_A) is None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_verify_access_token_rs256_mode_accepts_token_and_serves_matching_jwks(
    rs_harness: _Harness, make_client: Callable[[FastAPI], httpx2.AsyncClient]
) -> None:
    token = await rs_harness.access_token()
    app = FastAPI()
    app.include_router(rs_harness.server.router)
    client = make_client(app)

    claims = await rs_harness.server.verify_access_token(token, resource=_RESOURCE_A)
    jwks = await client.get("/oauth/jwks.json")
    metadata = await client.get("/.well-known/oauth-authorization-server")

    assert claims is not None
    assert jwks.status_code == 200
    keys = jwks.json()["keys"]
    assert len(keys) == 1
    assert keys[0]["alg"] == "RS256"
    assert keys[0]["kid"] == json.loads(_unb64(token.split(".")[0]))["kid"]
    assert metadata.json()["jwks_uri"] == f"{_ISSUER}/oauth/jwks.json"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_serve_jwks_is_absent_in_hs256_mode(
    hs_harness: _Harness, make_client: Callable[[FastAPI], httpx2.AsyncClient]
) -> None:
    app = FastAPI()
    app.include_router(hs_harness.server.router)

    response = await make_client(app).get("/oauth/jwks.json")

    assert response.status_code == 404


@pytest.mark.integration
@pytest.mark.asyncio
async def test_verify_access_token_keeps_two_grants_for_two_resources(hs_harness: _Harness) -> None:
    token_a = await hs_harness.access_token(_RESOURCE_A)
    token_b = await hs_harness.access_token(_RESOURCE_B)
    verify = hs_harness.server.verify_access_token

    claims_a = await verify(token_a, resource=_RESOURCE_A)
    claims_b = await verify(token_b, resource=_RESOURCE_B)

    assert claims_a is not None
    assert claims_b is not None
    assert claims_a["grant_id"] != claims_b["grant_id"]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_verify_access_token_survives_second_authorization_of_same_tuple(
    hs_harness: _Harness,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    http = make_client(hs_harness.app)
    first = await _flow_tokens(hs_harness, http, issue_code, exchange_code)
    second = await _flow_tokens(hs_harness, http, issue_code, exchange_code)
    verify = hs_harness.server.verify_access_token

    first_claims = await verify(str(first["access_token"]), resource=_RESOURCE_A)
    second_claims = await verify(str(second["access_token"]), resource=_RESOURCE_A)
    assert first_claims is not None
    assert second_claims is not None
    assert first_claims["grant_id"] == second_claims["grant_id"]
    first_refresh = await hs_harness.grants.get_refresh_token(hash_token(str(first["refresh_token"])))
    second_refresh = await hs_harness.grants.get_refresh_token(hash_token(str(second["refresh_token"])))
    assert first_refresh is not None
    assert second_refresh is not None
    assert first_refresh.family_id != second_refresh.family_id
    assert first_refresh.used_at is None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_verify_access_token_uses_client_id_as_subject_for_grant_without_user(hs_harness: _Harness) -> None:
    grant = await hs_harness.grant(user_id=None)
    token = hs_harness.sign_access_token(grant)

    claims = await hs_harness.server.verify_access_token(token, resource=_RESOURCE_A)

    stored = await hs_harness.grants.get_grant(grant.grant_id)
    assert stored is not None
    assert stored.user_id is None
    assert claims is not None
    assert claims["sub"] == "c1"
    assert claims["sub_type"] == SubjectType.CLIENT


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("deletion", ["revocation", "refresh_reuse"])
async def test_verify_access_token_reauthorized_tuple_returns_none(
    deletion: str,
    hs_harness: _Harness,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    http = make_client(hs_harness.app)
    old_tokens = await _flow_tokens(hs_harness, http, issue_code, exchange_code)
    old_access = str(old_tokens["access_token"])
    old_claims = await hs_harness.server.verify_access_token(old_access, resource=_RESOURCE_A)
    assert old_claims is not None
    old_grant_id = old_claims["grant_id"]
    form = {"client_id": "c1"}
    if deletion == "revocation":
        await http.post("/oauth/revoke", data={**form, "token": str(old_tokens["refresh_token"])})
    else:
        refresh = {**form, "grant_type": "refresh_token", "refresh_token": str(old_tokens["refresh_token"])}
        assert (await http.post("/oauth/token", data=refresh)).status_code == 200
        assert (await http.post("/oauth/token", data=refresh)).status_code == 400
    assert await hs_harness.grants.get_grant(str(old_grant_id)) is None

    new_access = str((await _flow_tokens(hs_harness, http, issue_code, exchange_code))["access_token"])

    new_claims = await hs_harness.server.verify_access_token(new_access, resource=_RESOURCE_A)
    assert new_claims is not None
    assert new_claims["grant_id"] != old_grant_id
    assert await hs_harness.server.verify_access_token(old_access, resource=_RESOURCE_A) is None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_verify_access_token_parses_no_pem_after_configuration(
    monkeypatch: pytest.MonkeyPatch,
    rsa_key: rsa.RSAPrivateKey,
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    harness = _Harness(_pem(rsa_key)).attach_flow(make_client, issue_code, exchange_code)
    token = await harness.access_token()
    calls: list[object] = []
    real_load = serialization.load_pem_private_key

    def counting_load(data: bytes, password: bytes | None = None) -> PrivateKeyTypes:
        calls.append(data)
        return real_load(data, password=password)

    monkeypatch.setattr(serialization, "load_pem_private_key", counting_load)

    for _ in range(5):
        assert await harness.server.verify_access_token(token, resource=_RESOURCE_A) is not None
    await harness.access_token()

    assert calls == []


def _nested_header_token(depth: int = 3000) -> str:
    header = _b64(b"[" * depth)
    token = f"{header}.{_b64(b'{}')}.{_b64(b'sig')}"
    assert len(token) < 8 * 1024
    return token


@pytest.mark.unit
def test_decode_jwt_returns_none_when_json_parser_exceeds_recursion_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    def too_deep(data: object) -> object:
        raise RecursionError

    monkeypatch.setattr(crypto.json, "loads", too_deep)
    key = load_signing_key(HS_SECRET)

    assert decode_jwt(encode_jwt(CLAIMS, key), key) is None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_verify_access_token_returns_none_for_deeply_nested_header(hs_harness: _Harness) -> None:
    result = await hs_harness.server.verify_access_token(_nested_header_token(), resource=_RESOURCE_A)

    assert result is None


@pytest.mark.integration
@pytest.mark.asyncio
async def test_serve_jwks_sends_no_store_cache_control(
    rs_harness: _Harness, make_client: Callable[[FastAPI], httpx2.AsyncClient]
) -> None:
    app = FastAPI()
    app.include_router(rs_harness.server.router)

    response = await make_client(app).get("/oauth/jwks.json")

    assert response.headers["cache-control"] == "no-store"


@pytest.mark.unit
@pytest.mark.parametrize("mangle", [lambda sig: sig + "!!", lambda sig: "\n" + sig, lambda sig: sig + "="])
def test_decode_jwt_rejects_signature_with_stray_characters(mangle: Callable[[str], str]) -> None:
    key = load_signing_key(HS_SECRET)
    header, payload, signature = encode_jwt(CLAIMS, key).split(".")

    assert decode_jwt(f"{header}.{payload}.{mangle(signature)}", key) is None


@pytest.mark.unit
def test_decode_jwt_rejects_non_canonical_signature_trailing_bits() -> None:
    key = load_signing_key(HS_SECRET)
    header, payload, signature = encode_jwt(CLAIMS, key).split(".")
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    # A 32-byte signature encodes to 43 characters whose last one carries 2 unused bits.
    altered = (
        signature[:-1] + alphabet[(alphabet.index(signature[-1]) + 1) % 4 + alphabet.index(signature[-1]) // 4 * 4]
    )

    assert altered != signature
    assert decode_jwt(f"{header}.{payload}.{altered}", key) is None


@pytest.mark.unit
def test_key_algorithm_selects_rs256_for_any_private_key_armor() -> None:
    for label in ("EC PRIVATE KEY", "OPENSSH PRIVATE KEY", "ENCRYPTED PRIVATE KEY"):
        assert key_algorithm(f"-----BEGIN {label}-----\nx\n-----END {label}-----") == "RS256"


@pytest.mark.unit
def test_load_signing_key_raises_value_error_for_encrypted_pem(rsa_key: rsa.RSAPrivateKey) -> None:
    pem = rsa_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(b"pw"),
    )

    with pytest.raises(ValueError):
        load_signing_key(pem)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_verify_access_token_returns_none_for_multibyte_token_over_the_byte_bound(
    hs_harness: _Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(*_args: object) -> None:
        raise AssertionError("decoded an oversized token")

    monkeypatch.setattr("fastapi_oauth_server.tokens.decode_jwt", fail)
    token = "\u00e9" * (MAX_ACCESS_TOKEN_BYTES // 2 + 1)

    assert len(token) < MAX_ACCESS_TOKEN_BYTES
    assert len(token.encode()) > MAX_ACCESS_TOKEN_BYTES
    assert await hs_harness.server.verify_access_token(token, resource=_RESOURCE_A) is None


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("sub_type", [None, "", "admin", "USER", 1])
async def test_verify_access_token_rejects_missing_or_unknown_subject_type(
    hs_harness: _Harness, sub_type: object
) -> None:
    token = await hs_harness.access_token()
    claims = decode_jwt(token, load_signing_key(hs_harness.signing_key))
    assert claims is not None
    del claims["sub_type"]
    if sub_type is not None:
        claims["sub_type"] = sub_type
    forged = encode_jwt(claims, load_signing_key(hs_harness.signing_key))

    assert await hs_harness.server.verify_access_token(forged, resource=_RESOURCE_A) is None
