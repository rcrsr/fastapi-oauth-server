"""Tests for redirect URI rules and redirect building."""

from urllib.parse import parse_qsl, urlsplit

import pytest

from fastapi_oauth_server.constants import ErrorCode
from fastapi_oauth_server.errors import OAuthError
from fastapi_oauth_server.redirects import (
    build_redirect,
    redirect_uri_matches,
    validate_redirect_uri,
    validate_registered_redirect_uris,
)


@pytest.mark.unit
@pytest.mark.parametrize(
    "uri",
    [
        "https://app.example.com/cb",
        "https://app.example.com/cb?x=1",
        "http://localhost:8080/cb",
        "http://127.0.0.1/cb",
        "http://[::1]:3000/cb",
    ],
)
def test_validate_redirect_uri_accepts_allowed_uris(uri: str) -> None:
    assert validate_redirect_uri(uri) == uri


@pytest.mark.unit
@pytest.mark.parametrize(
    "uri",
    [
        "javascript:alert(1)",
        "http://app.example.com/cb",
        "ftp://app.example.com/cb",
        "https://app.example.com/cb#frag",
        "https://app.example.com/cb#",
        "https://user:pw@app.example.com/cb",
        "https://user@app.example.com/cb",
        "https://app.example.com/cb?code=x",
        "https://app.example.com/cb?a=1&state=x",
        "https://app.example.com/cb?iss=x",
        "https://app.example.com/cb?error=x",
        "https://app.example.com/cb?error_description=x",
        "https://app.example.com/cb?%63ode=x",
        "https://app.example.com/cb?st%61te=x",
        "https://app.example.com/cb?err%6Fr_description=x",
        "https://app.example.com/cb?code",
        "https://app.example.com/c b",
        "https://app.example.com\\@evil.example.com/cb",
        "https://app.example.com/cb\\x",
        "https://app.example.com/cb\x00",
        "https://app.example.com/cb\t",
        "https://app.example.com/cb\u00a0",
        "http://localhost/c b",
        "https://app.example.com:bad/cb",
        "https:///cb",
        "",
        "/relative",
    ],
)
def test_validate_redirect_uri_refuses_unsafe_uris(uri: str) -> None:
    with pytest.raises(OAuthError) as raised:
        validate_redirect_uri(uri)

    assert raised.value.code == ErrorCode.INVALID_REDIRECT_URI


@pytest.mark.unit
def test_validate_redirect_uri_refuses_non_string() -> None:
    with pytest.raises(OAuthError):
        validate_redirect_uri(42)


@pytest.mark.unit
def test_validate_registered_redirect_uris_keeps_uris_as_sent() -> None:
    uris = ["https://a.example.com/cb", "http://localhost:1/cb"]

    assert validate_registered_redirect_uris(uris) == uris


@pytest.mark.unit
@pytest.mark.parametrize(
    "value",
    ["https://a.example.com/cb", [], None, ("https://a.example.com/cb",), [1], ["https://a.example.com/cb", "bad"]],
)
def test_validate_registered_redirect_uris_refuses_bad_shape(value: object) -> None:
    with pytest.raises(OAuthError) as raised:
        validate_registered_redirect_uris(value)

    assert raised.value.code == ErrorCode.INVALID_REDIRECT_URI


@pytest.mark.unit
def test_validate_registered_redirect_uris_bounds_entry_count() -> None:
    ten = [f"https://a.example.com/{i}" for i in range(10)]

    assert validate_registered_redirect_uris(ten) == ten
    with pytest.raises(OAuthError):
        validate_registered_redirect_uris([*ten, "https://a.example.com/10"])


@pytest.mark.unit
def test_redirect_uri_matches_requires_exact_equality_for_https() -> None:
    registered = ["https://app.example.com:8080/cb"]

    assert redirect_uri_matches("https://app.example.com:8080/cb", registered)
    assert not redirect_uri_matches("https://app.example.com:9090/cb", registered)
    assert not redirect_uri_matches("https://app.example.com:8080/cb/", registered)


@pytest.mark.unit
@pytest.mark.parametrize("host", ["localhost", "127.0.0.1", "[::1]"])
def test_redirect_uri_matches_ignores_port_on_loopback_http(host: str) -> None:
    registered = [f"http://{host}:8080/cb"]

    assert redirect_uri_matches(f"http://{host}:9090/cb", registered)
    assert redirect_uri_matches(f"http://{host}/cb", registered)


@pytest.mark.unit
def test_redirect_uri_matches_still_compares_host_path_and_query_on_loopback() -> None:
    registered = ["http://localhost:8080/cb?x=1"]

    assert not redirect_uri_matches("http://127.0.0.1:8080/cb?x=1", registered)
    assert not redirect_uri_matches("http://localhost:9090/other?x=1", registered)
    assert not redirect_uri_matches("http://localhost:9090/cb?x=2", registered)
    assert not redirect_uri_matches("https://localhost:9090/cb?x=1", registered)


@pytest.mark.unit
@pytest.mark.parametrize(
    "requested", ["http://localhost:9090/cb#frag", "http://localhost:9090/cb#", "http://LOCALHOST:9090/cb#x"]
)
def test_redirect_uri_matches_refuses_loopback_uri_with_fragment(requested: str) -> None:
    assert not redirect_uri_matches(requested, ["http://localhost:8080/cb"])
    assert not redirect_uri_matches("http://localhost:8080/cb", [requested])


@pytest.mark.unit
def test_redirect_uri_matches_refuses_loopback_uri_with_backslash() -> None:
    requested = "http://localhost:9090\\@evil.example.com/cb"

    assert not redirect_uri_matches(requested, ["http://localhost:8080\\@evil.example.com/cb"])
    assert not redirect_uri_matches("http://localhost:8080/cb", [requested])


@pytest.mark.unit
def test_redirect_uri_matches_folds_host_case_on_loopback() -> None:
    assert redirect_uri_matches("http://LOCALHOST:9090/cb", ["http://localhost:8080/cb"])


@pytest.mark.unit
def test_build_redirect_appends_code_after_validated_query() -> None:
    uri = validate_redirect_uri("https://app.example.com/cb?x=1")

    built = build_redirect(uri, {"code": "abc"})

    assert parse_qsl(urlsplit(built).query) == [("x", "1"), ("code", "abc")]


@pytest.mark.unit
def test_redirect_uri_matches_refuses_malformed_port_on_loopback() -> None:
    assert not redirect_uri_matches("http://localhost:bad/cb", ["http://localhost:8080/cb"])


@pytest.mark.unit
def test_build_redirect_keeps_existing_query_without_second_question_mark() -> None:
    url = build_redirect("https://app.example.com/cb?tenant=a", {"code": "c1", "iss": "https://auth.example.com"})

    assert url.count("?") == 1
    assert parse_qsl(urlsplit(url).query) == [
        ("tenant", "a"),
        ("code", "c1"),
        ("iss", "https://auth.example.com"),
    ]


@pytest.mark.unit
def test_build_redirect_starts_query_when_base_has_none() -> None:
    assert build_redirect("https://app.example.com/cb", {"code": "c1"}) == "https://app.example.com/cb?code=c1"


@pytest.mark.unit
def test_build_redirect_encodes_reserved_characters_in_state() -> None:
    state = "a b&c=d?e#f/g+h"

    url = build_redirect("https://app.example.com/cb", {"state": state})

    assert "#" not in url
    assert url.count("&") == 0
    assert parse_qsl(urlsplit(url).query) == [("state", state)]
