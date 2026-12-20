"""Tests for the documentation: the quickstart runs, the reference covers every public symbol, and pages hold."""

import ast
import hashlib
import inspect
import itertools
import re
import subprocess
import sys
import tomllib
from collections.abc import AsyncGenerator, Awaitable, Callable
from datetime import datetime, timedelta
from pathlib import Path

import httpx2
import pytest
import pytest_asyncio
from fastapi import FastAPI

import fastapi_oauth_server
from fastapi_oauth_server import ClientRecord, InMemoryClientStore, LifetimeConfig, OAuthServer
from fastapi_oauth_server.crypto import hash_token

ROOT = Path(__file__).resolve().parent.parent
PACKAGE_DIR = ROOT / "fastapi_oauth_server"
ISSUER = "https://auth.example.com"
REDIRECT = "https://client.example.com/callback"
SESSION = {"cookie": "session_user=u1"}
EXPECTED_SYMBOL_COUNT = 36
QUICKSTART_SHA256 = "17994fca3ae9954cacd03db45c6b2c952bd525168753bfbf611ae4286fab8933"


def _read(relative: str) -> str:
    return (ROOT / relative).read_text()


def _python_blocks(markdown: str) -> list[str]:
    return re.findall(r"```python\n(.*?)```", markdown, flags=re.DOTALL)


def _attribute_docstrings() -> dict[str, str]:
    """Collect the string literals that follow a module-level assignment, keyed by the assigned name."""
    found: dict[str, str] = {}
    for path in PACKAGE_DIR.glob("*.py"):
        body = ast.parse(path.read_text()).body
        for node, following in itertools.pairwise(body):
            if not (isinstance(following, ast.Expr) and isinstance(following.value, ast.Constant)):
                continue
            if not isinstance(following.value.value, str):
                continue
            if isinstance(node, ast.Assign):
                names = [target.id for target in node.targets if isinstance(target, ast.Name)]
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                names = [node.target.id]
            else:
                continue
            for name in names:
                found[name] = following.value.value
    return found


def _docstring_summary(name: str) -> str | None:
    symbol = getattr(fastapi_oauth_server, name)
    if inspect.isclass(symbol) or inspect.isfunction(symbol):
        doc = inspect.getdoc(symbol)
    else:
        doc = _attribute_docstrings().get(name)
    return doc.strip().splitlines()[0] if doc and doc.strip() else None


def _mode_table_rows() -> list[str]:
    guide = _read("docs/guide.md")
    section = re.search(r"^## Modes and registration paths\s*$(.*?)(?=^## |\Z)", guide, flags=re.DOTALL | re.MULTILINE)
    assert section is not None
    return [line for line in section.group(1).splitlines() if line.startswith("|")]


def _reference_section(name: str) -> str | None:
    text = _read("docs/reference.md")
    match = re.search(rf"^#+ `?{re.escape(name)}`?\s*$(.*?)(?=^#+ |\Z)", text, flags=re.DOTALL | re.MULTILINE)
    return match.group(1) if match else None


@pytest.fixture(name="quickstart")
def quickstart_fixture(monkeypatch: pytest.MonkeyPatch) -> dict[str, object]:
    blocks = _python_blocks(_read("docs/quickstart.md"))
    assert len(blocks) == 1
    monkeypatch.setenv("OAUTH_SIGNING_KEY", "q" * 48)
    namespace: dict[str, object] = {"__name__": "quickstart"}
    exec(compile(blocks[0], "docs/quickstart.md", "exec"), namespace)  # runs the documented block unedited
    return namespace


@pytest_asyncio.fixture(name="quickstart_http")
async def quickstart_http_fixture(quickstart: dict[str, object]) -> AsyncGenerator[httpx2.AsyncClient]:
    app = quickstart["app"]
    assert isinstance(app, FastAPI)
    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url=ISSUER) as http:
        yield http


@pytest.mark.integration
@pytest.mark.asyncio
async def test_quickstart_serves_metadata_for_its_issuer(quickstart_http: httpx2.AsyncClient) -> None:
    response = await quickstart_http.get("/.well-known/oauth-authorization-server")

    assert response.status_code == 200
    assert response.json()["issuer"] == ISSUER
    assert response.json()["registration_endpoint"] == f"{ISSUER}/oauth/register"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_quickstart_completes_full_flow_with_default_lifetimes(
    quickstart: dict[str, object],
    quickstart_http: httpx2.AsyncClient,
    frozen_clock: list[datetime],
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    registered = await quickstart_http.post(
        "/oauth/register",
        json={"redirect_uris": [REDIRECT], "client_name": "Quickstart client", "token_endpoint_auth_method": "none"},
    )
    assert registered.status_code == 201
    client_id = registered.json()["client_id"]

    code, verifier = await issue_code(quickstart_http, client_id, redirect_uri=REDIRECT, headers=SESSION)
    tokens = await exchange_code(quickstart_http, code, verifier, client_id, redirect_uri=REDIRECT)

    assert tokens.status_code == 200
    body = tokens.json()
    assert body["expires_in"] == 3600
    verify = quickstart["verify"]
    assert callable(verify)
    claims = await verify(body["access_token"])
    assert claims is not None
    assert claims["sub"] == "u1"
    assert claims["exp"] - claims["iat"] == 3600
    oauth = quickstart["oauth"]
    assert isinstance(oauth, OAuthServer)
    refresh = await oauth.settings.grant_store.get_refresh_token(hash_token(body["refresh_token"]))
    assert refresh is not None
    assert refresh.expires_at - frozen_clock[0] == timedelta(days=30)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_lifetime_config_with_ten_minute_access_token_yields_expires_in_600(
    make_app: Callable[..., FastAPI],
    make_client: Callable[[FastAPI], httpx2.AsyncClient],
    issue_code: Callable[..., Awaitable[tuple[str, str]]],
    exchange_code: Callable[..., Awaitable[httpx2.Response]],
) -> None:
    clients = InMemoryClientStore()
    clients.add(ClientRecord(client_id="c1", redirect_uris=[REDIRECT]))
    app = make_app(client_store=clients, lifetimes=LifetimeConfig(access_token=timedelta(minutes=10)))
    http = make_client(app)

    code, verifier = await issue_code(http, "c1", redirect_uri=REDIRECT)
    tokens = await exchange_code(http, code, verifier, "c1", redirect_uri=REDIRECT)

    assert tokens.json()["expires_in"] == 600


@pytest.mark.unit
def test_all_has_the_expected_number_of_public_symbols() -> None:
    assert len(fastapi_oauth_server.__all__) == EXPECTED_SYMBOL_COUNT


@pytest.mark.unit
@pytest.mark.parametrize("name", fastapi_oauth_server.__all__)
def test_public_symbol_has_docstring_and_reference_entry_with_python_example(name: str) -> None:
    summary = _docstring_summary(name)
    section = _reference_section(name)

    assert summary is not None
    assert section is not None
    assert summary in section
    assert _python_blocks(section)


@pytest.mark.unit
@pytest.mark.parametrize("heading", ["Features", "Why fastapi-oauth-server", "What It Does Not Do"])
def test_readme_bullets_are_two_lines_or_fewer_and_link_docs(heading: str) -> None:
    readme = _read("README.md")
    match = re.search(rf"^## {re.escape(heading)}\s*$(.*?)(?=^## |\Z)", readme, flags=re.DOTALL | re.MULTILINE)
    assert match is not None
    bullets: list[list[str]] = []
    for line in match.group(1).splitlines():
        if line.startswith("- "):
            bullets.append([line])
        elif line.strip() and bullets and not line.startswith("**Status"):
            bullets[-1].append(line)

    assert bullets
    assert all(len(bullet) <= 2 for bullet in bullets)
    assert all("docs/" in " ".join(bullet) for bullet in bullets)


@pytest.mark.unit
def test_guide_has_one_mode_table_stating_separate_service_revocation_latency() -> None:
    guide = _read("docs/guide.md")
    section = re.search(r"^## Modes and registration paths\s*$(.*?)(?=^## |\Z)", guide, flags=re.DOTALL | re.MULTILINE)
    assert section is not None
    rows = [line for line in section.group(1).splitlines() if line.startswith("|")]
    separate = [row for row in rows if row.startswith("| Separate-service")]

    assert len([line for line in rows if set(line) <= set("|- ")]) == 1
    for path in ("Same-origin", "Separate-service", "Pre-registered", "Dynamic", "Client metadata documents"):
        assert any(row.startswith(f"| {path} ") for row in rows)
    assert len(separate) == 1
    assert "revocation latency equals the access-token lifetime" in separate[0].lower()


@pytest.mark.unit
def test_quickstart_page_is_unchanged_from_the_pinned_digest() -> None:
    digest = hashlib.sha256((ROOT / "docs/quickstart.md").read_bytes()).hexdigest()

    assert digest == QUICKSTART_SHA256


@pytest.mark.unit
def test_docs_pages_do_not_claim_the_package_has_no_release() -> None:
    pages = sorted((ROOT / "docs").glob("*.md"))

    assert pages
    assert [page.name for page in pages if "no release" in page.read_text().lower()] == []


@pytest.mark.unit
def test_readme_first_paragraph_names_rest_apis_and_mcp_clients() -> None:
    paragraph = re.search(r"^# .*?\n\n(?:\[!\[.*?\n\n)?(.+?)\n\n", _read("README.md"), flags=re.DOTALL)

    assert paragraph is not None
    assert "REST APIs" in paragraph.group(1)
    assert "MCP clients" in paragraph.group(1)


@pytest.mark.unit
@pytest.mark.parametrize(
    ("label", "statements"),
    [
        (
            "Authorization code",
            (
                "A user is present",
                "Issues a refresh token when the client holds `refresh_token`.",
                "The client selects a resource with `resource`.",
                "Needs one to ten redirect URIs.",
            ),
        ),
        (
            "Client credentials",
            (
                "No user is present",
                "Never issues a refresh token.",
                "The client selects a resource with `resource`, or the only configured one.",
                "Needs no redirect URI.",
            ),
        ),
    ],
)
def test_guide_grant_row_states_user_refresh_resource_and_redirects(label: str, statements: tuple[str, ...]) -> None:
    rows = [row for row in _mode_table_rows() if row.startswith(f"| {label} |")]

    assert len(rows) == 1
    for statement in statements:
        assert statement in rows[0]


@pytest.mark.unit
@pytest.mark.parametrize(
    ("row_start", "statement"),
    [
        (
            "| `dynamic_registration` |",
            "Defaults to on when `consent_url` and `current_user` are set, off when they are not.",
        ),
        ("| `client_metadata` |", "Needs `consent_url` and `current_user`."),
        ("| `approve_grant` |", "Needs `consent_url` and `current_user`."),
        ("| `error_page` |", "Needs `consent_url` and `current_user`."),
        ("| `on_replay` |", "Needs `consent_url` and `current_user`."),
        ("| `on_client_registered` |", "Needs `dynamic_registration`."),
        ("| `approve_registration` |", "Needs `dynamic_registration` or `client_metadata`."),
        ("| Client credentials only |", "Omit `consent_url` and `current_user`"),
    ],
)
def test_guide_configuration_row_states_its_dependency(row_start: str, statement: str) -> None:
    lines = _read("docs/guide.md").splitlines()
    rows = [line for line in lines if line.startswith(row_start) and ("| no |" in line or "| Mode |" in line)]

    assert len(rows) == 1
    assert statement in rows[0]


@pytest.mark.unit
def test_guide_mode_table_keeps_one_separator_and_the_signing_row() -> None:
    rows = _mode_table_rows()

    assert len([line for line in rows if set(line) <= set("|- ")]) == 1
    assert len([row for row in rows if row.startswith("| RS256 signing |")]) == 1


@pytest.mark.unit
def test_guide_states_client_store_schemas_accept_empty_redirect_uris_and_registration_needs_one() -> None:
    guide = " ".join(_read("docs/guide.md").split())

    assert "must accept an empty `redirect_uris` list" in guide
    assert "a registration still requires at least one redirect URI" in guide


@pytest.mark.unit
@pytest.mark.parametrize(
    ("name", "member"),
    [
        ("OAuthServer", "require_token"),
        ("OAuthServer", "protected_resource_metadata"),
        ("ClientStore", "grant_types_in_use"),
        ("ClientStore", "CLIENT_CREDENTIALS"),
        ("GrantType", "CLIENT_CREDENTIALS"),
        ("ErrorCode", "INVALID_TOKEN"),
        ("ErrorCode", "INSUFFICIENT_SCOPE"),
    ],
)
def test_reference_entry_shows_new_member_in_a_python_block(name: str, member: str) -> None:
    section = _reference_section(name)

    assert section is not None
    assert any(member in block for block in _python_blocks(section))


@pytest.mark.unit
def test_guide_store_section_lists_three_tables_with_atomic_operations() -> None:
    guide = _read("docs/guide.md")
    section = re.search(r"^## Stores\s*$(.*?)(?=^## |\Z)", guide, flags=re.DOTALL | re.MULTILINE)
    assert section is not None
    rows = [line for line in section.group(1).splitlines() if line.startswith("| `")]
    expected = {
        "clients": "create_client",
        "grants": "upsert_grant",
        "refresh_tokens": "mark_refresh_token_used",
    }

    assert [row.split("|")[1].strip() for row in rows] == [f"`{name}`" for name in expected]
    for row, operation in zip(rows, expected.values(), strict=True):
        assert operation in row
    assert "delete_grant" in section.group(1)
    assert "claimed = false" in section.group(1)


@pytest.mark.unit
def test_guide_states_ephemeral_store_must_not_evict_and_in_memory_stores_are_for_development() -> None:
    guide = _read("docs/guide.md")

    assert "must not be evicted before their TTL" in guide
    assert "maxmemory-policy noeviction" in guide
    assert "for development and single-process use" in guide


@pytest.mark.unit
def test_protocol_page_names_the_protocol_revision() -> None:
    protocol = _read("docs/protocol.md")

    assert "2026-07-28" in protocol
    assert "draft **-03** (`draft-ietf-oauth-client-id-metadata-document-03`)" in protocol
    assert "draft **-00**" not in protocol


@pytest.mark.unit
def test_changelog_keeps_breaking_rule_and_every_breaking_entry_has_migration_and_link() -> None:
    changelog = _read("CHANGELOG.md")
    rule = "Every breaking change is marked **BREAKING** and carries a migration line and a PR link."
    section = ""
    entries: list[tuple[str, str]] = []
    for line in changelog.splitlines():
        if line.startswith("## "):
            section = line
        elif "**BREAKING" in line and line != rule:
            entries.append((section, line))

    assert rule in changelog
    assert entries
    for section, entry in entries:
        assert re.search(r"[Mm]igration", entry)
        link = r"(pull|issues)" if section.startswith("## [Unreleased]") else "pull"
        assert re.search(rf"https://github\.com/\S+/{link}/\d+", entry)


@pytest.mark.unit
def test_changelog_0_1_0_holds_breaking_entry_naming_client_record_and_redirect_uris() -> None:
    changelog = _read("CHANGELOG.md")
    section = re.search(r"^## \[0\.1\.0\][^\n]*$(.*?)(?=^## \[|\Z)", changelog, flags=re.DOTALL | re.MULTILINE)
    assert section is not None

    entries = [line for line in section.group(1).splitlines() if "**BREAKING**" in line]

    assert any("`ClientRecord" in entry and "`redirect_uris`" in entry for entry in entries)


@pytest.mark.unit
def test_pyproject_requires_only_fastapi_and_pydantic_and_declares_extras() -> None:
    project = tomllib.loads(_read("pyproject.toml"))["project"]
    required = {re.split(r"[<>=!~;\[\s]", dependency, maxsplit=1)[0] for dependency in project["dependencies"]}

    assert required == {"fastapi", "pydantic"}
    assert {"redis", "cimd", "rs256"} <= set(project["optional-dependencies"])


@pytest.mark.unit
def test_package_imports_without_optional_extras_installed() -> None:
    code = (
        "import sys\n"
        "for name in ('httpx', 'redis', 'cryptography'):\n"
        "    sys.modules[name] = None\n"
        "import fastapi_oauth_server\n"
        "assert fastapi_oauth_server.OAuthServer\n"
    )

    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=ROOT, check=False)

    assert result.returncode == 0, result.stderr


MOVED_EDGE_CASE_SENTINELS = (
    "The scope ceiling is the client's `scope` tokens",
    "share one `grant_id`",
    "so it never advertises the grant",
    "`Set-Cookie`, and `Location` headers are dropped",
    "an extra protected field beside the ones above",
)


@pytest.mark.unit
def test_protocol_page_holds_moved_machine_client_and_hook_edge_cases() -> None:
    protocol = _read("docs/protocol.md")
    guide = _read("docs/guide.md")

    missing = [phrase for phrase in MOVED_EDGE_CASE_SENTINELS if phrase not in protocol]
    duplicated = [phrase for phrase in MOVED_EDGE_CASE_SENTINELS if phrase in guide]

    assert missing == []
    assert duplicated == []


def _heading_slugs(markdown: str) -> set[str]:
    without_fences = re.sub(r"```.*?```", "", markdown, flags=re.DOTALL)
    slugs = set()
    for title in re.findall(r"^#{1,6}\s+(.+?)\s*#*\s*$", without_fences, flags=re.MULTILINE):
        slug = re.sub(r"[^\w\- ]", "", title.lower()).replace(" ", "-")
        candidate, suffix = slug, 0
        while candidate in slugs:
            suffix += 1
            candidate = f"{slug}-{suffix}"
        slugs.add(candidate)
    return slugs


@pytest.mark.unit
def test_heading_slugs_suffix_duplicate_headings_like_github() -> None:
    markdown = "## A\n\ntext\n\n```\n## A\n```\n\n## A\n"

    assert _heading_slugs(markdown) == {"a", "a-1"}


@pytest.mark.unit
@pytest.mark.parametrize(
    ("page", "heading", "phrase"),
    [
        ("docs/guide.md", "### approve_registration", "HTTPS document URL"),
        ("docs/guide.md", "### approve_registration", "opaque generated id"),
        ("docs/guide.md", "### Machine clients", "configure `scopes`"),
        ("docs/protocol.md", "### Client credentials grant", "before `normalize_scope` runs"),
        ("docs/protocol.md", "### Hook refusals", "answers as a refused document does"),
        ("docs/protocol.md", "### Registration approval", "answers as a refused document does"),
    ],
)
def test_docs_keep_task_guidance_dropped_by_the_move(page: str, heading: str, phrase: str) -> None:
    text = _read(page)
    match = re.search(rf"^{re.escape(heading)}\s*$(.*?)(?=^#{{2,3}} |\Z)", text, flags=re.DOTALL | re.MULTILINE)

    assert match is not None
    assert phrase in " ".join(match.group(1).split())


@pytest.mark.unit
def test_docs_links_resolve_to_headings() -> None:
    pages = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]
    unresolved = []
    for page in pages:
        for target, fragment in re.findall(r"\]\(([\w./-]*\.md)?#([^)\s]+)\)", page.read_text()):
            target_page = (page.parent / target).resolve() if target else page
            if fragment not in _heading_slugs(target_page.read_text()):
                unresolved.append(f"{page.name} -> {target}#{fragment}")

    assert unresolved == []
