# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

fastapi-oauth-server is an embedded OAuth 2.1 authorization server for FastAPI apps. It will own authorization-server metadata, client registration, the authorize and token endpoints, refresh rotation, revocation, and an access-token verification function. The package is pre-alpha: it holds the toolchain and no endpoint yet.

Its sibling `fastapi-mcp-router` is the resource server and the reference for conventions. Neither package imports the other; they connect through plain values (issuer URL, resource URL, a verification callable).

## Commands

```bash
# Run all tests (includes coverage, enforces 80% minimum)
uv run pytest

# Run a single test
uv run pytest tests/test_version.py::test_package_version_matches_pyproject -v

# Run tests by marker
uv run pytest -m unit
uv run pytest -m integration

# Run tests without coverage (faster iteration)
uv run pytest --no-cov

# Build package
uv run python -m build

# Lint, format, type check, import boundaries, module length (same commands CI runs)
uv run ruff check . && uv run ruff format --check . && uv run ty check . \
  && uv run tach check --exact && bash scripts/check-module-length.sh

# Install git hooks (once per clone)
uv run lefthook install
```

No Makefile exists. The venv is managed by `uv`; use `uv run` to execute commands.

Git hooks in `lefthook.yml` run the same checks as CI: lint, format, boundaries, and module length on commit, a conventional commit prefix, and ty and tests on push.

## Architecture

`tach.toml` is the source of truth for allowed imports; change it in the same PR as the code. Keep `fastapi_oauth_server/` flat: no sub-packages, no `utils`/`helpers` modules; put code in the module that owns the concern. Complexity, module length (1,500 lines), and `typing.Any` are capped by ruff and `scripts/check-module-length.sh`: split code instead of adding `# noqa` or raising a cap.

- **_version.py**: the package version; `tests/test_version.py` fails when it differs from `pyproject.toml`.
- **__init__.py**: the public API; every public symbol is imported here and listed in `__all__`.

Add each new module to this list and to `tach.toml` when it is created.

## Key Patterns

- New opt-in features take one argument, derive other settings, raise `ValueError` on bad config, export typed identifier strings as constants, and leave the quickstart unchanged (`conduct/adr/ADR-0001-developer-experience-as-product-priority.md`).
- Exception: spec-mandated security checks default on and have no off switch: PKCE `S256`, exact redirect matching, refresh rotation, and the CIMD (Client ID Metadata Document) fetch protections.
- `typing.Any` is banned in package code. Model OAuth metadata and claims with Pydantic, or `dict[str, object]` for open-ended JSON objects.
- Never return internal exception text to clients; return the RFC error code with a fixed description and log the text server-side.
- The issuer and endpoint URLs come from configuration, never from `Host` or `X-Forwarded-*` headers.
- Never log tokens, client secrets, authorization codes, or PKCE verifiers.
- Do not import `fastapi_mcp_router`, and do not modify the sibling repositories from this project.
- Required dependencies stay at `fastapi` and `pydantic`; anything else goes behind an extra.

## Testing

- Tests use pytest + pytest-asyncio.
- Integration tests use `httpx2.AsyncClient` with a per-test `FastAPI()` app.
- Tests use `@pytest.mark.unit` and `@pytest.mark.integration` markers.
- Async test functions use explicit `@pytest.mark.asyncio` decorator (`asyncio_mode = "auto"` is NOT configured).
- Write flat `test_verb_noun_scenario` functions (no test classes) and name fixtures with `@pytest.fixture(name=...)`.
- Bug fixes start with a failing regression test.
- Conformance: the official suite's authorization-server scenarios run from the first endpoint onward. `conformance/` does not exist yet; when added, its baseline of expected failures starts empty and stays empty.

## Changelog and Releases

- `CHANGELOG.md` follows Keep a Changelog; every breaking change is marked BREAKING with a migration line and a PR link.
- Commits use a conventional prefix (`feat`, `fix`, `docs`, `ci`, `test`, `chore`, `refactor`, `perf`, `build`, `release`), enforced by a hook.
- Releases follow `.github/release-sop.md`; pushing a `v*` tag publishes to PyPI.

## Local-only files

`SEED.md`, `INITIATIVE-INPUT.md`, `conduct/`, `internal/`, and `.claude/` are git-ignored. `INITIATIVE-INPUT.md` describes defects in private repositories; never commit it or quote it in public files.
