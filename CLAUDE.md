# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

Its sibling `fastapi-mcp-router` is the resource server and the reference for conventions.

## Commands

```bash
uv run pytest

# Cross-version run in a throwaway environment, so uv does not replace the project .venv
UV_PROJECT_ENVIRONMENT=$(mktemp -d) uv run --extra dev --python 3.11 pytest

# Lint, format, type check, import boundaries, module length (same commands CI runs)
uv run ruff check . && uv run ruff format --check . && uv run ty check . \
  && uv run tach check --exact && bash scripts/check-module-length.sh
```

## Architecture

Keep `fastapi_oauth_server/` flat: no sub-packages, no `utils`/`helpers` modules; put code in the module that owns the concern. Split code instead of adding `# noqa` or raising a cap.

## Key Patterns

- New opt-in features take one argument, derive other settings, and leave the quickstart unchanged (`conduct/adr/ADR-0001-developer-experience-as-product-priority.md`).
- Export typed identifier strings for opt-in features as constants.
- Exception: spec-mandated security checks default on and have no off switch: PKCE `S256`, exact redirect matching, refresh rotation, and the CIMD (Client ID Metadata Document) fetch protections.
- Never return internal exception text to clients; return the RFC error code with a fixed description and log the text server-side.
- The issuer and endpoint URLs come from configuration, never from `Host` or `X-Forwarded-*` headers.
- Never log tokens, client secrets, authorization codes, or PKCE verifiers.
- Do not import `fastapi_mcp_router`, and do not modify the sibling repositories from this project.
- Required dependencies stay at `fastapi` and `pydantic`; anything else goes behind an extra.
- Binding architecture decisions: run `conduct.mjs adr list --level manifest --binding`.
- Type aliases are `PascalCase`; wire identifiers consumers pass are `StrEnum` classes in `constants.py`. See `conduct/policies/policy-artifact-python.md` §PY.1.1.
- Import local modules as `from fastapi_oauth_server.x import Y`, never relative. See `conduct/policies/policy-artifact-python.md` §PY.2.1.
- Wire data and stored records are `pydantic.BaseModel`; frozen configuration is `@dataclass(frozen=True)`. See `conduct/policies/policy-artifact-python.md` §PY.4.
- Re-raise `OAuthError` bare before any `except Exception`, and chain wrapped errors with `from e`. See `conduct/policies/policy-artifact-python.md` §PY.5.2.
- Log with lazy `%s` arguments, never f-strings. See `conduct/policies/policy-artifact-python.md` §PY.9.
- New public-function parameters are keyword-only with a default; changing a token, claim, or store record shape is breaking. See `conduct/policies/policy-product-fastapi-oauth-server.md` §FOAS.3.2.
- Before 1.0, breaking changes are acceptable and never a reason to decline or defer a fix: make the change, add no compatibility shim or client migration accommodation, and mark it BREAKING in `CHANGELOG.md`. See `conduct/policies/policy-product-fastapi-oauth-server.md` §FOAS.3.1.

## Testing

- Write flat `test_verb_noun_scenario` functions (no test classes) and name fixtures with `@pytest.fixture(name=...)`.
- Bug fixes start with a failing regression test.
- Public-behavior tests import from `fastapi_oauth_server`; tests of internals import from the owning submodule. See `conduct/policies/policy-domain-lib.md` §LIB.2.2.
- Wall-clock latency tests also carry `@pytest.mark.perf`. See `conduct/policies/policy-artifact-python.md` §PY.10.
- Conformance: `bash conformance/run.sh` runs the suite (needs Node); keep `conformance/expected-failures.yml` empty.

## Changelog and Releases
<!-- rule-level: operational -->

- Releases follow `.github/release-sop.md`.
- README bullets stay at 2 lines or fewer and link to the guide; every `__all__` symbol gets a docstring and a reference entry. See `conduct/policies/policy-product-fastapi-oauth-server.md` §FOAS.6.

## Local-only files
<!-- rule-level: operational -->

Never quote `INITIATIVE-INPUT.md` in public files; it describes defects in private repositories.
