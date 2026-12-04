#!/usr/bin/env bash
# Run the official MCP conformance suite's authorization-server scenarios against conformance/server.py.
#
# The suite's `authorization` command prints an authorization URL and waits for the browser to reach its
# callback. This script plays the browser with curl: the server's consent stand-in approves the request.
# A scenario that fails and is not listed in conformance/expected-failures.yml fails the run; so does a
# listed scenario that passes (stale entry). The list starts empty and stays empty.
set -euo pipefail

# The suite version pin lives in suite-version.txt, which the CI cache key also reads.
SUITE="$(tr -d '[:space:]' <"$(dirname "${BASH_SOURCE[0]}")/suite-version.txt")"
# With a warm npm cache, resolve the pinned version without contacting the registry.
export npm_config_prefer_offline=true
SERVER_PORT="${CONFORMANCE_SERVER_PORT:-8000}"
CALLBACK_PORT="${CONFORMANCE_CALLBACK_PORT:-8765}"
ISSUER="http://127.0.0.1:${SERVER_PORT}"
CLIENT_ID="conformance-client"

cd "$(dirname "${BASH_SOURCE[0]}")/.."

work="$(mktemp -d)"
server_pid=""
suite_pid=""
cleanup() {
  [[ -n "$suite_pid" ]] && kill -- "-$suite_pid" 2>/dev/null || true
  [[ -n "$server_pid" ]] && kill "$server_pid" 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT

export CONFORMANCE_SERVER_PORT="$SERVER_PORT" CONFORMANCE_CALLBACK_PORT="$CALLBACK_PORT"
uv run --extra dev python conformance/server.py >"$work/server.log" 2>&1 &
server_pid=$!

ready=0
for _ in $(seq 1 60); do
  if curl -sf -o /dev/null "${ISSUER}/.well-known/oauth-authorization-server"; then
    ready=1
    break
  fi
  sleep 0.5
done
if ((ready == 0)); then
  echo "conformance server did not start" >&2
  cat "$work/server.log" >&2
  exit 1
fi

# setsid gives the suite its own process group, so cleanup can stop npx and its node child together.
setsid npx --yes "$SUITE" authorization \
  --url "$ISSUER" \
  --client-id "$CLIENT_ID" \
  --resource "${ISSUER}/mcp" \
  --port "$CALLBACK_PORT" \
  --output-dir "$work/results" >"$work/suite.log" 2>&1 &
suite_pid=$!

# Play the browser once the suite prints the authorization URL.
authorize_url=""
for _ in $(seq 1 240); do
  authorize_url="$(grep -m1 -E "^${ISSUER}/oauth/authorize\?" "$work/suite.log" || true)"
  [[ -n "$authorize_url" ]] && break
  kill -0 "$suite_pid" 2>/dev/null || break
  sleep 0.5
done
if [[ -n "$authorize_url" ]]; then
  curl -sSL -o /dev/null "$authorize_url" || echo "browser step failed" >&2
fi

# The suite waits five minutes for a callback that never comes; give it one minute after the browser step.
for _ in $(seq 1 120); do
  kill -0 "$suite_pid" 2>/dev/null || break
  sleep 0.5
done
if kill -0 "$suite_pid" 2>/dev/null; then
  echo "conformance suite did not finish within a minute" >&2
  kill -- "-$suite_pid" 2>/dev/null || true
fi
suite_status=0
wait "$suite_pid" 2>/dev/null || suite_status=$?
kill -- "-$suite_pid" 2>/dev/null || true
suite_pid=""
cat "$work/suite.log"

status=0
if ! grep -q '^Total: ' "$work/suite.log"; then
  echo "conformance suite did not finish (exit ${suite_status})" >&2
  status=1
elif ((suite_status != 0)) && ! grep -q -E '^✗ ' "$work/suite.log"; then
  echo "conformance suite exited ${suite_status} without a parsed failure" >&2
  status=1
fi

failed="$(sed -n -E 's/^✗ ([^:]+):.*/\1/p' "$work/suite.log")"
expected="$(sed -n -E 's/^- +([^ #]+).*/\1/p' conformance/expected-failures.yml)"
for scenario in $failed; do
  if ! grep -qx -- "$scenario" <<<"$expected"; then
    echo "unexpected failure: ${scenario}" >&2
    status=1
  fi
done
for scenario in $expected; do
  if ! grep -qx -- "$scenario" <<<"$failed"; then
    echo "stale expected failure (the scenario passes): ${scenario}" >&2
    status=1
  fi
done
exit $status
