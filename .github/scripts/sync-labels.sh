#!/usr/bin/env bash
# Creates or updates the fastapi-oauth-server label taxonomy (the label axes
# only). Types and Priority are native org-level GitHub fields, not labels.
#
# Keep the areas in sync with the glob map in .github/labeler.yml.
#
# Usage: .github/scripts/sync-labels.sh            (defaults to rcrsr/fastapi-oauth-server)
#        REPO=owner/name .github/scripts/sync-labels.sh
#
# Idempotent: `gh label create --force` upserts. Requires: gh, authenticated with repo scope.
set -euo pipefail

REPO="${REPO:-rcrsr/fastapi-oauth-server}"

AREA_COLOR="1d76db"   # blue, uniform across every area
HOLD_COLOR="d2dae1"   # gray, parked/inactive

declare -a AREAS=(
  "area:server|the library package: metadata, registration, authorize, token, revocation, stores"
  "area:conformance|official conformance suite harness and baseline"
  "area:docs|README, CHANGELOG, docs/, examples/"
  "area:dx|CI, toolchain, git hooks, root config"
)

for entry in "${AREAS[@]}"; do
  name="${entry%%|*}"
  desc="${entry#*|}"
  gh label create "$name" --repo "$REPO" --color "$AREA_COLOR" --description "$desc" --force
done

gh label create "on-hold" --repo "$REPO" --color "$HOLD_COLOR" \
  --description "Shaped work deliberately parked; not low priority, not blocked-by a specific issue" --force

echo "Label taxonomy synced to $REPO."
