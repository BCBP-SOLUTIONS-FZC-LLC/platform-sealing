#!/usr/bin/env bash
# Creates the GitHub release for the tag (the Go module version consumers pin
# to). The module itself is published by the tag; the release carries the
# CHANGELOG notes from extract-release-notes.sh.
set -euo pipefail

: "${RELEASE_TAG:?RELEASE_TAG is required}"
: "${GH_TOKEN:?GH_TOKEN is required}"

test -f release-notes.md || {
  echo "::error::release-notes.md missing — run extract-release-notes.sh first"
  exit 1
}

PRERELEASE_FLAG=""
if echo "$RELEASE_TAG" | grep -q -- '-'; then
  PRERELEASE_FLAG="--prerelease"
fi

# shellcheck disable=SC2086 # the flag is empty or one word
gh release create "$RELEASE_TAG" \
  --title "$RELEASE_TAG" \
  --notes-file release-notes.md \
  $PRERELEASE_FLAG
