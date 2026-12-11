#!/usr/bin/env bash
# PostToolUse (Edit|Write): keep files in the state the pre-commit hook and CI expect.
#   *.go                                → gofmt -w (make fmt-check gates commits and CI)
#   internal/obsregistry/registry.go    → make metrics-doc (regenerates
#                                         docs/observability/metric-registry.md)
# Failures are reported back to Claude (exit 2) but never undo the edit.
set -uo pipefail
f=$(jq -r '.tool_input.file_path // empty')
[ -n "$f" ] || exit 0
root="${CLAUDE_PROJECT_DIR:-$(pwd)}"

case "$f" in
  */internal/obsregistry/registry.go)
    gofmt -w "$f" 2>/dev/null
    if ! out=$(make -C "$root" metrics-doc 2>&1); then
      echo "registry.go edited but 'make metrics-doc' failed (registry likely invalid):" >&2
      echo "$out" | tail -20 >&2
      exit 2
    fi
    ;;
  *.go)
    if ! out=$(gofmt -w "$f" 2>&1); then
      echo "gofmt failed on $f: $out" >&2
      exit 2
    fi
    ;;
esac
exit 0
