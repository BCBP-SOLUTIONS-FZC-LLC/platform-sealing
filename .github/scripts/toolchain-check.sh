#!/usr/bin/env bash
# Fails when the Go toolchain differs between the three go.mod files
# (root, test/, tools/). A stdlib govulncheck fix bumps them together.
set -euo pipefail
cd "$(dirname "$0")/../.."
want=$(sed -n 's/^toolchain go\(.*\)$/\1/p' go.mod)
[ -n "$want" ] || { echo "::error file=go.mod::no toolchain line"; exit 1; }
status=0
for f in test/go.mod tools/go.mod; do
  got=$(sed -n 's/^toolchain go\(.*\)$/\1/p' "$f")
  if [ "$got" != "$want" ]; then echo "::error file=$f::toolchain go${got:-<none>} — go.mod has go${want}"; status=1; fi
done
[ "$status" -eq 0 ] && echo "  ✔  toolchain go${want} in go.mod, test/go.mod and tools/go.mod"
exit "$status"
