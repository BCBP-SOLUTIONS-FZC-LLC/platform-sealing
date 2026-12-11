#!/usr/bin/env bash
# LLD §13.2 "Fuzz": FuzzOpenPDF and FuzzParseToken, FUZZ_TIME each (default
# 30s). The targets arrive in Phase 5; until then this reports and passes.
set -euo pipefail
cd "$(dirname "$0")/.."
GO="${GO:-go}"
FUZZ_TIME="${FUZZ_TIME:-30s}"
found=0
for target in FuzzOpenPDF FuzzParseToken; do
  file=$(grep -rlE "^func ${target}\(" --include='*_test.go' test 2>/dev/null | head -1 || true)
  [ -n "$file" ] || continue
  found=1
  dir=$(dirname "${file#test/}")
  (cd test && "$GO" test "./${dir}" -run '^$' -fuzz "^${target}\$" -fuzztime "$FUZZ_TIME")
done
[ "$found" -eq 1 ] || echo "fuzz-smoke: no fuzz targets yet (Phase 5)"
