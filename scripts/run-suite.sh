#!/usr/bin/env bash
# run-suite.sh <name> <go test args...>
# Runs one suite of the test/ module with coverage of the library packages
# (internal/... and pkg/...), keeps the raw log in .coverage/<name>.raw and
# reprints failing test names at the end so they are not lost in -race output.
set -uo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
name="$1"; shift
GO="${GO:-go}"
cover=$(cd "$root" && $GO list ./internal/... ./pkg/... 2>/dev/null | tr '\n' ',' | sed 's/,$//')
mkdir -p "$root/.coverage"
set +e
(cd "$root/test" && $GO test "$@" -coverpkg="$cover" -coverprofile="$root/.coverage/$name.out") >"$root/.coverage/$name.raw" 2>&1
code=$?
cat "$root/.coverage/$name.raw"
if [ "$code" -ne 0 ]; then
  printf '\n==== %s suite FAILED ====\n' "$name"
  grep '^--- FAIL:' "$root/.coverage/$name.raw" || printf '(no --- FAIL lines: check for DATA RACE or panic above)\n'
fi
exit "$code"
