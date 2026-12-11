#!/usr/bin/env bash
# Coverage gate (LLD §13.2, delta #59): statement coverage of the merged profile
# must be at least COVERAGE_THRESHOLD (default 98%) for each of pkg/... and
# internal/core/... (measured together per group; a group with no statements
# yet passes). pkg/sealtest is not part of the pkg/ group: it is test support
# whose uncovered statements are failures of the standard library (rand,
# ASN.1 marshalling, key generation) that cannot be provoked; it is printed
# for information. Do not lower the threshold. Prints the total for
# information.
set -euo pipefail

THRESHOLD="${COVERAGE_THRESHOLD:-98}"
MOD=github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing
PROFILE="${1:-coverage.out}"

test -f "$PROFILE" || {
  echo "::error file=${PROFILE},title=Coverage gate::${PROFILE} missing — run 'make test-ci' before the coverage gate"
  exit 1
}

# pct <prefix> [<excluded prefix>]: statement coverage of every block whose file
# starts with prefix and not with the excluded prefix.
pct() {
  awk -v pfx="$1" -v excl="${2:-}" 'NR > 1 {
      split($1, a, ":"); f = a[1]
      if (index(f, pfx) != 1) next
      if (excl != "" && index(f, excl) == 1) next
      key = $1; n = $2 + 0; c = $3 + 0
      if (!(key in stmts)) { stmts[key] = n }
      if (c > 0) hit[key] = 1
    }
    END {
      for (k in stmts) { total += stmts[k]; if (k in hit) covered += stmts[k] }
      if (total == 0) { print "100.0"; exit }
      printf "%.1f\n", 100 * covered / total
    }' "$PROFILE"
}

total=$(go tool cover -func="$PROFILE" | tail -1 | awk '{print $3}' | tr -d '%')
echo "Total coverage (internal/... and pkg/...): ${total}%"
[ -n "${GITHUB_OUTPUT:-}" ] && echo "pct=${total}" >> "$GITHUB_OUTPUT"

echo "  pkg/sealtest/        $(pct "${MOD}/pkg/sealtest/")%  (test support, not gated)"

status=0
for group in pkg/ internal/core/; do
  excl=""
  [ "$group" = "pkg/" ] && excl="${MOD}/pkg/sealtest/"
  p=$(pct "${MOD}/${group}" "$excl")
  ok=$(awk -v p="$p" -v t="$THRESHOLD" 'BEGIN { print (p+0 < t) ? "FAIL" : "OK" }')
  printf '  %-20s %6s%%  %s\n' "$group" "$p" "$ok"
  case "$group" in
    pkg/) pkg_pct="$p" ;;
    internal/core/) core_pct="$p" ;;
  esac
  if [ "$ok" = "FAIL" ]; then
    echo "::error file=${PROFILE},title=Coverage gate::${group} coverage is ${p}% — below ${THRESHOLD}%. Run 'make cover-func' to find the gaps."
    status=1
  fi
done
# The summary comment shows the gated figures, not the whole-repo total (the
# adapters under internal/adapter are in the total but not in a gated group).
if [ -n "${GITHUB_OUTPUT:-}" ]; then
  echo "pkg_pct=${pkg_pct:-}" >> "$GITHUB_OUTPUT"
  echo "core_pct=${core_pct:-}" >> "$GITHUB_OUTPUT"
fi
exit "$status"
