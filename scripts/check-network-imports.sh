#!/usr/bin/env bash
# LLD §3.2: only internal/adapter/{transit,tsa,augment} open network
# connections. net/http is standard library, so go-arch-lint cannot see it:
# this gate lists non-test files outside those adapters that import it.
# pkg/* may name *http.Client in a Config (the caller supplies it), which is
# allowed; they may not dial or serve. pkg/pades imports net only to parse a
# host as an IP for the loopback rule (it never dials).
set -euo pipefail
cd "$(dirname "$0")/.."
bad=$(grep -rlE '^\s*"(net|net/http|net/http/httputil|crypto/tls)"' --include='*.go' internal pkg 2>/dev/null \
  | grep -vE '_test\.go$' \
  | grep -vE '^(internal/adapter/(transit|tsa|augment)/|pkg/(transit|tsa|augment|pades|config|sealtest)/)' || true)
if [ -n "$bad" ]; then
  echo "FAIL: network imports outside the allowed adapters (LLD §3.2):"; echo "$bad"; exit 1
fi
echo "network imports: only transit/tsa/augment (and their pkg configs, config, sealtest)"
