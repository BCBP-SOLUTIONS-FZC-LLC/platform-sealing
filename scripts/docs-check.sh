#!/usr/bin/env bash
# LLD §13.2 "Diagram drift": every docs/architecture/mermaid/*.mmd must be
# embedded byte-identically in ARCHITECTURE.md as a ```mermaid block.
# Phase 0: no diagrams yet, so the check passes vacuously; Phase 5 fills them.
set -euo pipefail
cd "$(dirname "$0")/.."
shopt -s nullglob
status=0
for f in docs/architecture/mermaid/*.mmd; do
  if ! python3 - "$f" <<'PY'
import sys
body = open(sys.argv[1]).read().rstrip("\n")
doc = open("ARCHITECTURE.md").read()
sys.exit(0 if "```mermaid\n" + body + "\n```" in doc else 1)
PY
  then echo "FAIL: $f is not embedded byte-identically in ARCHITECTURE.md"; status=1; fi
done
[ "$status" -eq 0 ] && echo "docs-check: diagrams in sync"
exit "$status"
