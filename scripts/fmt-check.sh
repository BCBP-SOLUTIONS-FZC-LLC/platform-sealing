#!/usr/bin/env bash
# Fails when any Go file is not gofmt-formatted.
set -euo pipefail
cd "$(dirname "$0")/.."
unformatted=$(gofmt -l . 2>/dev/null || true)
if [ -n "$unformatted" ]; then
  echo "FAIL: unformatted files:"
  echo "$unformatted"
  exit 1
fi
echo "gofmt: all files formatted"
