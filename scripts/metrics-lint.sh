#!/usr/bin/env bash
# LLD §11.3, §13.2 "Observability standard": the library-local registry entries
# are well formed (names, types, the registry's label vocabulary), carry the
# same status as the central registry (platform-gincommon) and the generated
# docs/observability/metric-registry.md is current.
set -euo pipefail
cd "$(dirname "$0")/../test"
go test -count=1 -run 'TestMetricsLint_' ./unit/
