#!/usr/bin/env bash
# LLD §3.1, §3.2, SL-D-2/3: dependency deny list on go.mod and the import
# graph (belt and braces next to depguard and go-arch-lint).
set -euo pipefail
cd "$(dirname "$0")/.."
pat='prometheus/|go.opentelemetry.io/|jackc/pgx|platform-pgcommon|platform-events|platform-encryption|hashicorp/vault|openbao/|golang-migrate|segmentio/kafka|nats-io|rabbitmq|aws-sdk'
# platform-gincommon legitimately brings prometheus/otel in transitively; only
# direct requirements of this module are checked.
bad=$(go list -m -f '{{if not .Indirect}}{{.Path}}{{end}}' all 2>/dev/null | tail -n +2 | grep -E "$pat" || true)
if [ -n "$bad" ]; then echo "FAIL: forbidden direct dependencies:"; echo "$bad"; exit 1; fi
imp=$(go list -f '{{.ImportPath}}: {{join .Imports " "}}' ./internal/... ./pkg/... | grep -E ' (database/sql|log|log/slog)( |$)|prometheus/|go.opentelemetry.io/' || true)
if [ -n "$imp" ]; then echo "FAIL: forbidden imports:"; echo "$imp"; exit 1; fi
echo "forbidden-deps: clean"
