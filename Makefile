# -----------------------------
# CONFIG
# -----------------------------
-include .env

APP_NAME      ?= platform-sealing
APP_ENV       ?= dev
GO            ?= go
BUILD_VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

# Private modules (platform-gincommon) resolve over SSH.
export GOPRIVATE ?= github.com/BCBP-SOLUTIONS-FZC-LLC/*
export GONOSUMDB ?= github.com/BCBP-SOLUTIONS-FZC-LLC/*

export APP_NAME APP_ENV BUILD_VERSION

# Docker socket for testcontainers-go (Phase 5 integration suite).
DOCKER_SOCKET := $(shell if [ -S /Users/$(USER)/.docker/run/docker.sock ]; then echo unix:///Users/$(USER)/.docker/run/docker.sock; elif [ -S /var/run/docker.sock ]; then echo unix:///var/run/docker.sock; fi)
ifneq ($(DOCKER_SOCKET),)
export DOCKER_HOST ?= $(DOCKER_SOCKET)
endif

# Module layout (LLD §3, §13.2): three modules so adopters inherit only what
# the library imports:
#   .       the library
#   test/   unit / integration / contract suites and fixtures
#   tools/  golangci-lint, go-arch-lint (go tool -modfile=tools/go.mod)
TEST_UNIT_PKGS := ./unit/...
TEST_INT_PKGS  := ./integration/...
TEST_CON_PKGS  := ./contract/...
TEST_MOD       := cd test &&
TOOL           := $(GO) tool -modfile=$(CURDIR)/tools/go.mod
LINT           := $(TOOL) golangci-lint

# Build tags declared under test/ (vet and lint run a second pass with them).
# "e2e" gates the docker compose suite with the real augmenter (test/e2e).
ALL_TEST_TAGS := integration,e2e

# Pinned so a new advisory cannot break CI mid-run.
GOVULNCHECK_VERSION ?= v1.8.0

# Fuzz budget per target (LLD §13.2: 30 s each).
FUZZ_TIME ?= 30s

# -----------------------------
# SETUP
# -----------------------------
.PHONY: setup install-hooks
setup install-hooks:
	@mkdir -p .git/hooks
	@cp .githooks/pre-commit .git/hooks/pre-commit
	@cp .githooks/pre-push .git/hooks/pre-push
	@chmod +x .git/hooks/pre-commit .git/hooks/pre-push
	@echo "Installed git hooks (pre-commit: tidy, fmt, lint, docs, metrics; pre-push: unit + contract tests, vuln-check, Trivy)"

# godoc: serve package documentation locally using pkgsite.
# Opens http://localhost:8080 - browse to the module path in the UI.
.PHONY: godoc
godoc:
	@echo "Starting pkgsite at http://localhost:8080 - press Ctrl-C to stop"
	$(GO) run golang.org/x/pkgsite/cmd/pkgsite@latest -open .

.PHONY: help
help:
	@echo "Available commands (platform-sealing is a library: there is no server to run):"
	@echo "  make setup            - install .githooks/pre-commit and pre-push into .git/hooks"
	@echo "  make tidy             - go mod tidy in the library, test/ and tools/ modules"
	@echo "  make fmt              - gofmt -l -w ."
	@echo "  make fmt-check        - verify gofmt formatting (mirrors CI)"
	@echo "  make vet              - go vet (default build + every test build tag)"
	@echo "  make lint             - golangci-lint (default build + every test build tag), then arch-lint"
	@echo "  make arch-lint        - go-arch-lint boundaries + network-import and forbidden-dependency checks"
	@echo "  make docs-check       - mermaid diagrams embedded byte-identically in ARCHITECTURE.md"
	@echo "  make metrics-lint     - collectors vs registry entries; generated metric-registry.md up to date"
	@echo "  make metrics-doc      - regenerate docs/observability/metric-registry.md"
	@echo "  make test             - unit + contract + integration tests (integration needs Docker)"
	@echo "  make test-ci          - race detector + merged coverage + the 98% gate (used in CI)"
	@echo "  make test-unit        - unit tests only (no Docker)"
	@echo "  make test-contract    - byte-compat fixtures (UPDATE_GOLDEN=1 refreshes them after a reviewed format change)"
	@echo "  make test-integration - OpenBao dev container suite (requires Docker)"
	@echo "  make test-e2e         - docker compose stack with the real augmenter (requires Docker and the augmenter image)"
	@echo "  make e2e-clean        - remove containers and networks left by an interrupted test-e2e"
	@echo "  make race             - the three suites with -race and coverage, no gate"
	@echo "  make fuzz-smoke       - FuzzOpenPDF and FuzzParseToken, FUZZ_TIME each (default 30s)"
	@echo "  make build            - compile the library, the test module and its commands (pkisrv, mkbt)"
	@echo "  make cover            - coverage HTML report (runs test-ci first)"
	@echo "  make cover-func       - coverage summary by function (runs test-ci first)"
	@echo "  make ci               - tidy + fmt-check + vet + lint + docs-check + metrics-lint + test-ci + vuln-check"
	@echo "  make mod-verify       - go mod verify in all three modules"
	@echo "  make toolchain-check  - the Go toolchain pin is the same in all three modules"
	@echo "  make vuln-check       - govulncheck on internal and pkg"
	@echo "  make trivy            - Trivy-scan the module graph like CI (CRITICAL/HIGH/UNKNOWN, fixed only); run by .githooks/pre-push"
	@echo "  make godoc            - serve local godoc/pkgsite at http://localhost:8080"
	@echo "  make clean            - remove build artefacts and coverage files"

# -----------------------------
# GO BASICS (LLD §13.2 "Module hygiene")
# -----------------------------
.PHONY: tidy
tidy:
	$(GO) mod tidy
	cd test && $(GO) mod tidy
	cd tools && $(GO) mod tidy

.PHONY: fmt
fmt:
	@gofmt -l -w .

.PHONY: fmt-check
fmt-check:
	@bash scripts/fmt-check.sh

.PHONY: vet
vet:
	$(GO) vet ./...
	$(TEST_MOD) $(GO) vet ./...
	$(TEST_MOD) $(GO) vet -tags=$(ALL_TEST_TAGS) ./...

.PHONY: mod-verify
mod-verify:
	$(GO) mod verify
	cd test && $(GO) mod verify
	cd tools && $(GO) mod verify

.PHONY: toolchain-check
toolchain-check:
	bash .github/scripts/toolchain-check.sh

# vuln-check: govulncheck on the code adopters link (blocking in CI).
.PHONY: vuln-check
vuln-check:
	$(GO) run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./internal/... ./pkg/...

# trivy: local mirror of ci.yml's "Trivy CVE scan" job. The library ships no
# image, so it scans the source: the go.mod of the root, test/ and tools/
# modules, failing on CRITICAL/HIGH/UNKNOWN with a fix. The spike harness's
# pom.xml is skipped here (Maven Central rate-limits local scans); CI scans it.
.PHONY: trivy
trivy:
	@command -v trivy >/dev/null || { echo "trivy not found (brew install trivy)"; exit 1; }
	trivy fs --scanners vuln --severity CRITICAL,HIGH,UNKNOWN --ignore-unfixed --exit-code 1 \
	  --skip-files test/contract/spike/sl-r-1/harness/pom.xml --skip-version-check .

# -----------------------------
# LINT (LLD §13.2 "Format, vet, lint")
# -----------------------------
# lint: golangci-lint v2 (from tools/go.mod) on every module, then arch-lint.
.PHONY: lint
lint:
	@echo "Running linter..."
	$(LINT) run ./...
	$(TEST_MOD) $(LINT) run --build-tags=$(ALL_TEST_TAGS) ./...
	$(MAKE) arch-lint

# arch-lint: the LLD §3.2 rules: go-arch-lint component boundaries plus the
# scripts for what it cannot see (stdlib net/http, go.mod deny list).
.PHONY: arch-lint
arch-lint:
	$(TOOL) go-arch-lint check --project-path $(CURDIR)
	bash scripts/check-network-imports.sh
	bash scripts/check-forbidden-deps.sh

# docs-check: every docs/architecture/mermaid/*.mmd embedded byte-identically
# in ARCHITECTURE.md (LLD §13.2).
.PHONY: docs-check
docs-check:
	bash scripts/docs-check.sh

# metrics-lint: collectors vs registry entry; generated metric-registry.md
# up to date (LLD §11.3).
.PHONY: metrics-lint
metrics-lint:
	bash scripts/metrics-lint.sh

# metrics-doc: regenerate docs/observability/metric-registry.md.
.PHONY: metrics-doc
metrics-doc:
	cd test && UPDATE_DOCS=1 $(GO) test -count=1 -run 'TestMetricsLint_GeneratedDocIsCurrent' ./unit/

# -----------------------------
# TESTS (LLD §13.2 "Tests", §14)
# -----------------------------
#   unit         no Docker, no network
#   integration  OpenBao dev container (-tags=integration)
#   contract     golden byte-compat fixtures (LLD §14.3)
#   e2e          docker compose stack with OpenBao and the real augmenter
#                (-tags=e2e, test/e2e); not part of test-ci, needs the image
.coverage:
	@mkdir -p .coverage

# run_suite <name> <args>: race, coverage of the library packages, raw log kept.
# The suite script lives in scripts/run-suite.sh.
.PHONY: _test-unit _test-integration _test-contract
_test-unit: | .coverage
	bash scripts/run-suite.sh unit $(TEST_UNIT_PKGS) -race -count=1 -timeout 300s
_test-integration: | .coverage
	bash scripts/run-suite.sh integration $(TEST_INT_PKGS) -tags=integration -race -count=1 -timeout 1200s
_test-contract: | .coverage
	bash scripts/run-suite.sh contract $(TEST_CON_PKGS) -race -count=1 -timeout 300s

.PHONY: test
test:
	$(TEST_MOD) $(GO) test $(TEST_UNIT_PKGS) $(TEST_CON_PKGS) -count=1 -timeout 300s
	$(TEST_MOD) $(GO) test $(TEST_INT_PKGS) -tags=integration -count=1 -timeout 1200s

# test-ci: race detector + merged coverage, then the coverage gate (LLD §13.2:
# >= 98 % in pkg/... without pkg/sealtest, and in internal/core/...).
.PHONY: test-ci
test-ci: | .coverage
	$(MAKE) _test-unit _test-integration _test-contract
	@python3 scripts/merge_coverage.py .coverage/unit.out .coverage/integration.out .coverage/contract.out > coverage.out
	@echo "==> coverage.out merged from all suites (max-count strategy)"
	bash .github/scripts/coverage-gate.sh coverage.out

.PHONY: test-unit test-integration test-contract test-e2e
test-unit:
	$(TEST_MOD) $(GO) test $(TEST_UNIT_PKGS) -count=1 -timeout 300s
test-integration:
	$(TEST_MOD) $(GO) test $(TEST_INT_PKGS) -tags=integration -count=1 -timeout 1200s
test-contract:
	$(TEST_MOD) $(GO) test $(TEST_CON_PKGS) -count=1 -timeout 300s
# test-e2e brings the compose stack up and down itself (test/e2e/README.md) and
# skips, saying why, when Docker or the augmenter image is missing.
test-e2e:
	$(TEST_MOD) $(GO) test ./e2e/... -tags=e2e -count=1 -timeout 900s -v

# fuzz-smoke: FuzzOpenPDF and FuzzParseToken, $(FUZZ_TIME) each (LLD §13.2).
# Phase 5 adds the targets; until then there is nothing to run.
.PHONY: fuzz-smoke
fuzz-smoke:
	FUZZ_TIME=$(FUZZ_TIME) GO=$(GO) bash scripts/fuzz-smoke.sh

.PHONY: race
race: | .coverage
	$(MAKE) _test-unit _test-integration _test-contract

# -----------------------------
# BUILD
# -----------------------------
# A library: there is no binary to ship. build proves everything compiles,
# including the test module's commands (the e2e PKI server and the B-T PDF tool).
.PHONY: build
build:
	@echo "Building..."
	$(GO) build ./...
	$(TEST_MOD) $(GO) build ./...
	$(TEST_MOD) $(GO) build -tags=$(ALL_TEST_TAGS) ./...

# e2e-clean: remove what an interrupted `make test-e2e` left behind (compose
# projects named sealing-e2e-*), without touching anything else.
.PHONY: e2e-clean
e2e-clean:
	@ids=$$(docker ps -a --format '{{.ID}} {{.Label "com.docker.compose.project"}}' 2>/dev/null | awk '$$2 ~ /^sealing-e2e-/ {print $$1}'); \
	if [ -z "$$ids" ]; then echo "no leftover e2e containers"; else docker rm -f $$ids; fi
	@nets=$$(docker network ls --format '{{.ID}} {{.Name}}' 2>/dev/null | awk '$$2 ~ /^sealing-e2e-/ {print $$1}'); \
	if [ -n "$$nets" ]; then docker network rm $$nets; fi
	@rm -rf test/e2e/.run

# -----------------------------
# CI
# -----------------------------
# The same gates CI runs (.github/workflows/ci.yml), in the same order.
.PHONY: ci
ci: tidy fmt-check vet lint docs-check metrics-lint test-ci vuln-check

# -----------------------------
# COVERAGE
# -----------------------------
.PHONY: cover
cover: test-ci
	$(GO) tool cover -html=coverage.out

.PHONY: cover-func
cover-func: test-ci
	$(GO) tool cover -func=coverage.out

# -----------------------------
# CLEAN
# -----------------------------
.PHONY: clean
clean:
	rm -rf .coverage test/e2e/.run
	rm -f coverage.out coverage.html
