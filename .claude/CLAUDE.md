# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What This Repo Is

`platform-sealing` is a **private Go shared library** (module: `github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing`, `go 1.27.0` directive with `toolchain go1.27.5`, `v0.1.0`). It seals records and PDFs for Platform services: a record is canonicalised (RFC 8785), signed with the tenant's **OpenBao transit** key and timestamped by an **RFC 3161** authority; a PDF gets a PAdES-B-T signature (`digitorus/pdfsign`) and is extended to **PAdES-B-LT** by the external EU DSS augmenter `platform-pades-augmenter` (not ours). Verification is **offline**.

It is **never deployed**: adopters import `pkg/`, and the only artefact is the Go module version a tag publishes. Consumers must set `GOPRIVATE=github.com/BCBP-SOLUTIONS-FZC-LLC/*`.

The design is [`docs/lld/platform-sealing-lld.md`](../docs/lld/platform-sealing-lld.md) (rev 1.12; Appendix B is the delta report). The standing rules are kept below. See [`ARCHITECTURE.md`](../ARCHITECTURE.md) for diagrams and invariant tables.

## Standing Rules

- **The LLD wins over your judgment.** If it is wrong, ambiguous or contradictory, stop and raise it. **Once code and tests exist for a point, they win**, and the gap goes into Appendix B of the LLD (the delta report, numbered entries).
- **Stay in scope:** no augmenter, no production DSS writer, no B-LTA, no algorithm agility (ECDSA P-256 with SHA-256 only), no `cmd/sealverify`.
- **Sealed formats are frozen** from v0.1.0: canonical bytes, `Seal`/`Anchor` JSON, the PAdES profile, the mark geometry (360, 36, 200×70) and the `Contact` canonicalisation. A change that alters sealed bytes for the same input needs a new `Seal.Version` and an LLD change. `test/contract` pins them.
- **Imports:** logs, metrics and traces go **only** through `platform-gincommon`. No `prometheus`, `otel`, `log` or `slog` in library code. No `database/sql`, outbox or broker. No OpenBao or Vault SDK. **Only `internal/adapter/{transit,tsa,augment}` open network connections.** Enforced by `go-arch-lint`, golangci `depguard` and `scripts/check-network-imports.sh`.
- **No secrets in logs, errors, labels or span attributes:** no signature, token, OpenBao token, PDF byte, response body or `Attributes` value (`TestLogs_NoSecrets`).
- **Fail closed.** Constructors return `(*T, error)` and never panic. No partial output on any error path.
- **Dependencies:** only the LLD §3.1 modules. Adding any other module means stop and ask.
- **Small, one-concern commits with their tests in the same commit.** Cite the LLD section in the subject or body.
- **Do not push, open pull requests or tag a release unless the user asks.** Tags are created by a maintainer, never by automation or by Claude.
- **Never `git add -A` or `git add .`:** add explicit paths. Untracked spike artefacts under `test/contract/spike/sl-r-1/` (`gen/gen`, `harness/lib/`, `harness/target/`) must not be staged.

## Common Commands

```bash
make setup           # install the git hooks (pre-commit: tidy, fmt, lint, docs, metrics; pre-push: unit + contract, vuln-check, Trivy)
make help            # every target
make tidy            # go mod tidy in the three modules (root, test/, tools/)
make fmt / fmt-check # gofmt
make vet             # go vet
make lint            # golangci-lint on every module, then arch-lint
make arch-lint       # go-arch-lint + check-network-imports.sh + check-forbidden-deps.sh
make test            # unit + contract + integration (no race)
make test-unit       # unit only (no Docker)
make test-contract   # byte-compat goldens
make test-integration # real OpenBao dev container (-tags=integration)
make test-e2e        # docker compose: OpenBao, Sigstore TSA, PKI, real augmenter (-tags=e2e); the image defaults to the published GHCR one (AUGMENTER_IMAGE overrides)
make test-ci         # unit + integration + contract with -race, merged coverage, the 98% gate (pkg/ and internal/core/)
make race            # the three suites with -race, no gate
make cover / cover-func # coverage HTML / by function (depend on test-ci)
make fuzz-smoke      # FuzzOpenPDF and FuzzParseToken
make vuln-check      # govulncheck (blocking)
make mod-verify / toolchain-check # modules verify; the toolchain pin is the same in all three go.mod
make docs-check      # docs/architecture/mermaid/*.mmd embedded byte for byte in ARCHITECTURE.md
make metrics-lint    # collectors vs registry entry; generated inventory current
make metrics-doc     # regenerate docs/observability/metric-registry.md
make build           # go build ./... in both modules (with the integration and e2e tags)
make ci              # tidy fmt-check vet lint docs-check metrics-lint test-ci vuln-check
make e2e-clean       # remove sealing-e2e-* containers and networks and test/e2e/.run (it runs rm: use make -n first if unsure)
make godoc           # pkgsite
```

To run a single test: `cd test && go test ./unit -run TestPDF_SealAndVerify -count=1 -race`. Refresh the goldens with `UPDATE_GOLDEN=1 go test ./contract` (review the diff).

**Coverage note:** tests live in the separate `test/` module, so plain `go test ./...` in the root shows 0% for source packages. Use `make test-ci` / `make cover`, which measure with `-coverpkg`.

**macOS notes:** `timeout` is not installed; BSD `sed` needs `sed -i ''` and has no `\b`; use `python3` to edit files with awkward quoting.

## Architecture

Dependencies point inward: `core ← adapter ← pkg`.

```
pkg/             ← public API (adopters import these; SemVer applies)
  seal pades transit tsa augment trust sealerr config sealing sealtest
internal/
  core/{canonical,digest,verify}      pure logic: no network, no x/crypto, no pkg/*
  adapter/transit  adapter/tsa  adapter/augment      the only network code
  adapter/pdf                         pdfsign wrapper, strict revision checker, CMS, long-term rules (no network)
  adapter/metrics                     platform_sealing_* collectors and spans, through platform-gincommon
  obsregistry/                        library-local metric entries
test/            ← separate module: unit/, contract/, integration/, e2e/
tools/           ← separate module: pinned dev tools
```

`.go-arch-lint.yml` is the source of truth for who may import whom. Every type in a `pkg/` signature is a `pkg/` type (an adopter never needs `internal/`). `pkg/sealtest` is the only place a private key may exist.

### Public API (`pkg/`)

- **`pkg/seal`:** `NewRecordSealer(Signer, Stamper, ...Option)` (options `WithClock`, `WithLogger`, `WithChainSource`; `Record` verifies the key service's signature before stamping) → `Record(ctx, tenant, v)` returns a `Seal`; `NewVerifier(PublicKeySource, VerifyOptions)` → `Verify`, `VerifyAnchor`. Interfaces `Signer`, `Stamper`, `ChainSource`, `PublicKeySource`, `Clock`. `Seal` and `Anchor` JSON forms are frozen. `Verify` needs no network.
- **`pkg/pades`:** `New(Signer, ChainSource, Augmenter, Config, ...Option)` → `SealPDF(ctx, tenant, PDFSeal)` returns `PDFSealed` (B-LT, key version, TSA profile, time); `NewVerifier` → `VerifyPDF(ctx, tenant, keyVersion, pdf)`. Options: `WithMaxPDFSize`, `WithMaxMarkSize`, `WithFieldLimit`, `WithMaxDSSSize`, `WithMaxConcurrentSeals` (default 8; below 1 means unlimited), `WithClock`, `WithLogger`.
- **`pkg/transit`:** `New(Config, ...Option)` is a `Signer`, `ChainSource` and `PublicKeySource` over OpenBao (native HTTP, Kubernetes or token-file auth, no redirects, bounded chain cache). `NewArchiveKeySource(fs.FS)` serves public keys for offline verification.
- **`pkg/tsa`:** `New(Config)` → `Stamp(ctx, signature)`, `Anchor(ctx, digest)`.
- **`pkg/augment`:** `New(Config)` → `Extend(ctx, pdf)` (`POST /v1/extend`); `MaxRequestBytes()` lets `SealPDF` refuse early.
- **`pkg/trust`:** `Bundle` (roots and intermediates kept apart), `LoadBundle`, `ParseBundle`.
- **`pkg/sealerr`:** five kinds (`ErrSealingUnavailable`, `ErrTimestampUnavailable`, `ErrRevocationUnavailable`, `ErrInvalidInput`, `ErrVerification`) plus `ErrConfig`; 20 bounded `Reason*` constants (also metric labels); `ReasonOf`, `IsRetryable`.
- **`pkg/config`:** `FromEnv()` / `FromLookup` fill every `Config` and `Warnings` for deprecated variables. A missing required value or a value that does not parse is a startup error.
- **`pkg/sealing`:** `InitMetrics()` (call **after** `gincommon.ObservabilityMiddlewares`; returns `RegistrationWarning`s, never fails) and `Probe(ctx, ProbeTargets)` (readiness, not liveness).
- **`pkg/sealtest`:** test CA, TSA, transit over TLS, OCSP/CRL, PDF generator, augmenter with fault switches.

### Sealing flow (`SealPDF`)

Deadline (`SEALING_SEAL_TIMEOUT`, default 12s) → bulkhead slot → latest key version and its chain (cached; highest version with a valid chain is pinned for the call) → leaf checks (`verify.CheckSealingLeaf`, key equals the transit key, chains to the signing bundle) → `pdfsign` B-T with the transit key and the TSA → re-verify the timestamp token → augmenter → check the augmenter's output (signed revision byte-identical, exactly one DSS-only update, long-term rules) → `PDFSealed`. Any failure returns no PDF.

### Metrics

`platform_sealing_operations_total{operation, outcome, reason}` (`outcome` is `success` or `error`, never `failure`), `platform_sealing_duration_seconds{operation}`, `platform_sealing_chain_cache_entries`. Built with `gincommon.NewShared*Vec`; status `approved` (ratified by observability governance; platform-gincommon v2.10.2, delta #60); `make metrics-lint` checks the status against the central registry. Spans: `sealing.<operation>` and `sealing.<dependency>.<operation>` through `gincommon.StartSpan` (client spans) with `outcome` and `key_version` via `SetSpanAttribute`. No tenant id, digest, key name or error text as a label or attribute.

### Key Configuration Defaults

| Setting | Default |
|---|---|
| `SEALING_SEAL_TIMEOUT` | 12s |
| `TSA_TIMEOUT` / `TSA_RETRIES` | 2s / 1 |
| `AUGMENTER_TIMEOUT` / `AUGMENTER_RETRIES` | 3s / 1 |
| `AUGMENTER_MAX_PDF_BYTES` | 65 MiB (set it to what the deployed augmenter takes) |
| `SEALING_MAX_CONCURRENT_SEALS` | 8 |
| Transit chain cache | 4096 entries, expired leaves evicted first, then LRU |
| Clock skew (`TSA_MAX_CLOCK_SKEW`) | 5 min |
| Retried | network errors, 5xx and 429 (bounded); 4xx and every validation failure are never retried |

## Key Environment Variables

Read once by `config.FromEnv` (LLD §12): `OPENBAO_ADDR`, `OPENBAO_CA_FILE`, `OPENBAO_AUTH_ROLE`, `TRANSIT_MOUNT`, `TRANSIT_SEALING_KEY_TEMPLATE`, `TRANSIT_SEALING_CHAIN_PATH_TEMPLATE`, `TRANSIT_TIMEOUT`, `TRANSIT_RETRIES`, `OPENBAO_TOKEN_FILE`; `TSA_URL`, `TSA_MESH_MTLS`, `TSA_POLICY_OID`, `TSA_PREVIOUS_POLICY_OIDS`, `TSA_MAX_CLOCK_SKEW`, `TSA_TIMEOUT`, `TSA_RETRIES`, `TSA_TRUST_BUNDLE_ROOTS_FILE`, `TSA_TRUST_BUNDLE_INTERMEDIATES_FILE` (`TSA_TRUST_BUNDLE_FILE` is deprecated); `AUGMENTER_URL`, `AUGMENTER_MESH_MTLS`, `AUGMENTER_TIMEOUT`, `AUGMENTER_RETRIES`, `AUGMENTER_MAX_PDF_BYTES`; `SEALING_TRUST_BUNDLE_ROOTS_FILE` (required), `SEALING_ALLOW_NO_SIGNING_BUNDLE` (local only), `SEALING_TRUST_BUNDLE_INTERMEDIATES_FILE`, `SEALING_SEAL_TIMEOUT`, `SEALING_MAX_PDF_BYTES`, `SEALING_MAX_MARK_BYTES`, `SEALING_FIELD_LIMIT_BYTES`, `SEALING_MAX_CONCURRENT_SEALS`. The library does not read `APP_ENV` or observability variables: those belong to `platform-gincommon`. E2E: `AUGMENTER_IMAGE` (default the published `ghcr.io/bcbp-solutions-fzc-llc/platform-pades-augmenter:latest`, linux/amd64 only) and `AUGMENTER_PLATFORM`.

## Test Layout

| Where | What |
|---|---|
| `test/unit/` | Black-box with `pkg/sealtest` fakes; no Docker. Record, verify, TSA, transit, PDF (seal, augment, limits, revision, xref streams, long-term), leaf rule, invariants, logs, metrics (incl. `TestMetricsStandard_ScrapeValidates`), fuzz |
| `test/contract/` | Byte-compat goldens of the library's own output (canonical vectors, `Seal`/`Anchor` JSON, signed revisions of PDFs) and observed EU DSS output. The xref-stream data is masked because it varies per run. `spike/` holds the SL-R-1 harness (untracked build artefacts) |
| `test/integration/` | Real OpenBao dev container (`-tags=integration`) |
| `test/e2e/` | Compose stack: OpenBao, Sigstore TSA, PKI (`pkisrv`), the real augmenter (`-tags=e2e`); `mkbt` makes a B-T PDF |

`docs/test-matrix.md` maps SL-INV-1 to 13 and the LLD §14.5 tests to the tests that pin them. Gate: **≥ 98%** in `pkg/` (without `pkg/sealtest`, delta #59) and `internal/core/` (currently 98.6% and 98.2%).

## Current Status (2026-12-12)

- `v0.1.0` is the first release (2026-12-12); a maintainer creates the tag, never Claude or automation. Phase 0 is done. Phase 1 (adoption) waits on the Tender Service.
- Implemented: record seal and verify, anchor, `SealPDF` and `VerifyPDF`, transit, TSA and augment clients, `sealtest`, `config.FromEnv`, `Probe`, metrics and spans through platform-gincommon v2.10.2, byte-compat fixtures, the OpenBao integration suite and the e2e suite (11 tests, all passing against the real augmenter), the production-readiness hardening (delta #56).
- Not yet: golden fixtures from Tender's own output (delta #50, extraction validation before Tender adopts); an SL-R-1 repeat on real Tender output; Kubernetes-auth against a real cluster; an OpenBao PKI as the real PKI; the #31 CRL rule.
- The pipeline, hooks, Makefile and docs follow platform-gincommon's layout. `v0.1.0` is tagged and released (tag on the release commit `4224d35`; `release.yml` passed). The pipeline passes on `main`: test with the 98% gate, fuzz smoke, quality, OWASP Dependency-Check, Trivy, the consumer smoke test and the end-to-end suite (job `e2e`, against the published GHCR augmenter image). The manual `e2e.yml` builds the augmenter from any ref. The `e2e` job needs a token that can read the private GHCR package `platform-pades-augmenter`.

## Key Design Decisions

1. **Go 1.27 baseline (delta #49).** `digitorus/pdfsign` v1.0.0 and `pkcs7` require it; the user approved it. Sibling modules on 1.26 must move before importing this library. `make toolchain-check` keeps the pin identical in the three `go.mod` files.
2. **Extraction validation, not backward compatibility (delta #50).** The Tender golden fixtures check that the extracted code behaves as Tender's did; they are not about production compatibility.
3. **Plain HTTPS for the PDF timestamp path (SL-OQ-17).** `pdfsign` makes its own timestamp request; the library keeps it and re-verifies the token afterwards.
4. **pdfsign quirks.** It calls `time.Now()` in the local zone for `/M`, and the `/Contents` size varies per run, so goldens mask what varies and compare the rest. `SignPDF` may retry when the CMS exceeds the reserved size (delta #3).
5. **Sigstore TSA quirks (delta #53).** It answers 201, uses its own policy OID and needs the `timeStamping` EKU on every CA in the chain.
6. **The augmenter is not trusted (SL-INV-13).** Its output is re-checked in `internal/adapter/pdf`: signed revision byte-identical, exactly one DSS-only update, complete long-term evidence.
7. **An outage is not tamper.** A key service that cannot be reached during `Verify` is `key_unavailable` (retryable), never `signature_invalid`.
8. **Sealing leaf rule (delta #56).** `verify.CheckSealingLeaf`: not a CA, and a key usage, when present, includes `digitalSignature` or `contentCommitment`. Applied at seal, chain load and verify.
9. **Bounded everything (delta #56).** Bulkhead, deadlines, size limits checked before any call (including the augmenter's limit), a bounded chain cache, 429 retried like 5xx.
10. **Metrics only through platform-gincommon (deltas #35, #37, #55).** `outcome` is `success` or `error`; `platform_sealing_*` entries are registry entries, ratified by governance (approved in platform-gincommon v2.10.2, delta #60), not by this repo.
11. **Byte-compat fixtures of our own output (delta #54).** Because the formats are frozen, the output is pinned with goldens.
12. **IDE diagnostics are often stale** (especially for `test/` modules and build tags); `go build` and `go vet` are the source of truth. When reading gate logs, grep for `shouldn't|FAIL|issues`: condensed output once hid an arch-lint failure.

## CI/CD

| Workflow | Trigger | What it does |
|---|---|---|
| `ci.yml` | push/PR to `main` (skips Markdown and diagram-only changes) | `validate-test` ∥ `validate-quality` ∥ `validate-dependencies` (OWASP Dependency-Check); then `trivy` (CVE scan of the module graph, SARIF, SBOM) ∥ `smoke` (a consumer module outside this one, `.github/scripts/consumer-smoke.sh`) ∥ `e2e` (`make test-e2e` against the published GHCR augmenter image; a skipped suite fails) after `validate-test`; then `pr-summary` on PRs. No image jobs: the library ships none |
| `validate-test.yml` (reusable) | called by `ci.yml`, `release.yml` | `make mod-verify`, `make test-ci` (race, coverage, the 98% gate), coverage upload, fuzz smoke |
| `validate-dependencies.yml` (reusable) | called by `ci.yml`, `release.yml` | OWASP Dependency-Check on the root `go.mod` (`.github/scripts/dependency-check.sh`, CVSS ≥ 7, suppressions in `config/dependency-check-suppressions.xml`); needs `NVD_API_KEY` |
| `validate-quality.yml` (reusable) | called by `ci.yml`, `release.yml` | toolchain pin, mod verify, HTML-escape guard, gofmt, tidy drift (3 modules), vet, lint + arch-lint, docs-check, metrics-lint, govulncheck |
| `changelog-check.yml` | PR touching `internal/`, `pkg/`, `go.mod` | `CHANGELOG.md` must change |
| `validate-e2e.yml` (reusable) | called by `ci.yml`, `release.yml` | `make test-e2e` through docker-compose against the published GHCR augmenter image (pulled by `.github/scripts/pull-augmenter-image.sh`, which tries each token); a skipped suite fails; uploads the `e2e-log-<run id>` artifact |
| `release.yml` | `v*` tags or manual | verify tag (on `main`, HEAD) and CHANGELOG section → gates at the tag (test, quality, dependencies and **e2e**) → GitHub Release. **It does not create the tag** |
| `e2e.yml` | manual only | builds the augmenter image from any ref of its repository, runs `make test-e2e` (not a substitute for the release gate) |

Required secrets: `GO_PRIVATE_TOKEN` (private modules) and `NVD_API_KEY` (Dependency-Check). Shell logic lives in `.github/scripts/`; actions are pinned to commit SHAs. Dependabot is disabled (`.github/dependabot.yml.disabled`).

## Extending the Library

- **A new option or operation:** find its LLD section; put shared pure logic in `internal/core`, I/O in the adapter that owns it; expose from `pkg/`; every failure gets a `sealerr` kind and a bounded reason; tests (failure paths and no partial output) in the same commit; update `docs/test-matrix.md`, `ARCHITECTURE.md` and `CHANGELOG.md`. See `/new-reason` for a new reason.
- **A new metric:** `internal/obsregistry` entry (`proposed`, or the central status), collector in `internal/adapter/metrics` via `NewShared*Vec`, nil-safe recording, `make metrics-doc`, `make metrics-lint`.
- **A change to a sealed format:** do not. It needs a new `Seal.Version` and an LLD change.
- **A new Go module:** do not; stop and ask.
- **A dependency bump** (`digitorus/*` especially): use `/dependency-bump`.
- **A release:** use `/release`; Claude prepares, a maintainer tags.

## Project Commands, Agents and Skills

- Commands: `/test`, `/lint`, `/new-reason`.
- Skills: `/release` (prepare the release commit; never tags unless asked), `/dependency-bump` (bump a module or the Go toolchain with the pinning policy).
- Reviewers (read-only subagents): `evidence-trust-reviewer` (trust boundary, secrets, fail-closed), `format-compat-reviewer` (frozen formats, SemVer, CHANGELOG), `docs-consistency-reviewer` (docs against code), `e2e-triager` (names the failing component of a failed or skipped `make test-e2e` / E2E workflow run; read-only, never cleans the stack).
- Hooks (`settings.json`): `pre-edit.sh` refuses edits to generated files (`docs/observability/metric-registry.md`, `coverage.out`); `post-edit.sh` runs `gofmt -w` on edited Go files and regenerates the metric inventory after a registry edit.
