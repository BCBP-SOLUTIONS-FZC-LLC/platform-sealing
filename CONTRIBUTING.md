# Contributing

This is an internal shared library for BCBP Solutions platform services. This guide covers how to set up a development environment, where code belongs, how to add to the library, how to write tests, and how a release is cut.

## Prerequisites

- Go 1.27 (the toolchain is pinned in `go.mod`, `test/go.mod` and `tools/go.mod`; `make toolchain-check` verifies it). `digitorus/pdfsign` forces 1.27 (LLD Appendix B #49).
- Docker, for the integration suite, the SL-R-1 harness and the end-to-end suite.
- Python 3, for two small scripts (`scripts/docs-check.sh`, `scripts/merge_coverage.py`).
- Read access to the private `platform-gincommon` module (`GOPRIVATE=github.com/BCBP-SOLUTIONS-FZC-LLC/*`).
- `golangci-lint`, `go-arch-lint` and `govulncheck` are pinned in `tools/`; no separate install is needed.

## Development setup

```bash
git clone https://github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing
cd platform-sealing
make setup        # install the git hooks
make tidy         # go mod tidy in the three modules
make lint         # verify the linter passes
make test-unit    # the fast loop
make help         # every target
```

`make setup` installs the git hooks: pre-commit (tidy, fmt, lint, docs, metrics-lint) and pre-push (unit and contract tests, govulncheck, Trivy). Skip once with `--no-verify`, or `SKIP_PREPUSH=1 git push`. Never leave a hook skipped in a pull request: CI runs the same gates.

## Project layout

```
pkg/                 ← Public API (adopters import these; SemVer applies)
  seal pades transit tsa augment trust sealerr config sealing sealtest
internal/
  core/              ← Pure logic: canonical, digest, verify. No network, no x/crypto, no pkg/*
  adapter/transit    ← OpenBao transit and KV (network)
  adapter/tsa        ← RFC 3161 client (network)
  adapter/augment    ← Augmenter client (network)
  adapter/pdf        ← pdfsign wrapper, strict revision checker, CMS, long-term rules (no network)
  adapter/metrics    ← platform_sealing_* collectors and spans, through platform-gincommon
  obsregistry/       ← Library-local metric entries
test/                ← Separate module: unit/, contract/, integration/, e2e/
tools/               ← Separate module: pinned dev tools
scripts/             ← Gate scripts (docs-check, metrics-lint, import checks, coverage merge)
docs/                ← lld/ (design; Appendix B is the delta report), test-matrix.md, observability/, spikes/, architecture/mermaid/
```

**Dependency rule:** `core ← adapter ← pkg`. Inner layers never import outer layers. `.go-arch-lint.yml` is the source of truth for who may import whom, and `ARCHITECTURE.md` has the graph. Only `internal/adapter/{transit,tsa,augment}` open network connections.

## Adding to the library

### A new operation or option on the public API

1. Find the LLD section that specifies it. If there is none, stop and raise it (see the next section).
2. Implement the logic in `internal/core` if it is pure and shared by sealing and verifying, otherwise in the adapter that owns the I/O.
3. Expose it from `pkg/<package>`. Every type in a `pkg/` signature is a `pkg/` type: an adopter must never need an `internal/` import. Constructors return `(*T, error)` and never panic.
4. Give it a `sealerr` kind and one of the bounded reasons on every failure path. A new reason needs an LLD change (it becomes a metric label).
5. Add tests in `test/unit/`, in the same commit, including the failure paths and "no partial output" (SL-INV-2).
6. Update `docs/test-matrix.md`, `ARCHITECTURE.md` (and the `.mmd` source if a flow changed) and `CHANGELOG.md`.

### A new metric

1. Add the entry to `internal/obsregistry` (status `proposed`, owner `platform-sealing`; the same entry goes into the central registry in platform-gincommon, labels, help, buckets). Names are `platform_sealing_*`; no tenant id, digest, key name or error text as a label.
2. Build the collector in `internal/adapter/metrics` with `gincommon.NewShared*Vec`, and record through the nil-safe helpers so an unregistered collector never fails a seal.
3. `make metrics-doc` regenerates `docs/observability/metric-registry.md`; `make metrics-lint` and `TestMetricsStandard_ScrapeValidates` must pass.
4. Ratification is observability governance's decision, not this repo's. When the central registry flips an entry to `approved` and platform-gincommon releases, bump it here and set the same status in `internal/obsregistry`: `make metrics-lint` fails while the two differ (the three `platform_sealing_*` entries have been `approved` since platform-gincommon v2.10.2).

### A new network dependency or a new Go module

Do not add one. Use only the dependencies of LLD §3.1; another module needs an LLD change first. A new package that opens connections needs an arch-lint rule change and a reviewer who owns the LLD.

### A change to a sealed format

Sealed formats are frozen from `v0.1.0`: canonical bytes, the `Seal` JSON, the PAdES profile, the mark geometry and the `Contact` canonicalisation. A change that alters sealed bytes for the same input needs a new `Seal.Version` (SL-P5) and an LLD change. `test/contract` pins the formats; if a golden fixture changes, the change is deliberate, reviewed, and refreshed with `UPDATE_GOLDEN=1 go test ./contract` from `test/`.

## The LLD wins until code lands; then code and tests win (LLD Scope note)

`docs/lld/platform-sealing-lld.md` is the source of truth. If it is wrong, ambiguous or contradictory, stop and raise it: do not pick an interpretation silently. Once code and tests exist for a point, they win, and the gap goes into Appendix B of the LLD (the numbered delta report) so the design can be updated.

## Dependency pinning policy (SL-OQ-10)

`digitorus/*` modules parse untrusted PDF and CMS input, so:

1. Use a released tag where one exists.
2. Otherwise keep the pseudo-version, serve it through the organisation's Go module proxy so it stays available, and review the **source diff** on every bump.
3. Every bump is a pull request that must pass `vuln-check` and `fuzz-smoke`, with the reviewer's note on what changed in the parsers.

Dependabot version updates are disabled (`.github/dependabot.yml.disabled`); a bump is made on purpose.

## Testing requirements

| Layer | Location | Notes |
|-------|----------|-------|
| Unit | `test/unit/` | Black-box with the fakes of `pkg/sealtest`; no Docker, no real network |
| Contract | `test/contract/` | Byte-compat goldens of the library's own output and the observed EU DSS output |
| Integration | `test/integration/` | A real OpenBao dev container (`-tags=integration`) |
| E2E | `test/e2e/` | Real OpenBao, Sigstore TSA, PKI and the augmenter image (`make test-e2e`; the `e2e` job in CI) |
| Fuzz | `test/unit/` | `FuzzOpenPDF`, `FuzzParseToken` (`make fuzz-smoke`) |

Tests live in `test/`, a separate module, not beside production code. Fixtures are synthetic: never commit a real document, key, signature or token.

Every invariant (SL-INV-1 to 13) and canonical test (LLD §14.5) has a named test; keep `docs/test-matrix.md` current. Run the race detector before submitting a PR:

```bash
make race
```

`make test-ci` runs unit, contract and integration tests with `-race`, merges the coverage and fails below **98 %** in `pkg/` (without `pkg/sealtest`, which is test support) and in `internal/core/`. Do not lower the threshold.

## Linting

```bash
make lint arch-lint
```

- `lint` runs golangci-lint. `revive` requires godoc on every exported symbol in `pkg/` (LLD §3.2): add a package doc comment to new packages.
- `depguard` forbids `prometheus`, `otel`, `log` and `slog`: logs, metrics and traces go through `platform-gincommon` only (SL-D-3). No `database/sql`, outbox or broker, and no OpenBao or Vault SDK.
- `arch-lint` enforces the package rules of LLD §3.2, and `scripts/check-network-imports.sh` and `scripts/check-forbidden-deps.sh` back it up.
- `vuln-check` (`govulncheck`) is blocking.

## Pull request checklist

- [ ] `make ci` passes locally (tidy, fmt-check, vet, lint, arch-lint, docs-check, metrics-lint, test-ci, vuln-check)
- [ ] `make race` passes (no data races) and `make fuzz-smoke` passes if a parser changed
- [ ] `make test-e2e` was run (or the E2E workflow) if the change touches OpenBao, the TSA, the augmenter or `SealPDF`
- [ ] New exported symbols have godoc comments
- [ ] New behaviour is covered by tests in `test/unit/` (failure paths included), in the same commit
- [ ] No change to a sealed format, or a new `Seal.Version` and an LLD change
- [ ] No secret, signature, token, OpenBao token, PDF byte or `Attributes` value in a log, an error or a fixture
- [ ] No new module outside LLD §3.1
- [ ] `CHANGELOG.md` `[Unreleased]` section updated (CI requires it for `internal/`, `pkg/` and `go.mod`)
- [ ] LLD Appendix B (`docs/lld/platform-sealing-lld.md`) has a new entry if the code departs from the LLD; `ARCHITECTURE.md` and `docs/architecture/mermaid/` updated if a flow changed
- [ ] If a public API in `pkg/` changed: README and `VERSIONING.md` impact assessed

Do not push or open a pull request without being asked, and never tag a release from a contributor's tooling.

## Commit conventions: cite LLD section numbers

One concern per commit, tests in the same commit, and the LLD section in the subject or body. Use a short imperative subject (≤ 72 characters) and name the area:

```
feat(pades): Verifier.VerifyPDF, CMS and long-term verification (LLD §5.5, §7.5.3, §8.6)
fix(transit): retry HTTP 429 like 5xx and bound the chain cache
docs: ARCHITECTURE.md failure domains and threat model
ci: manual E2E workflow that builds the augmenter image
```

Never log or commit secrets, signatures, tokens or PDF bytes of real documents; fixtures are synthetic.

## Cutting a release

See **[VERSIONING.md § Maintainer release process](./VERSIONING.md#maintainer-release-process-lld-132)** for the full rules. A maintainer tags; tags are never created by automation or by a contributor's tooling. Short version:

1. All gates pass: `make tidy mod-verify toolchain-check fmt-check vet lint arch-lint docs-check metrics-lint test-ci vuln-check fuzz-smoke`, and `make test-e2e` passes (CI runs it on every push, and `release.yml` runs it again at the tag).
2. Move `[Unreleased]` items to a new `## [X.Y.Z] - YYYY-MM-DD` section in `CHANGELOG.md`, and fold the entries of LLD Appendix B into the body of the LLD.
3. A maintainer creates and pushes an annotated tag on `main`: `git tag -a vX.Y.Z -m "vX.Y.Z" && git push origin vX.Y.Z`.
4. `release.yml` verifies that the tag points at HEAD and is reachable from `origin/main` and that the CHANGELOG has a section, runs the CI gates at the tag (including the end-to-end suite), and creates the GitHub Release from the CHANGELOG notes.
5. Tell the adopting teams what changed; a new `Seal.Version` or a Go baseline change needs upgrade notes.
