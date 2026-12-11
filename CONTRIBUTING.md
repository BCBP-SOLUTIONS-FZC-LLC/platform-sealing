# Contributing

## Setup (`make setup`)

`make setup` installs the git hooks: pre-commit (tidy, fmt, lint, docs, metrics-lint) and pre-push (unit and contract tests, govulncheck). Skip once with `--no-verify`, or `SKIP_PREPUSH=1 git push`. You need Go 1.27 (the toolchain is pinned in `go.mod`, `test/go.mod` and `tools/go.mod`; `make toolchain-check` verifies it), Docker for the SL-R-1 harness and integration tests, and Python 3 for two small scripts.

## Gates before a pull request (`make lint arch-lint test-ci`)

```sh
make fmt-check vet toolchain-check vuln-check lint arch-lint test-ci
make metrics-lint docs-check
```

- `test-ci` runs the unit and contract tests with the race detector and fails below **95 %** coverage in `pkg/` and in `internal/core/`.
- `arch-lint` enforces the package rules of LLD §3.2: only `internal/adapter/{transit,tsa,augment}` open network connections; `internal/core` imports no `pkg/*` and no `x/crypto`.
- `lint` (depguard) forbids `prometheus`, `otel`, `log` and `slog`: logs, metrics and traces go through `platform-gincommon` only (SL-D-3). No `database/sql`, outbox or broker, and no OpenBao or Vault SDK.
- `vuln-check` (`govulncheck`) is blocking. `fuzz-smoke` runs `FuzzOpenPDF` and `FuzzParseToken`.

Tests live in `test/` (a separate module): `test/unit`, `test/contract` (golden and EU DSS fixtures), `test/integration` (OpenBao dev container, `-tags=integration`; the ones needing the real augmenter use `-tags=augmenter`).

## Dependency pinning policy (SL-OQ-10)

Use only the dependencies of LLD §3.1; adding another module needs an LLD change first. `digitorus/*` modules parse untrusted PDF and CMS input, so:

1. Use a released tag where one exists.
2. Otherwise keep the pseudo-version, serve it through the organisation's Go module proxy so it stays available, and review the **source diff** on every bump.
3. Every bump is a Renovate pull request that must pass `vuln-check` and `fuzz-smoke`, with the reviewer's note on what changed in the parsers.

## The LLD wins until code lands; then code and tests win (LLD Scope note)

`docs/lld/platform-sealing-lld.md` is the source of truth. If it is wrong, ambiguous or contradictory, stop and raise it: do not pick an interpretation silently. Once code and tests exist for a point, they win, and the gap goes into `docs/lld-delta.md` so the LLD can be updated.

Sealed formats are frozen from `v0.1.0`: canonical bytes, the `Seal` JSON, the PAdES profile, the mark geometry and the `Contact` canonicalisation. A change that alters sealed bytes for the same input needs a new `Seal.Version` (SL-P5).

## Commit conventions: cite LLD section numbers

One concern per commit, tests in the same commit, and the LLD section in the subject or body: `feat(pades): Verifier.VerifyPDF, CMS and long-term verification (LLD §5.5, §7.5.3, §8.6)`. Never log or commit secrets, signatures, tokens or PDF bytes of real documents; fixtures are synthetic.
