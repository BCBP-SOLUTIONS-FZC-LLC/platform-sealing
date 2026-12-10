# Implementation prompt: `platform-sealing` v0.1.0

> Paste everything below the line into a coding agent (for example Claude Code) opened at the root of the `platform-sealing` repository. Before you start, fill in the two placeholders in **Inputs**.

---

## Role and goal

You are implementing **`platform-sealing`**, a shared Go library for the Tender Management SaaS platform. It seals evidence: it signs records and PDFs with a per-tenant key held in OpenBao transit, timestamps them with RFC 3161, extends PDFs to PAdES-B-LT through an external augmentation service, and verifies all of it offline.

The design is complete and approved for implementation. **Your job is to build it exactly as specified, not to redesign it.**

## Inputs

| Input | Location |
|---|---|
| The design (single source of truth) | `docs/lld/platform-sealing-lld.md`, **rev 1.5** |
| Tender Service source to extract from | `<TENDER_SERVICE_PATH>` (the files listed in LLD Appendix A) |
| Sibling libraries to imitate | `<PLATFORM_LIBS_PATH>/platform-audit` (layout, CI, Makefile, `tools/` module), `<PLATFORM_LIBS_PATH>/platform-gincommon` (logger, metrics, tracer) |
| Go module | `github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing`, `go 1.26.0`, `toolchain go1.26.11` |

Read the whole LLD before writing any code. Re-read the relevant section before each phase. Cite LLD section numbers (for example `§7.5.4`) in commit messages, code comments on non-obvious rules, and test names where the LLD names them.

## Rules that apply to every phase

1. **The LLD wins over your judgment.** If the LLD looks wrong, ambiguous or contradicts itself, **stop and report it**. Name the sections and propose a fix. Do not silently pick an interpretation. Once code lands, code and tests win over the LLD (Scope note), so a gap you fix in code must also be reported for an LLD update.
2. **Stay in scope.** Do not build `platform-pades-augmenter` (SL-D-7: Platform builds it later). Do not write a production DSS/VRI writer: the only DSS writer is the **test-only** fake `sealtest.NewAugmenter` (§5.8). Do not implement B-LTA, algorithm agility, TSA profiles beyond `platform`, or `cmd/sealverify` (SL-OQ-14, 15, 20, 8).
3. **Sealed formats are frozen.** Never change canonical bytes, the `Seal` JSON form (§4.1), the PAdES profile, the mark geometry constants (SL-INV-7) or `Contact` canonicalisation. The golden tests (§14.3, §19.3) enforce this.
4. **Imports (SL-D-3, §3.2).** Logs, metrics and traces only through `platform-gincommon`. No direct `prometheus/*`, `go.opentelemetry.io/*`, `log`, `log/slog` or any logging module. No `database/sql`, driver, outbox or broker client. No OpenBao or Vault SDK: speak the HTTP surface of §7 directly. Only `internal/adapter/{transit,tsa,augment}` open network connections. Encode all of this in `go-arch-lint` from the first commit.
5. **No secrets in logs (§10.3).** Never log signatures, tokens, OpenBao tokens, PDF bytes, `Attributes` values or request or response bodies. `TestLogs_NoSecrets` must cover every flow.
6. **Fail closed (SL-P3, SL-INV-2).** Every public operation returns complete, verified output or an error. There is no partial result, ever.
7. **Constructors return `(*T, error)`** and never panic (§5.1). Every exported type and function in §5 exists with the exact signature shown, unless you report a reason not to.
8. **Dependencies (§3.1).** Use only the listed modules. Copy the pins of `digitorus/*` and `gowebpki/jcs` from the Tender `go.mod`. Adding any other module is a stop-and-ask.
9. **Commits.** Small and reviewable, one concern each, with tests in the same commit as the behaviour. Do not push or open pull requests unless asked.

## Build order (follows LLD §19.1)

Work through the phases in order. **At each "Stop" checkpoint, report and wait for approval before continuing.**

### Phase 0: Repository skeleton

- `go.mod`, the package layout of §3 (empty packages with `doc.go` citing their LLD section), the `tools/` module, `Makefile` with every target of §13.2, `golangci-lint` and `go-arch-lint` configs carrying the §3.2 rules, CI workflow mirroring `platform-audit`.
- `README.md`, `ARCHITECTURE.md`, `VERSIONING.md`, `CHANGELOG.md`, `CONTRIBUTING.md` (including the SL-OQ-10 pinning policy), `SECURITY.md`: stubs with headings, filled in Phase 5.
- **Done when** `make lint arch-lint test-ci` passes on the empty skeleton.

### Phase 1: Golden fixtures from unmodified Tender code (§14.3, §19.3)

- Before extracting anything, write contract tests in `test/contract/` that run the **unmodified** Tender code with a fixed key, fixed clock and fixed timestamp response, and capture: canonical bytes for a set of records, and the **signed revision** of sealed PDFs (§14.3 item 2; list the fields `pdfsign` randomises).
- Store fixtures under `test/contract/testdata/`. These are the byte-compat reference for the rest of the work.
- **Stop:** report the fixture set and anything in the Tender code that already differs from the LLD.

### Phase 2: Spikes (§19.1 step 3)

1. **SL-OQ-17 (`pdfsign` timestamp path).** Read the pinned `pdfsign` source. Answer: does its TSA request use an injectable `*http.Client`, honour the context deadline, retry, send a nonce? Is there revocation embedding that must be disabled (§7.5.2)? Write the answer as a short report for §7.4.
2. **SL-R-1 (EU DSS output shape, §16.4).** Run EU DSS **6.5.1** once, with the augmenter's exact settings (augmenter LLD §6.1: `PAdESService.extendDocument`, `PAdES_BASELINE_LT`, the PDFBox `IPdfObjFactory` set explicitly, **`setIncludeVRIDictionary(true)`**, since the default `false` writes no VRI), from a small Java harness in Docker, to extend a B-T PDF produced by the Tender code to B-LT, using a throwaway test CA with OCSP and CRL. Capture the appended incremental update **object by object**: catalog changes, DSS, VRI, `/Extensions`, `/Info`, xref form, object streams. Commit the output as `test/contract/testdata/eudss-augmented.pdf` with a text listing of its objects.
- **Stop:** report both findings and the exact §7.5.2 / §7.5.4 allowlist changes they require. Do not implement the §7.5.4 checker until this is approved (SL-R-1 gating).

### Phase 3: Extraction and core (§19.1 step 3)

Extract per Appendix A, removing all Tender types:

- `internal/core/canonical` + `seal.Canonical` (add the ±2^53 integer rule, §4.1), `internal/core/digest`.
- `pkg/transit` + `internal/adapter/transit`: Kubernetes auth and renewal at 2/3 lease, `TokenFile` refused outside local, `403` → one re-login + one retry, `singleflight` (§6.3), `Sign`, `LatestVersion`, `SealableVersion`, `PublicKey` (P-256 only), `Chain` with the §7.2 rules (leaf key equality, validity, signing-bundle chain, cache until `NotAfter`), `CryptoSigner` (§10.5), `NewArchiveKeySource`.
- `pkg/tsa` + `internal/adapter/tsa`: §7.3 rules 1 to 4, `crypto/rand` nonce, retry only on network error or 5xx (§8.3), `Anchor` with the 32-byte rule.
- `pkg/trust`: `Bundle` with separate pools, `LoadBundle` refusals (§5.7).
- `pkg/seal`: `RecordSealer`, `Verifier.Verify`, `VerifyAnchor`, `ParseSeal`, `ParseAnchor`, `Clock` (§5.4, §8.1, §8.4, §8.7).
- `pkg/sealerr`: kinds and `VerifyError` (§17).
- **Done when** the Phase 1 canonical fixtures pass byte for byte and all §14.5 tests for these packages exist and pass.
- **Stop:** report.

### Phase 4: PDF sealing and verification (§19.1 step 4)

- `internal/adapter/pdf` + `pkg/pades`: `SealPDF` steps 1 to 12 of §8.2. That includes the sealable-version pin, the limits and the panic `recover` (SL-OQ-12), the fixed mark geometry, the `keySigner` (SHA-256 only, pinned version), the failure classification of step 8, and the step 9 re-verification (imprint over the CMS signature value, chain, EKU, policy, skew).
- `pkg/augment` + `internal/adapter/augment`: the `POST /v1/extend` client of §1.10 and §5.6a, with the error-code mapping of §7.5.4.
- §7.5.4 output acceptance: signed-revision byte-prefix check, the revision checker with the SL-R-1-aligned allowlist (parse `/ObjStm` and xref streams), LT verification.
- `pades.Verifier.VerifyPDF`: §8.6 steps 1 to 9 and the §7.5.3 LT rules, fully offline; `AcceptBT` only for the golden test.
- `pkg/sealtest`: `NewTransit`, `NewTSA`, `NewCA`, `NewRevocation`, `NewAugmenter` (test-only DSS writer), `NewPDF`, each with the fault switches of §5.8.
- **Done when** the PDF golden fixture matches on the signed revision, `eudss-augmented.pdf` passes §7.5.4 and `VerifyPDF`, and every PDF test in §14.5 passes, including the SL-INV-9, 10, 11, 12 and 13 tests.
- **Stop:** report.

### Phase 5: Observability, `pkg/sealing`, docs (§11, §5.9)

- Collectors and spans exactly as §11.2 and §11.5, through `gincommon` constructors; library-local registry entries marked `Proposed`; `metrics-lint`; `InitMetrics` fail-soft with `RegistrationWarning`; `Probe` (§20.1).
- `pkg/config.FromEnv` for every variable in §12, including the deprecated `TSA_TRUST_BUNDLE_FILE` fallback.
- Integration tests of §14.2 with an OpenBao dev container. Mark the ones needing the real augmenter `//go:build augmenter` and skip them in default CI until Platform's augmenter exists.
- Fuzz targets `FuzzOpenPDF` and `FuzzParseToken`; `fuzz-smoke` in CI.
- Fill in `README.md` (integration guide with a full wiring example from §6.2), `ARCHITECTURE.md` (diagrams from §8 as `.mmd` files, `docs-check` drift gate), `CHANGELOG.md`.
- **Done when** every §13.2 gate passes, coverage is ≥ 95 % in `pkg/*` and `internal/core/...`, and `govulncheck` is clean.
- **Stop:** report readiness for `v0.1.0`. Do not tag the release yourself.

## Definition of done for v0.1.0

- Every public API in §5 exists with the specified signature, or the deviation is reported and approved.
- Every invariant SL-INV-1 to SL-INV-13 has a named test, and every test listed in §14.5 exists and passes.
- Golden byte-compat (canonical and PDF signed revision) and the SL-R-1 fixture pass.
- All §13.2 CI gates pass. No direct observability, database or broker imports.
- A short **LLD delta report**: every place the code had to differ from rev 1.5, and the SL-OQ-17 and SL-R-1 findings, ready to fold into LLD rev 1.6.

## Reporting format at each stop

1. What was built (packages, key types), with LLD sections.
2. Test results: unit, contract, integration, coverage, lint, arch-lint.
3. Deviations from the LLD, each with a reason and a proposed LLD change.
4. Open questions that block the next phase.
5. What the next phase will do.
