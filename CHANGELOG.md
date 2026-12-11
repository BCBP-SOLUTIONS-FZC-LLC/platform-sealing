# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) (see [VERSIONING.md](./VERSIONING.md)).

## [Unreleased]

### Added

- **The end-to-end suite gates the release** (`release.yml`, job `validate-e2e`, a dependency of `publish`): the suite now lives in the reusable `validate-e2e.yml`, called by `ci.yml` and `release.yml`, so a tag is not released unless the suite passes at the tagged commit against the published augmenter image. CI only: no Go code changes.
- **The end-to-end suite runs in CI** (`ci.yml`, job `e2e`, after `validate-test`, in parallel with `trivy` and `smoke`): `make test-e2e` through `docker-compose.yaml` (OpenBao, the Sigstore TSA, the test PKI) against the published `platform-pades-augmenter` image from GHCR; a skipped suite fails the job; the PR summary has a row for it. The manual `e2e.yml` stays, for an augmenter built from any ref. The job needs a token that can read the private GHCR package. CI only: no Go code changes.

### Not yet

- Golden fixtures from the Tender Service's own output (LLD §14.3 item 1): extraction validation before Tender adopts the library (delta #50).

## [0.1.0] - 2026-12-12

> **Versioning:** the first release: a `v0` minor in which the Go API may still change. The sealed formats (canonical bytes, `Seal` and `Anchor` JSON, the PAdES profile, the mark geometry, the `Contact` canonicalisation) are frozen from this release (`test/contract` pins them).

### Added

- **Repository skeleton:** module layout, Makefile gates, lint and arch-lint rules, CI (LLD §3, §13.2).
- **`pkg/seal`:** `RecordSealer.Record`, `Verifier.Verify` and `VerifyAnchor`, RFC 8785 canonical form, `Seal` and `Anchor` JSON forms (LLD §4, §8.1, §8.4).
- **`pkg/pades`:** `Verifier.VerifyPDF` with the strict revision checker, CMS check and long-term rules; supports signed revisions with cross-reference and object streams (LLD §5.5, §7.5.3, §7.5.4, §8.6).
- **`pades.PDFSealer.SealPDF`:** pdfsign wrapper, key-version pin, timestamp re-verification, §7.5.4 acceptance of the augmenter's output (LLD §8.2).
- **`pkg/transit`** (OpenBao transit client, chain checks, `CryptoSigner`, `NewArchiveKeySource`) and **`pkg/tsa`** (RFC 3161 client, §7.3 rules 1 to 4), extracted from the Tender Service (LLD §5.3, §5.6, §6.3, §7).
- **`pkg/augment`:** HTTP client for the augmentation service (LLD §5.6a).
- **`pkg/trust`, `pkg/sealerr`:** trust bundles; error kinds, `VerifyError` and bounded `Reason*` constants.
- **`pkg/config`, `pkg/sealing`:** `config.FromEnv` and `FromLookup`; `sealing.InitMetrics` and `sealing.Probe` (LLD §5.9, §11, §12).
- **`pkg/sealtest`:** test CA, TSA, OpenBao transit over TLS, OCSP/CRL, PDF generator, test-only augmenter (LLD §5.8).
- **Metrics and spans:** `platform_sealing_*` collectors built from the central registry (platform-gincommon v2.10.2, where governance ratified the three entries: status `approved`, delta #60; `make metrics-lint` checks our status against the central registry's); spans go through `gincommon.StartSpan` as client spans and carry `outcome` and `key_version` (`gincommon.SetSpanAttribute`). `make metrics-lint` and the generated `docs/observability/metric-registry.md`.
- **Hardening (delta #56):** `WithMaxConcurrentSeals` (default 8, `SEALING_MAX_CONCURRENT_SEALS`); early refusal of a PDF the augmenter cannot take (`AUGMENTER_MAX_PDF_BYTES`); the library version in the metrics label comes from build info.
- **Tests:** `FuzzOpenPDF`, `FuzzParseToken` and `make fuzz-smoke`; fixtures from stock EU DSS 6.5.1 for classic and object-stream inputs (SL-R-1, closed); an integration suite against an OpenBao container (`-tags=integration`); an end-to-end suite with the real augmenter and the Sigstore timestamp authority in `docker-compose.yaml` (`make test-e2e`); `test/e2e/mkbt`, a tool that makes a B-T PDF under a running PKI.
- **Byte-compat fixtures** frozen at v0.1.0: canonical vectors, `Seal` and `Anchor` JSON, signed revision of the sealed Tender sample PDFs (LLD §14.3 item 2, SL-P5; delta #54).
- **Build and CI:** a Makefile in the layout of the IAM services (`help`, `ci`, `race`, `cover`, `build`, `godoc`, `e2e-clean`); pre-commit and pre-push git hooks; a pipeline in the layout of platform-gincommon (reusable `validate-test` and `validate-quality`, `release`, `changelog-check`, PR summary, templates, `CODEOWNERS`) and a manual E2E workflow.
- **Docs:** `ARCHITECTURE.md`, `README.md`, `CONTRIBUTING.md`, `VERSIONING.md`, `SECURITY.md` and this file in the layout of platform-gincommon's; four more diagrams under `docs/architecture/mermaid`.
- **OWASP Dependency-Check** in CI and the release gate (`validate-dependencies.yml`, `.github/scripts/dependency-check.sh`): the CLI at a pinned version and SHA-256, the experimental Go analyzer on the root `go.mod`, blocking at CVSS 7; suppressions only in `config/dependency-check-suppressions.xml` (reason, owner, expiry). Needs the secret `NVD_API_KEY`. Trivy and govulncheck stay the primary gates.
- **The e2e stack uses the published augmenter image** (`ghcr.io/bcbp-solutions-fzc-llc/platform-pades-augmenter:latest`, `linux/amd64`; `AUGMENTER_IMAGE` overrides) with `AUGMENTER_PKI_ALLOW_PLAIN_HTTP` and `AUGMENTER_QUEUE_WAIT` set for the test stack; `test/e2e/README.md` lists them. 11 of 11 e2e tests pass.

### Changed

- **Go baseline `go 1.27.0`** (toolchain `go1.27.5`): forced by `digitorus/pdfsign` v1.0.0 and `pkcs7` (delta #49). Platform modules still on Go 1.26 must move before they import this library.
- **Metric `outcome` is `success` or `error`**, matching the registry's enum (the registry's `failure` is unused; delta #55).
- **Timestamp trust bundle:** `TSA_TRUST_BUNDLE_ROOTS_FILE` and `TSA_TRUST_BUNDLE_INTERMEDIATES_FILE` replace the single-file `TSA_TRUST_BUNDLE_FILE`, which is deprecated and reported in `Settings.Warnings`.

- **Coverage gate is 98 %** in `pkg/` (without `pkg/sealtest`, which is test support and only reported) and in `internal/core/` (was 95 % in both; delta #59). Now `pkg/` 98.6 %, `internal/core/` 98.2 %.
- **Lint:** `.golangci.yml` is in the layout of the IAM services (standard set plus `bodyclose`, `noctx`, `nilerr`, `unparam`; test code excluded from `noctx` and `unparam`). `canonical` now refuses, instead of passing, a JSON decode error that cannot occur; an unused return value of the metrics set swap was removed.

### Fixed

- **`IsRetryable` no longer retries `augment_invalid`:** an `ErrSealingUnavailable` with reason `augment_invalid` (the augmenter refused the PDF with `bad_input`, including 413 for a PDF over its limit, or its output failed the §7.5.3 checks) is not retryable, as LLD §16 says. Other `ErrSealingUnavailable` reasons still are. The kind and reason are unchanged.
- **HTTP 429 is retried like a 5xx** in the transit client, the TSA adapter and the augment adapter, instead of failing at once (delta #56).
- **The transit certificate-chain cache is bounded** (4096 entries; expired leaves are evicted first, then least recently used) instead of growing with every tenant and key version.
- **The byte-compat golden for object-stream PDFs no longer flakes:** the xref-stream data varies per run and is masked (delta #54).

### Security

- **The sealing leaf is checked as an end-entity signing certificate:** `verify.CheckSealingLeaf` rejects a CA, and a key usage without `digitalSignature` or `contentCommitment`. It runs at seal time (`transit` chain loading, `pades` chain check) and in `CheckSignerChain` and the long-term check at verify time (delta #56).
- **A bulkhead bounds concurrent `SealPDF` calls**, and an oversized PDF is refused before it reaches the augmenter, so one tenant or one slow peer cannot exhaust the process or the augmenter.
- **The signing bundle is required (delta #57). Breaking for adopters that ran without one:** `pades.New`, `pades.NewVerifier` and `transit.New` return `ErrConfig` without a signing bundle, and `config.FromLookup` fails on a missing `SEALING_TRUST_BUNDLE_ROOTS_FILE`. Before, `VerifyPDF` then skipped the signer chain and its revocation, and `pades.New` took a loopback TSA host as "local". The explicit opt-outs, for local development only, are `Config.AllowNoSigningBundle`, `VerifyOptions.AllowNoSigningBundle`, `transit.WithoutSigningBundle()` and `SEALING_ALLOW_NO_SIGNING_BUNDLE=true`.
- **`Record` verifies the key service's signature** under its public key before it stamps it, so a faulty OpenBao cannot produce a seal that never verifies (delta #58).
- **`seal.WithChainSource`** (new, optional): `Record` signs only with the key version whose certificate chain was checked and refuses an answer for another version (delta #58).
- **A span records the error's kind and reason, not its text**, so nothing a peer sent reaches a trace (delta #58).
- **`Probe` reuses the TSA result for `ProbeTargets.TSACacheTTL`** (default 5 s, negative disables), so a readiness endpoint cannot spend the TSA quota (delta #58).
- **New refusals, so stored evidence can be affected:** `CheckSealingLeaf` refuses a leaf whose extended key usage is only serverAuth, codeSigning, timeStamping or OCSPSigning (any other or unknown purpose passes); the TSA, augmenter and `pades.New` URLs refuse credentials (delta #58).
- **Accepted limits, recorded in LLD Appendix B #58:** record seals carry no certificate and no TSA revocation evidence; `Contact` is bounded by the PDF size cap; pdfsign's own timestamp request follows its own redirect and size rules.

[Unreleased]: https://github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/releases/tag/v0.1.0
