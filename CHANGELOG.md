# Changelog

All notable changes. Format: Keep a Changelog; SemVer (see VERSIONING.md).

## [Unreleased]

### Added

- Repository skeleton: module layout, Makefile gates, lint and arch-lint rules, CI (LLD §3, §13.2).
- `pkg/seal`: `RecordSealer.Record`, `Verifier.Verify` and `VerifyAnchor`, RFC 8785 canonical form, `Seal` and `Anchor` JSON forms (LLD §4, §8.1, §8.4).
- `pkg/pades`: `Verifier.VerifyPDF` with the strict revision checker, CMS check and long-term rules; supports signed revisions with cross-reference and object streams (LLD §5.5, §7.5.3, §7.5.4, §8.6).
- `pkg/augment`: HTTP client for the augmentation service (LLD §5.6a).
- `pkg/trust`, `pkg/sealerr`.
- `pkg/sealtest`: test CA, TSA, OpenBao transit over TLS, OCSP/CRL, PDF generator, test-only augmenter (LLD §5.8).
- Metrics, spans and `sealing.InitMetrics` (LLD §11); `make metrics-lint` and the generated `docs/observability/metric-registry.md`.
- `FuzzOpenPDF`, `FuzzParseToken` and `make fuzz-smoke`.
- Fixtures from stock EU DSS 6.5.1 for classic and object-stream inputs (SL-R-1, closed).
- `pkg/transit` (OpenBao transit client, chain checks, `CryptoSigner`, `NewArchiveKeySource`) and `pkg/tsa` (RFC 3161 client, §7.3 rules 1 to 4), extracted from the Tender Service (LLD §5.3, §5.6, §6.3, §7).
- `pades.PDFSealer.SealPDF`: pdfsign wrapper, key-version pin, timestamp re-verification, §7.5.4 acceptance of the augmenter's output (LLD §8.2).
- `sealing.Probe`, `pkg/config.FromEnv` and `FromLookup` (LLD §5.9, §12).
- Integration suite against an OpenBao container (`-tags=integration`) and an end-to-end suite with the real augmenter and the Sigstore timestamp authority in `docker-compose.yaml` (`make test-e2e`).

- Byte-compat fixtures frozen at v0.1.0: canonical vectors, `Seal` and `Anchor` JSON, signed revision of the sealed Tender sample PDFs (LLD §14.3 item 2, SL-P5).

- Spans go through `gincommon.StartSpan` as client spans and carry `outcome` and `key_version` (`gincommon.SetSpanAttribute`); metrics are built from the central registry (platform-gincommon v2.10.1).

- Hardening (delta #56): sealing-leaf key-usage and CA check; `WithMaxConcurrentSeals` (default 8, `SEALING_MAX_CONCURRENT_SEALS`); early refusal of a PDF the augmenter cannot take (`AUGMENTER_MAX_PDF_BYTES`); HTTP 429 retried; bounded chain cache; library version from build info.

### Not yet

- Golden fixtures from the Tender Service's own output (LLD §14.3 item 1): extraction validation before Tender adopts the library (delta #50).
- Governance ratification of the `platform_sealing_*` metrics (delta #35, status `proposed` in the central registry).
