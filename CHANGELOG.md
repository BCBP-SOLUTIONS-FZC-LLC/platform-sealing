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

### Not yet

- `pkg/transit`, `pkg/tsa`, `pades.PDFSealer`, `sealing.Probe`, `config.FromEnv`: they wait on the Tender Service for golden fixtures (SL-P5).
