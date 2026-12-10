# LLD delta report (for LLD rev 1.7)

Every place the code or a spike differs from, or adds to, LLD rev 1.6. Kept current through the phases and folded into the LLD at v0.1.0.

| # | LLD § | Change | Source |
|---|---|---|---|
| 1 | §7.4, SL-OQ-17 | `pdfsign` v1.0.0 sends and verifies a 128-bit nonce, so §7.3 rule 2 holds on the PDF path. Replace "cannot be compared" | SL-OQ-17 spike |
| 2 | §7.4, SL-OQ-17 | Keep `pdfsign`'s request. LLD rev 1.8 (SL-D-8) already covers transport: the TSA is behind Istio mTLS, so the injected `HTTPClient` is not needed. §7.4 should record the answers (nonce checked by `pdfsign`, deadline via context, no retry) and mark SL-OQ-17 closed | SL-OQ-17 spike, SL-D-8 |
| 3 | §8.2, §11, §21 | `SignPDF` retries up to 5 times when the CMS exceeds the reserved size; each retry calls transit `Sign` and the TSA again. Count calls, not seals; reserve signature space up front | SL-OQ-17 spike |
| 4 | §10.3 | `pdfsign` writes one line to the standard `log` package in the retry path (no secret). Account for it in `TestLogs_NoSecrets` | SL-OQ-17 spike |
| 5 | §5.5, §8.2 | v1.0.0 has no `PAdES_B_T` constant: B-T is the ETSI CAdES detached subfilter plus a TSA URL (no signing-time attribute, `/M` set) | SL-OQ-17 spike |
| 6 | §7.5.2 | Stock EU DSS 6.5.1 adds `/DSS` to the same-numbered catalog and writes no `/Extensions /ESIC` on PDF 1.5. Drop the ESIC clause. Trailer gains a new `/ID` when the input has none. DSS dict has no `/Type`; streams have no `/Filter`. VRI key = uppercase hex SHA-1 of the full padded `/Contents` | SL-R-1 spike (provisional: pdfsign input) |
| 7 | §7.5.4 | Observed update uses a classic xref table with `/Prev` and no `/ObjStm`; signed revision byte-identical. Checker still parses xref streams and `/ObjStm`, which this run did not exercise. Re-run with Tender input | SL-R-1 spike |
| 8 | §7.5.1, §7.5.3 | "Evidence produced at or after the signature time" cannot hold for a Root CRL (its `thisUpdate` precedes the timestamp). DSS only logs a warning. Needs a CRL rule (valid at augmentation) and an OCSP `producedAt >= T` rule | SL-R-1 spike, open |
| 9 | §1.10, augmenter LLD | 6.5.1 needs explicit `dss-cms-*` and `dss-crl-parser-*` modules; `TSPSource` is mandatory even for LT (unused); missing revocation throws `AlertException` | SL-R-1 spike |
| 10 | §17.1 | `sealerr` adds, beyond the listed `VerifyError`: `Error` (kind + bounded reason + cause) with `New`, `ReasonOf` and `IsRetryable`, and exported `Reason*` constants for the §11.2 closed set. Needed so non-verification failures carry the `reason` that §9 and §11 require. `ErrConfig` errors carry no reason | Phase 3 |
| 11 | §3.2 | `internal/core` may not import `pkg/*`, yet adapters must return `sealerr` kinds and take `trust.Bundle`, both in `pkg/`. Resolution in code: `pkg/sealerr` and `pkg/trust` are stdlib-only leaf packages that adapters and `pkg/*` may import; `internal/core` keeps its own sentinels (`canonical.ErrInvalid`) and `pkg/seal` maps them to `sealerr` kinds | Phase 3 |
| 12 | §5.7 | `LoadBundle`/`ParseBundle` also refuse: any PEM block that is not `CERTIFICATE` (so a private key in a bundle file is a startup error), data after the last PEM block, an unparsable certificate, and a roots-file certificate that is not self-signed (issuer equal to subject and a verifying self-signature). Added `ParseBundle` refusals match `LoadBundle` | Phase 3 |
| 13 | §4.1 | Integer rule detail: it applies to integer literals in the marshalled JSON. A literal with a fraction or exponent is a float by the caller's choice and is left to JCS (a number overflowing a double, such as `1e999`, is refused by JCS as `ErrInvalidInput`). A `float64` of 2^60 marshals as an integral literal and is refused. ±2^53 itself is allowed | Phase 3 |
