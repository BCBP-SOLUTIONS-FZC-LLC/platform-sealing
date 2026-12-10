# LLD delta report (for LLD rev 1.7)

Every place the code or a spike differs from, or adds to, LLD rev 1.6. Kept current through the phases and folded into the LLD at v0.1.0.

| # | LLD § | Change | Source |
|---|---|---|---|
| 1 | §7.4, SL-OQ-17 | `pdfsign` v1.0.0 sends and verifies a 128-bit nonce, so §7.3 rule 2 holds on the PDF path. Replace "cannot be compared" | SL-OQ-17 spike |
| 2 | §7.4, SL-OQ-17 | Decision: keep `pdfsign`'s request over plain HTTPS; the injected `HTTPClient` is not used on the PDF timestamp path. Assumption: TSA reachable without client-supplied transport settings. SL-OQ-17 closed | SL-OQ-17 spike, user decision |
| 3 | §8.2, §11, §21 | `SignPDF` retries up to 5 times when the CMS exceeds the reserved size; each retry calls transit `Sign` and the TSA again. Count calls, not seals; reserve signature space up front | SL-OQ-17 spike |
| 4 | §10.3 | `pdfsign` writes one line to the standard `log` package in the retry path (no secret). Account for it in `TestLogs_NoSecrets` | SL-OQ-17 spike |
| 5 | §5.5, §8.2 | v1.0.0 has no `PAdES_B_T` constant: B-T is the ETSI CAdES detached subfilter plus a TSA URL (no signing-time attribute, `/M` set) | SL-OQ-17 spike |
