# Spike SL-OQ-17: `pdfsign` timestamp path

Source read: `github.com/digitorus/pdfsign@v1.0.0` (the pin named in LLD §3.1; the Tender `go.mod` was not available to confirm it), files `sign/pdfsignature.go`, `sign/sign.go`, `sign/types.go`. Input for LLD §7.4 (rev 1.6, "Limits of the `pdfsign` timestamp request") and §16 SL-OQ-17.

## Answers

| Question | Answer | Evidence |
|---|---|---|
| Injectable `*http.Client`? | **No.** `GetTSA` builds `&http.Client{}` itself. `SignData.TSA` has only `URL`, `Username`, `Password`. No mTLS, proxy, transport or egress control. | `pdfsignature.go` `GetTSA` (`client := &http.Client{}`), `types.go` `type TSA` |
| Honours the context deadline? | **Yes.** `SignData.Context` is used in `http.NewRequestWithContext`. If it has no deadline, a 30 s client timeout is applied. A nil context becomes `context.Background()`, so the caller must always set it. | `GetTSA`, `ensureContext`, `defaultHTTPTimeout` |
| Retries? | **No retry of the TSA call.** `SignPDF` has a 5-iteration loop, but it retries on `errSignatureTooLong` and re-runs signature creation, which includes the TSA call. See the finding below. | `sign.go` loop (`maxRetries = 5`), `replaceSignature` |
| Sends a nonce? | **Yes.** 128-bit `crypto/rand` nonce, `certReq=true`, hash = `DigestAlgorithm` (SHA-256 default). | `GetTSA` |
| Validates the reply? | Partly. It checks the status through `timestamp.ParseResponse`, that the TSA certificate is included, hash algorithm, imprint and **nonce**. It does **not** check the chain to a trust bundle, the policy OID, the critical EKU, `ESSCertIDv2` or `genTime` skew. | `validateTimestampResponse` |
| Revocation embedding to disable? | The legacy Adobe `RevocationInfoArchival` path is only used when `RevocationFunction` is set. Leaving it nil disables it. For `SubFilterETSICAdESDetached`, v1.0.0 **refuses** non-empty `RevocationData` ("PAdES baseline signatures cannot embed Adobe revocation information"). So there is nothing to switch off beyond leaving `RevocationFunction` nil. | `validateRevocationData`, `fetchRevocationData` |

## Consequences for the LLD

1. **Nonce is checked by `pdfsign`.** LLD §7.4 says the nonce "cannot be compared" on the PDF path. In v1.0.0 it is compared inside `GetTSA`, so §7.3 rule 2 is met in full. Update §7.4.
2. **`HTTPClient`/mTLS is not honoured.** `pades.Config` has `TSAURL` and no client. The TSA must be reachable without client-supplied transport settings, or the PDF path must switch to "sign, then attach the token from the library's own `tsa.Client`". That switch changes the signature bytes, so by §13.1 it needs a new `Seal.Version` before `v0.1.0`. **Decision for the owners.**
3. **Timeout/retry:** only `SignData.Context` bounds the TSA call. Retry per §8.3 is not available on this path.
4. **Library-side checks stay required.** Policy OID, critical EKU, `ESSCertIDv2`, `genTime` skew and chain to the timestamp bundle are all done by the step 9 re-verification (§8.2), as the LLD already specifies.

## New findings the LLD does not mention

- **A. Signature-length retry re-signs and re-timestamps.** `SignPDF` re-runs `createSignature` when the CMS exceeds the reserved size (`errSignatureTooLong`, up to 5 times). Each run calls the key service `Sign` through the `keySigner` and sends a new TSA request. A tenant's transit sign count and TSA count per seal can therefore be up to 5. The pinned key version must hold across retries (§8.2 step 1 already pins it). Operations metrics and rate limits (§11, §21) should count calls, not seals. Reserving enough signature space up front (`SignatureMaxLength`) should avoid the retry.
- **B. `pdfsign` logs with the standard `log` package** (`log.Println("Signature too long, retrying…")`). This is inside a dependency, so the `log` deny list does not apply, but it writes to process stderr. It carries no secret. Note it for §10.3 and `TestLogs_NoSecrets`.
- **C. API naming.** v1.0.0 has no `PAdES_B_T` constant. B-T is `SubFilter = SubFilterETSICAdESDetached` plus `TSA.URL`; PAdES forbids the signing-time attribute and requires `/M` (set from the signing date). Implementation prompt and LLD wording "`PAdES_B_T`" should say this.
- **D.** `pdfsign` v1.0.0 already contains DSS and revocation code (`sign/revocation.go`, `dss_test.go`). The LLD §3.2 rule "only `internal/adapter/pdf` imports `pdfsign`" and SL-D-7 (no production DSS writer) are unaffected, but the revision checker must not call it.

## Not done

- No run against a TSA. The nonce and timeout behaviour is from reading the source, not from a test. Phase 4's `sealtest.NewTSA` fault switches (wrong nonce, wrong imprint) will cover it.
- The pin could not be compared with the Tender `go.mod` (not available).

## Decision (user, accepted; aligned with LLD rev 1.8 / SL-D-8)

Keep `pdfsign`'s own RFC 3161 request. The TSA is reached through Istio mTLS (SL-D-8): the library, and `pdfsign` inside it, send plain HTTP to the pod's own sidecar (`TSA_URL` is `http://.../api/v1/timestamp`, `TSA_MESH_MTLS` / `pades.Config.TSAMeshMTLS` allows it outside local environments). The sidecar provides mTLS and the TSA's `AuthorizationPolicy` provides caller authorization, whatever HTTP client `pdfsign` uses. So the "no injected `HTTPClient`" finding no longer matters for transport. SL-OQ-17 is closed on this basis.

- Earlier wording ("plain HTTPS, Platform to confirm") is superseded by SL-D-8.
- **Remaining open from the spike:** nothing blocks. Deadline is honoured through `SignData.Context`; no retry on the PDF path; nonce is checked by `pdfsign`.
- **Trigger to revisit:** if the TSA ever leaves the mesh and needs client-supplied transport settings, the PDF path moves to "sign, then attach the token from our own `tsa.Client`" as a new `Seal.Version`.
