# End-to-end suite

`make test-e2e` builds `pkisrv`, starts `docker-compose.yaml` (repository root) (OpenBao, the Sigstore TSA, the real
`platform-pades-augmenter` image, and the test PKI/TSA) and runs
`TestE2E_*` against it with `-tags=e2e`.

Needs Docker, and the augmenter image: build it in the augmenter repository
(`docker build -t platform-pades-augmenter:dev .`) or set `AUGMENTER_IMAGE`.
`OPENBAO_IMAGE` and `PKI_IMAGE` override the other two. The suite skips, with
the reason, when Docker or the augmenter image is missing.

## Augmenter-specific cases

- `TestE2E_AugmenterReportsRevocationAsFailure`: a revoked sealing certificate shows as `outcome="failure"`, `code="revoked"` on the augmenter's `/metrics`.
- `TestE2E_ConcurrentSeals`: six tenants seal at once; each result verifies as B-LT.
- `TestE2E_AugmenterKeepsDocumentContentOut`: a marker string in the PDF never reaches the augmenter's logs or metrics, on success or refusal.
- `TestE2E_AugmenterSizeLimit`: the compose augmenter runs with the chart's 20 MiB limit (`AUGMENTER_MAX_PDF_BYTES`); a 21 MiB PDF is refused and surfaces as `ErrSealingUnavailable` / `augment_invalid`.

Not covered: a revoked TSA certificate (it would poison the shared stack for later tests; the augmenter's own tests cover it).
