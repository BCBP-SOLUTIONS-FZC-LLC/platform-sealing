# End-to-end suite

`make test-e2e` builds `pkisrv`, starts `docker-compose.yaml` (repository root) (OpenBao, the Sigstore TSA, the real
`platform-pades-augmenter` image, and the test PKI/TSA) and runs
`TestE2E_*` against it with `-tags=e2e`.

In GitHub, run the **E2E** workflow from the Actions tab (`.github/workflows/e2e.yml`, manual trigger): it builds the
augmenter image from `platform-pades-augmenter` (input `augmenter_ref`, default `main`) and runs this suite; it fails if any
test is skipped. It needs `GO_PRIVATE_TOKEN` to be able to read that repository.

Locally it needs Docker. The augmenter image defaults to the published
`ghcr.io/bcbp-solutions-fzc-llc/platform-pades-augmenter:latest` (the suite pulls it when it is missing; log in to
ghcr.io first if the registry asks). The image is `linux/amd64` only, so on Apple Silicon it runs under emulation (the
compose file pins the platform; `AUGMENTER_PLATFORM` overrides it). `latest` moves: set `AUGMENTER_IMAGE` to a tag or
digest to pin it, or to a local build (`docker build -t platform-pades-augmenter:dev .` in the augmenter repository).
`OPENBAO_IMAGE` and `PKI_IMAGE` override the other two. The suite skips, with
the reason, when Docker or the augmenter image is missing.

## Augmenter-specific cases

- `TestE2E_AugmenterReportsRevocationAsFailure`: a revoked sealing certificate shows as `outcome="failure"`, `code="revoked"` on the augmenter's `/metrics`.
- `TestE2E_ConcurrentSeals`: six tenants seal at once; each result verifies as B-LT.
- `TestE2E_AugmenterKeepsDocumentContentOut`: a marker string in the PDF never reaches the augmenter's logs or metrics, on success or refusal.
- `TestE2E_AugmenterSizeLimit`: the compose augmenter runs with the chart's 20 MiB limit (`AUGMENTER_MAX_PDF_BYTES`); a 21 MiB PDF is refused and surfaces as `ErrSealingUnavailable` / `augment_invalid`.

Not covered: a revoked TSA certificate (it would poison the shared stack for later tests; the augmenter's own tests cover it).
