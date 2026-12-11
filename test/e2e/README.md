# End-to-end suite

`make test-e2e` builds `pkisrv`, starts `docker-compose.yaml` (repository root) (OpenBao, the Sigstore TSA, the real
`platform-pades-augmenter` image, and the test PKI/TSA) and runs
`TestE2E_*` against it with `-tags=e2e`.

In GitHub, the `e2e` job of `ci.yml` runs this suite on every push and pull request against the published augmenter image (it logs in to GHCR, because the package is private, and fails if any test is skipped). To try an augmenter that is not published, run the **E2E** workflow from the Actions tab (`.github/workflows/e2e.yml`, manual trigger): it builds the
augmenter image from `platform-pades-augmenter` (input `augmenter_ref`, default `main`) and runs this suite; it fails if any
test is skipped. It needs `GO_PRIVATE_TOKEN` to be able to read that repository.

Locally it needs Docker. The augmenter image defaults to the published
`ghcr.io/bcbp-solutions-fzc-llc/platform-pades-augmenter:latest` (the suite pulls it when it is missing; log in to
ghcr.io first if the registry asks). The image is `linux/amd64` only, so on Apple Silicon it runs under emulation (the
compose file pins the platform; `AUGMENTER_PLATFORM` overrides it). `latest` moves: set `AUGMENTER_IMAGE` to a tag or
digest to pin it, or to a local build (`docker build -t platform-pades-augmenter:dev .` in the augmenter repository).
`OPENBAO_IMAGE` and `PKI_IMAGE` override the other two. The suite skips, with
the reason, when Docker or the augmenter image is missing.

## Augmenter settings in `docker-compose.yaml`

The compose file sets these on the augmenter. Their meaning and defaults are the augmenter's own, in the
**Configuration** table of the `platform-pades-augmenter` README (checked against its `SettingsLoader`); the right-hand
column says why this stack sets them.

| Setting | Stack value | Augmenter default | Why this stack sets it |
|---|---|---|---|
| `AUGMENTER_PKI_URL_PREFIXES` | `http://pki:8081/` | required | The test PKI (`pkisrv`) serves OCSP and CRL there |
| `AUGMENTER_PKI_ALLOW_PLAIN_HTTP` | `true` | `false` | The test PKI is plain http inside the compose network. The augmenter allows it for local stacks and tests only and never in its chart. The published image refuses a plain-http prefix without it |
| `AUGMENTER_PKI_CA_FILE`, `AUGMENTER_TRUST_ROOTS_FILE`, `AUGMENTER_TRUST_INTERMEDIATES_FILE` | files under `/e2e/pki` | required | The Platform test root and intermediates that `pkisrv` issues |
| `AUGMENTER_PKI_TIMEOUT` | `800ms` | `800ms` | The default, set explicitly: the read timeout per PKI call (one retry on a connection error or 5xx) |
| `AUGMENTER_MAX_PDF_BYTES` | `20971520` (20 MiB) | `20971520` | The chart's deployed limit; `TestE2E_AugmenterSizeLimit` relies on it. Keep `SEALING_MAX_PDF_BYTES` at or below it |
| `AUGMENTER_QUEUE_WAIT` | `1500ms` | `200ms` | `TestE2E_ConcurrentSeals` sends six seals at once against the default 4 slots (`AUGMENTER_MAX_CONCURRENT`). With the default 200 ms wait the extra requests get `503 unavailable` (`busy`), by design, on a slow or emulated host (the image is `linux/amd64` only). It must stay below `AUGMENTER_REQUEST_DEADLINE` (default `2500ms`, which must be below the caller's 3 s). Override with `AUGMENTER_QUEUE_WAIT` |

`OBSERVABILITY_DOMAIN`, `APP_ENV`, `OTEL_SERVICE_NAME` and `OTEL_TRACES_EXPORTER` set the augmenter's identity and
switch its traces off. Do not copy `AUGMENTER_PKI_ALLOW_PLAIN_HTTP` or the longer queue wait to a deployment.

## Augmenter-specific cases

- `TestE2E_AugmenterReportsRevocationAsFailure`: a revoked sealing certificate shows as `outcome="failure"`, `code="revoked"` on the augmenter's `/metrics`.
- `TestE2E_ConcurrentSeals`: six tenants seal at once; each result verifies as B-LT.
- `TestE2E_AugmenterKeepsDocumentContentOut`: a marker string in the PDF never reaches the augmenter's logs or metrics, on success or refusal.
- `TestE2E_AugmenterSizeLimit`: the compose augmenter runs with the chart's 20 MiB limit (`AUGMENTER_MAX_PDF_BYTES`); a 21 MiB PDF is refused and surfaces as `ErrSealingUnavailable` / `augment_invalid`.

Not covered: a revoked TSA certificate (it would poison the shared stack for later tests; the augmenter's own tests cover it).
