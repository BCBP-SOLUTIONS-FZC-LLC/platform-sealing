# platform-sealing

The platform's shared **sealing library**: the system of record for how a Go service makes a record or a PDF tamper-evident and provably old. It signs with the tenant's **OpenBao transit** key (no private key is ever in the process), timestamps with an **RFC 3161** authority, produces **PAdES-B-LT** PDFs through the external EU DSS augmenter, and **verifies offline**: years later, with the archived public keys and trust bundles only.

**Repository:** `github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing`
**Module:** `go 1.27.0` directive · `toolchain go1.27.5` · private module · **never deployed**: adopters import `pkg/`, and the only artefact is the Go module version a tag publishes
**Design:** [`docs/lld/platform-sealing-lld.md`](docs/lld/platform-sealing-lld.md) (rev 1.12); where the code differs, [Appendix B of the LLD](docs/lld/platform-sealing-lld.md#appendix-b--implementation-delta-report) says how, and once code lands, code and tests win. Layering is `core ← adapter ← pkg`; only three adapters open network connections. Logs, metrics and traces go through `platform-gincommon` only.

> **Status:** `v0.1.0` (2026-12-12). [ARCHITECTURE.md](ARCHITECTURE.md) has the status table of what exists. Not yet: the golden fixtures from the Tender Service's output (LLD §14.3), which are run before Tender adopts the library (delta #50).

---

## Mental model

| This library owns | It does NOT own |
|---|---|
| The **record seal**: RFC 8785 canonical form, SHA-256, a transit signature, an RFC 3161 token over the signature, the frozen `Seal` JSON | The key itself and the key service (OpenBao transit); the library only sends 32-byte digests |
| The **PDF seal**: a PAdES-B-T signature through `pdfsign` with the tenant's key, extended to B-LT, the visible mark (360, 36, 200×70) | The B-LT augmentation: the external `platform-pades-augmenter` (EU DSS) does it, and its output is never trusted: every result is re-checked |
| **Offline verification** of records, anchors and PDFs, with no network call | Issuing the tenant's signing certificate and chain (Platform PKI, read from OpenBao KV v2) |
| `Anchor`: an RFC 3161 token over any 32-byte digest | The timestamp authority |
| The five error kinds, `ErrConfig` and the 20 bounded reasons, safe as metric labels | Storing the `Seal`: the adopter stores it in its own transaction (no database, outbox or broker here) |
| `platform_sealing_*` metrics, spans and the readiness `Probe`, all through `platform-gincommon` | The metric infrastructure (`platform-gincommon`); the `platform_sealing_*` entries are `approved` by observability governance (since platform-gincommon v2.10.2) |
| Startup validation: `FromEnv`, trust bundles, constructors that return `(*T, error)` | Encryption (separate concern), B-LTA, algorithm agility (ECDSA P-256 with SHA-256 only), a verify command line |

Adopters import only `pkg/`. Every type in a `pkg/` signature is a `pkg/` type, so no `internal/` import is ever needed.

**Guarantee:** a returned `Seal` or sealed PDF has passed every check, or there is no output at all. An outage is never reported as tamper, and tamper is never reported as an outage.

---

## Why this library exists

Several Platform services must show, later and to a third party, that a record or a document existed at a time and was approved with a given key. Doing it in each service means each one re-implements canonicalisation, signature handling, timestamp checks and PDF structure rules, and each can get one wrong. Centralising it means:

- **One sealed format.** Canonical bytes, `Seal` JSON, the PAdES profile and the mark geometry are frozen and pinned by golden fixtures, so a seal made today verifies in a service written next year.
- **One set of checks, used twice.** The same `core/verify` rules run when sealing and when verifying: the token's imprint, nonce, policy and EKU, the chain, the sealing-leaf rule.
- **One trust boundary.** The augmenter and every peer are untrusted: tokens are re-verified, the PDF's signed revision must be byte-identical and the only change a DSS update.
- **One failure vocabulary.** Five kinds and bounded reasons, so alerts and retries are decided on `reason`, not on error text.
- **One signal vocabulary.** `platform_sealing_operations_total{operation, outcome, reason}` means the same in every adopter.

This is enforced structurally: `go-arch-lint` fixes who may import whom, depguard forbids `prometheus`, `otel`, `log`, `slog`, `database/sql` and any OpenBao SDK, `scripts/check-network-imports.sh` limits network code to three packages, and `make test-ci` holds **≥ 95%** coverage in `pkg/` and `internal/core/`.

---

## API overview

Source of truth: `go doc ./pkg/<name>`. The surface below is covered by SemVer ([VERSIONING.md](VERSIONING.md)); `internal/*`, `test/*` and `tools/*` are not.

| Package | Use |
|---|---|
| `pkg/seal` | `RecordSealer.Record` (seal a value: canonical JSON, hash, transit signature, RFC 3161 token), `Verifier.Verify` and `VerifyAnchor`, `Seal` and `Anchor` JSON forms, the `Signer`, `Stamper`, `ChainSource`, `PublicKeySource` and `Clock` interfaces |
| `pkg/pades` | `PDFSealer.SealPDF` (PAdES-B-LT through the augmenter) and `Verifier.VerifyPDF` (offline); `WithMaxPDFSize`, `WithMaxMarkSize`, `WithFieldLimit`, `WithMaxDSSSize`, `WithMaxConcurrentSeals` |
| `pkg/transit` | OpenBao transit client: `seal.Signer`, `seal.ChainSource`, `seal.PublicKeySource`; `NewArchiveKeySource` for offline verification |
| `pkg/tsa` | RFC 3161 client: `Stamp` for records, `Anchor` for digests |
| `pkg/augment` | HTTP client for the PAdES augmentation service (`POST /v1/extend`) |
| `pkg/trust` | Trust bundles (`LoadBundle`, `ParseBundle`): roots and intermediates kept apart |
| `pkg/sealerr` | Error kinds, `VerifyError`, bounded `Reason*` constants, `ReasonOf`, `IsRetryable` |
| `pkg/config` | `FromEnv` / `FromLookup`: fills every `Config` from the environment (LLD §12) |
| `pkg/sealing` | `InitMetrics`, `Probe` (readiness check, not for liveness) |
| `pkg/sealtest` | Fakes for your tests: test CA, TSA, OpenBao transit over TLS, OCSP/CRL, PDF, augmenter |

**Default sealing path:** `SealPDF` = deadline → bulkhead slot → latest key version and its chain (cached) → leaf checks → `pdfsign` B-T with the transit key and the TSA → timestamp re-verification → augmenter → the output's §7.5.4 and long-term checks → `PDFSealed`. Diagram: [ARCHITECTURE.md](ARCHITECTURE.md#pdf-seal-82).

---

## Input validation

Every refusal happens **before** a call goes out, and returns `ErrInvalidInput` with `invalid_input`. Nothing is half-done.

| Rule | Enforcement |
|---|---|
| A record must canonicalise (RFC 8785) | An integer outside the portable range is refused (`TestCanonical_LargeIntegerRefused`) |
| A PDF must parse and be within its limit | `SEALING_MAX_PDF_BYTES` / `WithMaxPDFSize`; and PDF + mark + 128 KiB must fit the augmenter's `AUGMENTER_MAX_PDF_BYTES`, checked early so an oversized file never reaches it |
| The mark must be within its limit | `SEALING_MAX_MARK_BYTES` / `WithMaxMarkSize` |
| `Attributes` and signer fields are bounded | `SEALING_FIELD_LIMIT_BYTES` / `WithFieldLimit`; attributes are sealed as RFC 8785 JSON |
| An anchor digest is exactly 32 bytes | `tsa.Client.Anchor` |
| The tenant's chain must qualify | The highest key version with a valid chain is pinned for the whole call; the leaf's key must equal the transit key, the leaf must be valid now and chain to the signing bundle, and `CheckSealingLeaf` must pass (not a CA, signing key usage when present) |
| Trust bundles must be usable | An empty bundle, an intermediate used as a root, a missing TSA policy OID: `ErrConfig` at startup |
| A TSA token must cover what it claims | Imprint (SHA-256 of the signature, or the digest), nonce, hash algorithm, critical `TimeStamping` EKU, recorded policy, clock skew, chain at token time |
| The augmenter's output is checked, not trusted | The signed revision must be byte-identical, the rest exactly one DSS-only update, and the long-term evidence complete |
| Verification refuses what it cannot prove | `Version` 1 only, a bundle for the recorded `TSAProfile`, ECDSA P-256 only; a PDF has exactly one signature |
| Metric labels cannot explode | Operation, outcome and one of the twenty reasons: never a tenant id, digest, key name or error text |

---

## Architecture

Dependencies point inward. Full flow diagrams, invariant tables and the threat model are in **[ARCHITECTURE.md](ARCHITECTURE.md)**; Mermaid sources live in **[`docs/architecture/mermaid/`](docs/architecture/mermaid)**.

```
platform-sealing/
├── pkg/                                  # Public API: the only packages adopters import
│   ├── seal/                             # RecordSealer, Verifier, Seal/Anchor, Signer/Stamper/ChainSource/PublicKeySource, Clock
│   ├── pades/                            # PDFSealer (SealPDF), Verifier (VerifyPDF), options
│   ├── transit/                          # OpenBao transit client, NewArchiveKeySource
│   ├── tsa/                              # RFC 3161 client: Stamp, Anchor
│   ├── augment/                          # Augmenter HTTP client
│   ├── trust/                            # Bundles
│   ├── sealerr/                          # Kinds, reasons, VerifyError
│   ├── config/                           # FromEnv / FromLookup
│   ├── sealing/                          # InitMetrics, Probe
│   └── sealtest/                         # Test fakes (the only place a private key may exist)
├── internal/
│   ├── core/                             # Pure logic: no network, no x/crypto, no pkg/*
│   │   ├── canonical/                    # RFC 8785 bytes
│   │   ├── digest/                       # SHA-256, constant-time compare
│   │   └── verify/                       # Token rules, CheckSealingLeaf, chain checks
│   ├── adapter/
│   │   ├── transit/                      # OpenBao HTTPS, login, bounded chain cache   (network)
│   │   ├── tsa/                          # RFC 3161 over HTTPS                         (network)
│   │   ├── augment/                      # POST to the augmenter                       (network)
│   │   ├── pdf/                          # pdfsign wrapper, strict revision checker, CMS, long-term rules (no network)
│   │   └── metrics/                      # platform_sealing_* collectors, spans (through platform-gincommon)
│   └── obsregistry/                      # Library-local metric entries
├── docs/
│   ├── lld/                              # The design (rev 1.12); Appendix B is the delta report
│   ├── test-matrix.md                    # Invariants against the tests that pin them
│   ├── observability/                    # metric-registry.md (generated)
│   ├── spikes/                           # SL-R-1 (EU DSS output), SL-OQ-17 (pdfsign timestamp)
│   └── architecture/mermaid/             # Diagram sources, embedded in ARCHITECTURE.md
├── test/                                 # Separate module: unit/, contract/, integration/, e2e/
├── tools/                                # Separate module: pinned dev tools
├── scripts/                              # docs-check, metrics-lint, coverage merge, network-import and forbidden-dependency checks, fuzz-smoke
├── .github/                              # Workflows, shellcheck-clean scripts, CODEOWNERS, templates, dependabot config (disabled)
├── .githooks/                            # pre-commit (tidy, fmt, lint, docs, metrics) and pre-push (unit + contract tests, vuln-check, Trivy)
├── .go-arch-lint.yml                     # Who may import whom
└── docker-compose.yaml                   # Local OpenBao, Sigstore TSA, PKI and the augmenter, for the e2e suite
```

### Dependency rules

| Component | May depend on |
|---|---|
| `core/digest`, `core/canonical` | Nothing internal (common components) |
| `core/verify` | `digest`, `canonical` |
| `adapter/{transit,tsa}` | `sealerr`, `trust`, `core/verify`, `adapter/metrics` |
| `adapter/augment` | `sealerr`, `trust`, `adapter/metrics` |
| `adapter/pdf` | `sealerr`, `trust`, `core/verify`, `adapter/metrics` |
| `adapter/metrics` | `obsregistry`, `sealerr` |
| `pkg/*` | The composition layer; `pkg/config` is a leaf nothing imports; `pkg/sealtest` uses the public API only |

Generated from the arch-lint rules; the graph is in [ARCHITECTURE.md](ARCHITECTURE.md#package-dependency-graph). `internal/core` imports no network, no `golang.org/x/crypto` and no `pkg/*`.

### Runtime components

| Concern | Technology | Notes |
|---|---|---|
| **Key service** | OpenBao transit, over HTTPS | Native HTTP client, no Vault or OpenBao SDK; Kubernetes or token-file auth; redirects never followed; a pinned CA file |
| **Chain source** | OpenBao KV v2 | Leaf-first PEM chain per tenant and key version; bounded cache (4096) |
| **Timestamps** | RFC 3161 over HTTPS, `digitorus/timestamp` | Plain HTTPS or mesh mTLS; the PDF path keeps `pdfsign`'s own request and re-verifies the token (SL-OQ-17) |
| **PDF** | `digitorus/pdfsign` v1.0.0, `pkcs7`, `digitorus/pdf` | Forces Go 1.27 (delta #49); the signed revision is frozen (SL-INV-7) |
| **B-LT** | `platform-pades-augmenter` (EU DSS), `POST /v1/extend` | External, untrusted, output re-checked (SL-INV-13) |
| **Canonical JSON** | `gowebpki/jcs` | RFC 8785 |
| **Signals** | `platform-gincommon` v2.10.x | Metrics via `NewShared*Vec`, spans via `StartSpan`, logs via the injected `Logger` |

### Sibling platform libraries

| Library | Relationship |
|---|---|
| `platform-gincommon` | The only route for logs, metrics and traces; the platform registry validates `platform_sealing_*` (`library="platform-sealing"`) |
| `platform-pades-augmenter` | The external service behind `pkg/augment`; its compose stack is used by the e2e suite and `scripts/make-bt.sh` builds a B-T PDF for it |
| Platform PKI | Issues the tenant's signing leaf, read through OpenBao KV; the augmenter takes revocation evidence from it |

---

## Integrating into a consuming service

### 1. Prerequisites

- **Go 1.27 or newer.** `digitorus/pdfsign` forces it; modules still on 1.26 must move first (delta #49).
- **Private module access**: `GOPRIVATE=github.com/BCBP-SOLUTIONS-FZC-LLC/*` and a token that can read this repository.
- **Per tenant in OpenBao:** a transit ECDSA P-256 key and a leaf-first chain in KV v2 for each key version that signs PDFs.
- **Trust bundles:** the signing bundle (the Platform PKI) and one timestamp bundle per `TSAProfile`, with the TSA policy OIDs.
- **An augmenter** reachable from the service, for `SealPDF`.

### 2. Verifying (needs only the public key and the trust bundles)

```go
signing, err := trust.LoadBundle(rootsPath, intermediatesPath)    // the sealing chain
tsaBundle, err := trust.LoadBundle(tsaRootsPath, tsaIntermediatesPath)

tsa := map[seal.TSAProfile]seal.TSATrust{
    seal.TSAPlatform: {Bundle: tsaBundle, PolicyOIDs: []string{policyOID}}, // add old OIDs to keep old evidence verifiable
}

records, err := seal.NewVerifier(keys, seal.VerifyOptions{TSA: tsa})  // keys implements seal.PublicKeySource
err = records.Verify(ctx, tenant, storedSeal)                          // *sealerr.VerifyError with a Reason on failure

pdfs, err := pades.NewVerifier(keys, pades.VerifyOptions{TSA: tsa, SigningBundle: signing})
res, err := pdfs.VerifyPDF(ctx, tenant, keyVersion, pdfBytes)          // res.Level, res.Attributes, res.TimestampAt
```

A failure is never a partial result: you get either the full `VerifyResult` or an error. `errors.Is(err, sealerr.ErrVerification)` is the test for "the evidence does not verify"; `Reason` says why (`hash_mismatch`, `signature_invalid`, `imprint_mismatch`, `token_untrusted`, `cert_revoked`, `revocation_missing`, `key_unavailable`, …). `key_unavailable` is a key-service outage, not tampering: retry it.

### 3. Sealing a record

```go
sealer, err := seal.NewRecordSealer(signer, stamper)   // signer: seal.Signer (transit.Client), stamper: seal.Stamper (tsa.Client)
s, err := sealer.Record(ctx, tenant, value)            // value is canonicalised (RFC 8785) before it is hashed
b, _ := json.Marshal(s)                                // store it; the form is frozen (LLD §4.1, §13.1)
```

The `Seal` records the key version and TSA profile it used, so it keeps verifying after the key rotates. Store it in **your own transaction**: the library has no database.

### 4. Wiring (sealing records and PDFs)

```go
cfg, err := config.FromEnv()                       // or fill the Config structs yourself
if err != nil { return err }                        // *sealerr.Error, ErrConfig: a startup failure
for _, w := range cfg.Warnings { log.Warn(w) }      // deprecated variables in use

keys, err := transit.New(cfg.Transit, transit.WithSigningBundle(cfg.Pades.SigningBundle))
stamp, err := tsa.New(cfg.TSA)
aug, err := augment.New(cfg.Augment)

records, err := seal.NewRecordSealer(keys, stamp)  // keys: seal.Signer, stamp: seal.Stamper
pdfs, err := pades.New(keys, keys, aug, cfg.Pades, cfg.PadesOptions...) // signer, chain source, augmenter

sealed, err := pdfs.SealPDF(ctx, tenant, pades.PDFSeal{
    PDF: pdfBytes, SignerName: approverID, Location: departmentID, Mark: markPNG,
    Attributes: map[string]string{"role_level": "2"},
})
// sealed.PDF is PAdES-B-LT, sealed.KeyVersion goes in your record; on error there is no PDF.

verifier, err := pades.NewVerifier(keys, cfg.Verify)   // keys, or transit.NewArchiveKeySource(fsys) with no network
_ = sealing.InitMetrics()                              // after gincommon's middleware; returns warnings, never fails
err = sealing.Probe(ctx, sealing.ProbeTargets{Transit: keys, ProbeTenant: probeTenant, TSA: stamp}) // readiness only; the TSA result is reused for 5 s
```

Pass tighter per-call deadlines through the context (for example 600 ms to sign and 1.6 s to timestamp); `SEALING_SEAL_TIMEOUT` is the backstop for `SealPDF`. Every failure is a `*sealerr.Error` with a kind and a `Reason`; `sealerr.IsRetryable` says whether to retry the whole operation.

### 5. Calling the augmenter directly

```go
aug, err := augment.New(augment.Config{URL: augmenterURL, MeshMTLS: true})
out, err := aug.Extend(ctx, btPDF)   // never trust out: SealPDF checks it (LLD §7.5.4)
```

Errors are `*sealerr.Error` mapped by the augmenter's `code`: `revoked` → `cert_revoked`, `evidence_unavailable` → `ErrRevocationUnavailable`, unreachable → `augmenter_unavailable`.

### 6. Handling errors

| Kind | Meaning | What to do |
|---|---|---|
| `ErrSealingUnavailable` | The seal could not be made now; nothing was produced | Retry later; alert on `key_service`, `no_chain`, `augmenter_unavailable`, `timeout` |
| `ErrTimestampUnavailable` | The TSA gave no valid, trusted token | Retry; a validation failure is not retried inside the library |
| `ErrRevocationUnavailable` | Revocation evidence missing or unobtainable | Retry; `cert_revoked` is a finding |
| `ErrInvalidInput` | Your input was refused before any call | Fix the input; do not retry |
| `ErrVerification` | The evidence does not verify | A finding, not an outage, except `key_unavailable` which is retryable |
| `ErrConfig` | A constructor refused its configuration | Fix and restart |

```go
var sealErr *sealerr.Error
if errors.As(err, &sealErr) { metricsLabel = string(sealErr.Reason) } // bounded: safe as a label
if sealerr.IsRetryable(err) { /* retry the whole operation */ }
```

### 7. Metrics and traces

Call `sealing.InitMetrics()` **after** `gincommon.ObservabilityMiddlewares` has run: before it, gincommon warns and the collectors may use a different identity. It never fails startup and returns a `RegistrationWarning` for each collector that could not be registered. The `platform_sealing_*` collectors are registry entries (status `proposed` until governance ratifies them) built with `NewShared*Vec`.

| Signal | Name |
|---|---|
| Counter | `platform_sealing_operations_total{operation, outcome, reason}` (`outcome` is `success` or `error`) |
| Histogram | `platform_sealing_duration_seconds{operation}` |
| Gauge | `platform_sealing_chain_cache_entries` |
| Spans | `sealing.<operation>` (`record`, `verify`, `verify_pdf`, `pdf`, `stamp`, `anchor`, …) and client spans `sealing.<dependency>.<operation>` for OpenBao, the TSA and the augmenter; attributes `outcome` and `key_version` |

No tenant id, digest or key name is ever a label or attribute.

### 8. Testing your service

```go
ca := sealtest.NewCA(t)
tsa := sealtest.NewTSA(t, ca)
transit := sealtest.NewTransit(t, ca)
```

See `pkg/sealtest` and `test/unit/*_test.go` for complete uses, including a fake augmenter with fault switches.

---

## Development

### Prerequisites

- **Go 1.27** (pinned by `toolchain` in `go.mod`, `test/go.mod` and `tools/go.mod`; `make toolchain-check` verifies it).
- **Docker** for the integration suite, the SL-R-1 harness and the e2e suite.
- **Python 3** for two small scripts (`docs-check`, coverage merge).
- Access to the private `platform-gincommon` module.

### Setup

```sh
make setup        # install git hooks
make help         # every target
```

### Common commands

```sh
make ci                             # all CI gates in one go
make test-ci                        # unit + contract + integration, -race, merged coverage, the 98% gate
make test-unit test-contract        # the fast loop
make lint arch-lint                 # golangci-lint and the import rules (LLD §13.2)
make metrics-lint docs-check        # observability registry and diagram drift
make fuzz-smoke                     # FuzzOpenPDF and FuzzParseToken
make vuln-check                     # govulncheck
make test-e2e                       # docker compose stack with the real augmenter
make e2e-clean                      # remove leftovers of an interrupted e2e run
make godoc                          # browse the public API
```

### Running a single test

```sh
cd test && go test ./unit -run TestPDF_SealAndVerify -count=1 -race
UPDATE_GOLDEN=1 go test ./contract   # refresh the byte-compat fixtures (review the diff)
```

### Developer tools

| Tool | Command | Purpose |
|---|---|---|
| `mkbt` | `go run ./test/e2e/mkbt` | Make a B-T PDF under a running PKI; with `-augmenter`, extend it through the real augmenter |
| `scripts/make-bt.sh` (in `platform-pades-augmenter`) | `scripts/make-bt.sh` | The same against that repository's running compose stack |
| Local stack | `docker compose up` | OpenBao, Sigstore TSA, PKI and the augmenter |

---

## Testing

### Canonical tests (do not break)

- **`test/unit/invariants_test.go`**: SL-INV-1 to 13 where they are statically checkable, including `TestInvariant_NoPrivateKeyInLibrary`.
- **`test/unit/record_test.go`**: `TestSeal_NoPartialOutput`, `TestSeal_OnlyDigestLeaves`, and the checks of the key service's signature and of `WithChainSource`. `TestVerify_OutageIsNotTamper` is in `sealerr_test.go` and `TestVerify_ImprintIsSHA256OfSignature` in `invariants_test.go`.
- **`test/unit/seal_pdf_test.go`, `seal_pdf_augment_test.go`, `seal_pdf_limit_test.go`**: the PDF path end to end with fakes, the augmenter's faults, the size limits and the bulkhead.
- **`test/unit/pdf_*_test.go`, `pades_verify_test.go`**: the strict revision checker, xref streams, long-term rules, the observed EU DSS output.
- **`test/contract`**: byte-compat fixtures. Canonical vectors, `Seal` and `Anchor` JSON and signed-revision goldens: they pin the frozen formats. A diff here is a format change.
- **`test/unit/sealing_leaf_test.go`**: the sealing-leaf rule at seal and verify.
- **`test/unit/throttle_cache_test.go`**: 429 retried like 5xx; the bounded chain cache.
- **`test/unit/metrics_standard_test.go`**: the scrape validates against platform-gincommon's registry.
- **`test/unit/logs_test.go`**: `TestLogs_NoSecrets`.
- **`test/integration`**: a real OpenBao: transit signing, KV chain reads, rotation.
- **`test/e2e`**: real OpenBao, Sigstore TSA, PKI and the real augmenter image (`make test-e2e`, or the manual **E2E** workflow).

[`docs/test-matrix.md`](docs/test-matrix.md) maps each invariant and canonical test to the test that pins it.

### Coverage

`make test-ci` (CI: `.github/scripts/coverage-gate.sh`, `COVERAGE_THRESHOLD`) fails below **98%** statement coverage in `pkg/` (without `pkg/sealtest`, which is test support: its uncovered statements are failures of `crypto/rand`, ASN.1 marshalling and key generation that cannot be provoked; delta #59) and in `internal/core/`, measured on the merged profile with `-coverpkg`. Tests live in the separate `test/` module, so plain `go test ./...` in the root shows 0% for source packages. The current figures are `pkg/` 98.6%, `internal/core/` 98.2% and `pkg/sealtest/` 94.4% (information only).

---

## Environment variables

Read once by `config.FromEnv` at startup. A value that does not parse is an `ErrConfig` startup failure, and so is a missing `AUGMENTER_URL` or `TSA_TRUST_BUNDLE_ROOTS_FILE`; the other **required** values are refused by their constructors (`transit.New`, `tsa.New`) at startup.

| Variable | Default | Purpose |
|---|---|---|
| `OPENBAO_ADDR` | **required** | OpenBao base URL (HTTPS) |
| `OPENBAO_CA_FILE` | — | PEM CA that signs OpenBao's certificate |
| `OPENBAO_AUTH_ROLE` | — | Kubernetes auth role |
| `TRANSIT_MOUNT` | — | The transit mount (for example `transit-sealing`); `transit.New` refuses an empty value |
| `TRANSIT_SEALING_KEY_TEMPLATE`, `TRANSIT_SEALING_CHAIN_PATH_TEMPLATE` | — | Key name and KV v2 chain path; each must contain `{tenant_id}` |
| `TRANSIT_TIMEOUT`, `TRANSIT_RETRIES` | `1s`, `1` | One attempt, and extra attempts after a network error, 5xx or a 403 re-login |
| `OPENBAO_TOKEN_FILE` | — | A static token file for local development; empty means Kubernetes auth |
| `TSA_URL` | **required** | RFC 3161 endpoint |
| `TSA_MESH_MTLS` | `false` | Plain HTTP to a mesh sidecar that does mTLS |
| `TSA_POLICY_OID` | **required** | The TSA policy recorded in each seal |
| `TSA_PREVIOUS_POLICY_OIDS` | — | Comma-separated old OIDs that keep old evidence verifiable |
| `TSA_MAX_CLOCK_SKEW` | library default | Allowed skew between the token and the local clock |
| `TSA_TIMEOUT`, `TSA_RETRIES` | `2s`, `1` | One attempt, and extra attempts after a network error, 5xx or 429 |
| `TSA_TRUST_BUNDLE_ROOTS_FILE`, `TSA_TRUST_BUNDLE_INTERMEDIATES_FILE` | roots **required** | Timestamp trust (`TSA_TRUST_BUNDLE_FILE` is deprecated) |
| `AUGMENTER_URL` | **required** | The augmenter's base URL |
| `AUGMENTER_MESH_MTLS` | `false` | Plain HTTP to a mesh sidecar |
| `AUGMENTER_TIMEOUT`, `AUGMENTER_RETRIES` | `3s`, `1` | As for the TSA |
| `AUGMENTER_MAX_PDF_BYTES` | 65 MiB | Set it to the size the deployed augmenter accepts; `SealPDF` refuses earlier than that |
| `SEALING_TRUST_BUNDLE_ROOTS_FILE`, `SEALING_TRUST_BUNDLE_INTERMEDIATES_FILE` | roots **required** | The signing bundle for the PDF signer chain |
| `SEALING_ALLOW_NO_SIGNING_BUNDLE` | `false` | Local development only: run without a signing bundle, so the signer chain is not checked. A warning is returned; nothing infers it from an address (delta #57) |
| `SEALING_SEAL_TIMEOUT` | `12s` | Deadline of one `SealPDF` |
| `SEALING_MAX_PDF_BYTES`, `SEALING_MAX_MARK_BYTES`, `SEALING_FIELD_LIMIT_BYTES` | library defaults | Input limits (0 keeps the default) |
| `SEALING_MAX_CONCURRENT_SEALS` | `8` | Bulkhead; below 1 means unlimited |

Durations use Go's syntax (`1500ms`, `30s`). Booleans are `true`/`false`. The library does not read `APP_ENV` or the observability variables: those belong to `platform-gincommon`.

---

## Security

| Topic | Guidance |
|---|---|
| **Keys** | No private key is ever in the process: signing is a transit call over a 32-byte digest (SL-INV-5, SL-INV-6). `pkg/sealtest` is the only place a key may exist |
| **The augmenter is not trusted** | Its output must keep the signed revision byte-identical and add exactly one DSS-only update with complete evidence (SL-INV-13). Treat it as a hostile peer anyway: it sees the PDF, so run it inside the trust boundary |
| **Transport** | HTTPS or mesh mTLS to OpenBao, the TSA and the augmenter; redirects are never followed; responses are size-capped; OpenBao's CA is pinned with `OPENBAO_CA_FILE` |
| **Certificates** | The sealing leaf must be an end-entity signing certificate (not only a TLS, code-signing, timestamping or OCSP certificate) that chains to the signing bundle and whose key equals the transit key. An intermediate is never a trust anchor. The signing bundle is required: running without one is an explicit, local-only opt-out |
| **Timestamps** | Tokens are re-verified against the bundle at token time, with the recorded policy and a critical `TimeStamping` EKU |
| **Fail closed** | Missing revocation evidence or a revoked certificate fails a seal and a verification; there is no warning mode |
| **Secrets in output** | No signature, token, OpenBao token, PDF byte, response body or `Attributes` value appears in a log, an error or a label (`TestLogs_NoSecrets`) |
| **Untrusted input** | The PDF parser is strict and bounded with fuzz coverage (`FuzzOpenPDF`, `FuzzParseToken`) |
| **Back-pressure** | A bulkhead (`SEALING_MAX_CONCURRENT_SEALS`), per-seal and per-call deadlines, and a bounded chain cache keep one tenant or one slow peer from exhausting the process |
| **Dependencies** | Only the §3.1 modules; `go-arch-lint` and depguard fail on others; `govulncheck` runs in CI and the pre-push hook; actions are pinned to commit SHAs |
| **Reporting** | Vulnerability reporting and the trust model: [SECURITY.md](SECURITY.md) |

---

## Observability

### Metrics

Three `platform_sealing_*` metrics (see the table in [Metrics and traces](#7-metrics-and-traces)), registered through `platform-gincommon`. The generated inventory is [`docs/observability/metric-registry.md`](docs/observability/metric-registry.md); `make metrics-lint` fails when it drifts, and `TestMetricsStandard_ScrapeValidates` checks a real scrape against the platform registry. The three entries are `approved` (observability governance ratified them; platform-gincommon v2.10.2, delta #60), and `make metrics-lint` fails when the status here differs from the central registry's.

Suggested alerts: a rising `platform_sealing_operations_total{outcome="error"}` by `reason`, with `key_service`, `timestamp_*` and `augmenter_unavailable` paging differently from `invalid_input`; `platform_sealing_duration_seconds` p99 against the seal deadline; `platform_sealing_chain_cache_entries` staying near its bound.

### Tracing and logs

Spans are client spans per call to OpenBao, the TSA and the augmenter, under one operation span, created through `gincommon.StartSpan` so they continue the caller's trace. Logs go through the injected `gincommon.Logger` (`WithLogger` on each constructor) and never contain a secret.

---

## Releases

### Nothing is deployed

This is a Go module. A release is a **git tag** that adopters pin with `go get ...@vX.Y.Z`; there is no image, no binary and no deploy gate.

| Artefact | Where | Purpose |
|---|---|---|
| Go module version | git tag `vX.Y.Z` on the root module | What adopting services pin |
| GitHub Release | created by `release.yml` from the CHANGELOG section | Release notes |

`test/` and `tools/` are separate modules and are not tagged.

### Versioning

SemVer over `pkg/*` ([VERSIONING.md](VERSIONING.md)); history in [CHANGELOG.md](CHANGELOG.md). The sealed formats (canonical bytes, `Seal` JSON, the PAdES profile, mark geometry, `Contact` canonicalisation) are frozen: changing one is a **new format version**, not a minor release.

| Version | Status | `go get` |
|---|---|---|
| `v0.1.0` | Current (2026-12-12) | `go get github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing@v0.1.0` (`GOPRIVATE` set) |

### Cutting a release

1. Make sure `main` is green: `make ci` and the `e2e` job of CI on the same commit. `release.yml` runs the e2e suite again at the tag and does not publish if it fails.
2. Add a `## [X.Y.Z]` section to `CHANGELOG.md` (move the Unreleased entries) and commit it.
3. Tag the commit on `main`: `git tag vX.Y.Z && git push origin vX.Y.Z`. A pre-release tag such as `vX.Y.Z-rc.1` may use its base version's CHANGELOG section.
4. `release.yml` verifies that the tag points at HEAD and is reachable from `origin/main`, that the CHANGELOG has a section, then runs the same gates as CI at the tag (the end-to-end suite included) and creates the GitHub Release.

---

## CI

Six workflow files; shell logic lives in `.github/scripts/`; every action is pinned to a full commit SHA; Dependabot version updates are **disabled** (`.github/dependabot.yml.disabled`, re-enable with `git mv`).

- **`ci.yml`**: orchestrator (push and PR to `main`, skipping Markdown and Mermaid-only commits): `validate-test` ∥ `validate-quality` ∥ `validate-dependencies`; then `trivy` (CVE scan of the module graph, with SARIF and a CycloneDX SBOM) ∥ `smoke` (a consumer module outside this one builds the public packages and checks that every constructor fails closed) ∥ `e2e` (the end-to-end suite through `docker-compose.yaml`: OpenBao, the Sigstore TSA, the test PKI and the published augmenter image from GHCR; a skipped suite fails the job); then `pr-summary` on pull requests. There is no image build or push: the library ships no image.
- **`validate-test.yml`** (reusable): `make mod-verify` → `make test-ci` (unit + contract + integration, `-race`, merged coverage, the 98% gate) → upload coverage; plus a fuzz-smoke job.
- **`validate-dependencies.yml`** (reusable): OWASP Dependency-Check on the root `go.mod` (CLI at a pinned version and SHA-256, experimental Go analyzer), blocking at CVSS 7; suppressions only in `config/dependency-check-suppressions.xml` (reason, owner, expiry); needs the secret `NVD_API_KEY` and fails without it, by design. Trivy and govulncheck stay the primary gates.
- **`validate-quality.yml`** (reusable): toolchain pin → module verify → HTML-escape guard → `gofmt` → tidy drift in the three modules → vet → lint (golangci-lint + arch-lint + import checks) → docs-check → `metrics-lint` → `govulncheck`.
- **`changelog-check.yml`**: PRs touching `internal/`, `pkg/` or `go.mod` must update `CHANGELOG.md`.
- **`validate-e2e.yml`** (reusable): the end-to-end suite against the published augmenter image; `ci.yml` calls it after `validate-test`, `release.yml` calls it as a release gate.
- **`release.yml`** (`v*` tags or manual): `verify` → the CI gates at the tag, the end-to-end suite included → `GitHub Release`.
- **`e2e.yml`** (manual): the same suite against an augmenter image built from any ref of its repository (input `augmenter_ref`), to try an unreleased augmenter.

**Required repository secrets:** `GO_PRIVATE_TOKEN` (reads the private modules), `NVD_API_KEY` (a free NVD key; `validate-dependencies.yml` fails without it), and, for the `e2e` job, a token that can read the private GHCR package `platform-pades-augmenter` (`CI_REPO_READ_TOKEN` or `GO_PRIVATE_TOKEN` with the packages scope, or the package's Actions access granted to this repository), and, for `e2e.yml`, read access to the augmenter repository. `CI_REPO_READ_TOKEN` is optional; the default token is used without it.

---

## Platform dependencies

### 1. Consuming services (services → this library)

| Service | Use | State |
|---|---|---|
| Tender Service | Record seals and PDF seals for approvals; the library was extracted from its code | Not adopted yet: the golden-fixture extraction validation comes first (delta #50) |
| Other Platform services | `SealRecord`, `Anchor`, `Verify` as needed | Not started |

### 2. Sibling libraries

| Library | Relationship |
|---|---|
| `platform-gincommon` (v2.10.x) | Logs, metrics and traces; the registry that validates `platform_sealing_*` |
| `platform-pades-augmenter` | External B-LT augmentation service |

### 3. Infrastructure dependencies

| Dependency | Used for | If it is unavailable |
|---|---|---|
| OpenBao transit | Signing, public keys, latest key version | Seals fail with `key_service`; verification with archived keys is unaffected |
| OpenBao KV v2 | The tenant's chain per key version | `no_chain`, `cert_expired` or `cert_untrusted` |
| RFC 3161 timestamp authority | Tokens for records, PDFs and anchors | `ErrTimestampUnavailable` |
| `platform-pades-augmenter` | B-T to B-LT | `augmenter_unavailable` or `augment_invalid`; no B-T PDF is returned as B-LT |
| Platform PKI (through the augmenter) | OCSP and CRL evidence | `ErrRevocationUnavailable` or `cert_revoked` |

The degradation matrix is in [ARCHITECTURE.md](ARCHITECTURE.md#failure-domains).

---

## Out of scope

| Concern | Where it lives |
|---|---|
| The key service, key rotation and key custody | OpenBao (Platform) |
| Issuing and revoking the tenant's signing certificate | Platform PKI |
| The timestamp authority | The TSA operator |
| B-LT evidence collection and DSS structure writing | `platform-pades-augmenter` |
| B-LTA (archive timestamps), algorithm agility, a `sealverify` command line | Not in this library |
| Encryption of records or PDFs | Separate concern (SL-D-2) |
| Persisting seals, outbox, events, database access | The adopter, `platform-pgcommon`, `platform-events` |
| Logs, metrics and traces infrastructure | `platform-gincommon` and the platform observability stack |

Keeping scope to **sealing and verification** keeps the library safe to upgrade across every adopter without business-logic risk.

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup and the rules (small one-concern commits with their tests, no new dependency without approval, the LLD wins until code lands).

| Document | Description |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | Layer model, flow diagrams, invariants, failure domains, threat model |
| [`docs/lld/platform-sealing-lld.md`](docs/lld/platform-sealing-lld.md) | Low-level design (rev 1.12) |
| [Appendix B of the LLD](docs/lld/platform-sealing-lld.md#appendix-b--implementation-delta-report) | Where the code departs from the LLD |
| [`docs/test-matrix.md`](docs/test-matrix.md) | Invariants against the tests that pin them |
| [`docs/observability/metric-registry.md`](docs/observability/metric-registry.md) | Generated metric inventory (`make metrics-doc`) |
| [`docs/spikes/`](docs/spikes) | SL-R-1 and SL-OQ-17 findings |
| [`test/e2e/README.md`](test/e2e/README.md) | Running the end-to-end suite |
| [VERSIONING.md](VERSIONING.md) | SemVer rules and the frozen formats |
| [CHANGELOG.md](CHANGELOG.md) | Per-version changes |
| [SECURITY.md](SECURITY.md) | Vulnerability reporting and trust model |

---

## License / ownership

BCBP Solutions FZC LLC: internal platform shared library. Not for external distribution.
