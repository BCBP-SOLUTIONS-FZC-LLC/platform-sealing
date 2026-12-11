# platform-sealing

Shared Go library for sealing evidence: per-tenant signing through OpenBao transit, PAdES PDF signatures and RFC 3161 timestamps, with offline verification.

> **Status:** `v0.1.0` in development, not tagged. The design is `docs/lld/platform-sealing-lld.md` (rev 1.10); where the code differs, `docs/lld-delta.md` says how. `ARCHITECTURE.md` has the status table of what exists.

Module: `github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing` (Go 1.27).

## What you get today

| Package | Use |
|---|---|
| `pkg/seal` | `RecordSealer.Record` (seal a value: canonical JSON, hash, transit signature, RFC 3161 token), `Verifier.Verify` and `VerifyAnchor`, `Seal` and `Anchor` JSON forms |
| `pkg/pades` | `PDFSealer.SealPDF` (PAdES-B-LT through the augmenter) and `Verifier.VerifyPDF` (offline) |
| `pkg/transit` | OpenBao transit client: `seal.Signer`, `seal.ChainSource`, `seal.PublicKeySource`; `NewArchiveKeySource` for offline verification |
| `pkg/tsa` | RFC 3161 client: `Stamp` for records, `Anchor` for digests |
| `pkg/config` | `FromEnv` / `FromLookup`: fills every `Config` from the environment (LLD §12) |
| `pkg/augment` | HTTP client for the PAdES augmentation service (`POST /v1/extend`) |
| `pkg/trust` | Trust bundles (`LoadBundle`, `ParseBundle`) |
| `pkg/sealerr` | Error kinds, `VerifyError`, bounded `Reason*` constants |
| `pkg/sealing` | `InitMetrics`, `Probe` (readiness check, not for liveness) |
| `pkg/sealtest` | Fakes for your tests: test CA, TSA, OpenBao transit over TLS, OCSP/CRL, PDF, augmenter |

**Not yet:** the golden fixtures from the Tender Service's output (LLD §14.3), which are run before Tender adopts the library (`docs/lld-delta.md` #50).

## Integration guide

### Verifying (needs only the public key and the trust bundles)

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

### Sealing a record

```go
sealer, err := seal.NewRecordSealer(signer, stamper)   // signer: seal.Signer (transit.Client), stamper: seal.Stamper (tsa.Client)
s, err := sealer.Record(ctx, tenant, value)            // value is canonicalised (RFC 8785) before it is hashed
b, _ := json.Marshal(s)                                // store it; the form is frozen (LLD §4.1, §13.1)
```

The `Seal` records the key version and TSA profile it used, so it keeps verifying after the key rotates.

### Wiring (sealing records and PDFs)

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
err = sealing.Probe(ctx, sealing.ProbeTargets{Transit: keys, ProbeTenant: probeTenant, TSA: stamp}) // readiness only
```

Pass tighter per-call deadlines through the context (for example 600 ms to sign and 1.6 s to timestamp). Every failure is a `*sealerr.Error` with a kind (`ErrSealingUnavailable`, `ErrTimestampUnavailable`, `ErrRevocationUnavailable`, `ErrInvalidInput`, `ErrConfig`) and a `Reason`; `sealerr.IsRetryable` says whether to retry the whole operation.

### Calling the augmenter

```go
aug, err := augment.New(augment.Config{URL: augmenterURL, MeshMTLS: true})
out, err := aug.Extend(ctx, btPDF)   // never trust out: SealPDF checks it (LLD §7.5.4)
```

Errors are `*sealerr.Error` mapped by the augmenter's `code`: `revoked` → `cert_revoked`, `evidence_unavailable` → `ErrRevocationUnavailable`, unreachable → `augmenter_unavailable`.

### Metrics and traces

Call `sealing.InitMetrics()` after `gincommon`'s observability middleware has run. It never fails startup and returns a `RegistrationWarning` for each collector that could not be registered. Today that is every `platform_sealing_*` collector, because those names are **Proposed** and `platform-gincommon` refuses unratified `platform_*` names (delta #35, `docs/observability/metric-registry.md`). Spans (`sealing.record`, `sealing.verify`, `sealing.verify_pdf`, …) are created through `gincommon.NewTracer`. No tenant id, digest or key name is ever a label or attribute.

### Testing your service

```go
ca := sealtest.NewCA(t)
tsa := sealtest.NewTSA(t, ca)
transit := sealtest.NewTransit(t, ca)
```

See `pkg/sealtest` and `test/unit/*_test.go` for complete uses, including a fake augmenter with fault switches.

## Rules the library keeps

- Logs, metrics and traces go through `platform-gincommon` only. No database, outbox or broker.
- Only digests leave the process: never the record, never a PDF to OpenBao or the TSA.
- Nothing secret is logged: no signature, token, OpenBao token, PDF byte or attribute value.
- Constructors return `(*T, error)` and never panic; a bad configuration is a startup error.

## Development

```sh
make help                           # every target
make setup                          # install git hooks (pre-commit: tidy, fmt, lint, docs, metrics; pre-push: unit + contract tests, vuln-check)
make ci                             # all CI gates in one go
make test-e2e                       # docker compose stack with the real augmenter
make lint arch-lint test-ci         # the gates of LLD §13.2
make metrics-lint docs-check        # observability registry and diagram drift
make fuzz-smoke                     # FuzzOpenPDF and FuzzParseToken
```

See `CONTRIBUTING.md`, `SECURITY.md` and `VERSIONING.md`.
