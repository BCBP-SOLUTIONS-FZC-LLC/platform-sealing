# platform-sealing

Shared Go library for sealing evidence: per-tenant signing through OpenBao transit, PAdES PDF signatures and RFC 3161 timestamps, with offline verification.

> **Status:** `v0.1.0` in development, not tagged. The design is `docs/lld/platform-sealing-lld.md` (rev 1.10); where the code differs, `docs/lld-delta.md` says how. `ARCHITECTURE.md` has the status table of what exists.

Module: `github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing` (Go 1.27).

## What you get today

| Package | Use |
|---|---|
| `pkg/seal` | `RecordSealer.Record` (seal a value: canonical JSON, hash, transit signature, RFC 3161 token), `Verifier.Verify` and `VerifyAnchor`, `Seal` and `Anchor` JSON forms |
| `pkg/pades` | `Verifier.VerifyPDF`: offline verification of a sealed PDF, B-T or B-LT |
| `pkg/augment` | HTTP client for the PAdES augmentation service (`POST /v1/extend`) |
| `pkg/trust` | Trust bundles (`LoadBundle`, `ParseBundle`) |
| `pkg/sealerr` | Error kinds, `VerifyError`, bounded `Reason*` constants |
| `pkg/sealing` | `InitMetrics` |
| `pkg/sealtest` | Fakes for your tests: test CA, TSA, OpenBao transit over TLS, OCSP/CRL, PDF, augmenter |

**Not yet available:** the OpenBao transit and timestamp clients (`pkg/transit`, `pkg/tsa`), `pades.PDFSealer` (`SealPDF`), `sealing.Probe` and `config.FromEnv`. They are built from the Tender Service's code and golden fixtures (LLD §19.1), which are not available yet. Until then, supply your own `seal.Signer` and `seal.Stamper`.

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
sealer, err := seal.NewRecordSealer(signer, stamper)   // signer: seal.Signer, stamper: seal.Stamper
s, err := sealer.Record(ctx, tenant, value)            // value is canonicalised (RFC 8785) before it is hashed
b, _ := json.Marshal(s)                                // store it; the form is frozen (LLD §4.1, §13.1)
```

The `Seal` records the key version and TSA profile it used, so it keeps verifying after the key rotates.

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
make setup                          # install git hooks
make lint arch-lint test-ci         # the gates of LLD §13.2
make metrics-lint docs-check        # observability registry and diagram drift
make fuzz-smoke                     # FuzzOpenPDF and FuzzParseToken
```

See `CONTRIBUTING.md`, `SECURITY.md` and `VERSIONING.md`.
