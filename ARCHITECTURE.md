# Architecture

This document describes the internal structure, dependency rules and runtime flows of `platform-sealing`.

`platform-sealing` is a **private Go library** (`github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing`, `go 1.27.0` directive, `toolchain go1.27.5`, v0.1.0) imported by Platform services that must make a record or a PDF **tamper-evident and provably old**. It owns three things: the **record seal** (an RFC 8785 canonical record, signed with the tenant's OpenBao transit key and timestamped by an RFC 3161 authority), the **PDF seal** (a PAdES-B-T signature made through `pdfsign`, extended to **PAdES-B-LT** by the external EU DSS augmenter), and **offline verification** of both. It is **never deployed**: adopters import `pkg/`, and the only artefact is the Go module version a tag publishes.

The design is `docs/lld/platform-sealing-lld.md` (rev 1.12). Where code and LLD differ, the difference is in Appendix B of the LLD (`docs/lld/platform-sealing-lld.md`); once code lands, code and tests win. Diagrams come from `docs/architecture/mermaid/*.mmd` and are embedded byte for byte; `make docs-check` fails on drift.

**Does not own:** the key service and the key itself (OpenBao transit: no private key is ever in this process); the per-tenant signing certificate chain and its issuance (Platform PKI, read from OpenBao KV v2); the timestamp authority; the B-LT augmentation (`platform-pades-augmenter`, an EU DSS service: not trusted, every output is re-checked); persistence of the `Seal` (the adopter stores it in its own transaction: no `database/sql`, outbox or broker here); logs, metrics and traces as infrastructure (`platform-gincommon` is the only route); encryption (separate concern, SL-D-2); B-LTA, algorithm agility and a verify command line (out of scope, frozen by the LLD); ratifying the `platform_sealing_*` metrics (observability governance).

---

## Status of this version


| Area | State |
|---|---|
| Record seal (`seal.RecordSealer`), `seal.Verifier` (`Verify`, `VerifyAnchor`), `Canonical`, `trust` | Implemented |
| `pades.Verifier.VerifyPDF`: revision checker, CMS, long-term rules (§7.5.3, §8.6) | Implemented |
| `augment.Client` (§5.6a) | Implemented |
| `sealtest`: test CA, TSA, transit over TLS, OCSP/CRL, PDF, augmenter | Implemented |
| Metrics, spans, `sealing.InitMetrics` (§11) | Implemented. The `platform_sealing_*` metrics are registered through platform-gincommon and `approved` by governance since v2.10.2 (deltas #35, #60) |
| `transit` and `tsa` adapters and packages, `pdfsign` wrapper, `pades.PDFSealer` (`SealPDF`), `transit.NewArchiveKeySource`, `sealing.Probe`, `config.FromEnv` | Implemented |
| Byte-compat fixtures of the library's own output (§14.3 item 2) | Implemented (delta #54) |
| Golden fixtures from Tender's code (§14.3 item 1) | **Not yet:** extraction validation before Tender adopts the library (delta #50) |

---

## Layer model

The library is organised so that inner layers have **no knowledge** of outer layers and only three small packages open network connections. Dependencies point inward: `pkg/` composes adapters, adapters call the pure `core/`.

> Source: [`docs/architecture/mermaid/layer-model.mmd`](docs/architecture/mermaid/layer-model.mmd)

```mermaid
graph TD
    subgraph pkg["Public API  -  pkg/  (the only packages adopters import)"]
        seal_pkg["seal<br/>RecordSealer.Record · Verifier.Verify / VerifyAnchor<br/>Seal · Anchor · Signer · Stamper · PublicKeySource · Clock<br/>Canonical JSON (RFC 8785) · NewRecordSealer"]
        pades_pkg["pades<br/>PDFSealer.SealPDF · Verifier.VerifyPDF<br/>Config · VerifyOptions · PDFSeal · PDFSealed · WithMaxConcurrentSeals"]
        transit_pkg["transit<br/>Client (Signer + ChainSource) · NewArchiveKeySource"]
        tsa_pkg["tsa<br/>Client.Stamp / Anchor · TSA profiles"]
        augment_pkg["augment<br/>Client.Extend · MaxRequestBytes"]
        trust_pkg["trust<br/>Bundle (roots, intermediates) · chain rules"]
        err_pkg["sealerr<br/>5 kinds + ErrConfig · 20 bounded reasons · ReasonOf"]
        sealing_pkg["sealing<br/>InitMetrics · Probe"]
        config_pkg["config<br/>FromEnv · FromLookup · Settings"]
        test_pkg["sealtest<br/>test CA · TSA · transit over TLS · OCSP/CRL · PDF · augmenter"]
    end

    subgraph adapters["Adapters  -  internal/adapter/  (the only code that touches I/O)"]
        ad_transit["transit<br/>OpenBao HTTPS · login · chain cache (bounded, 4096)"]
        ad_tsa["tsa<br/>RFC 3161 over HTTPS · token checks"]
        ad_augment["augment<br/>POST to the DSS augmenter"]
        ad_pdf["pdf<br/>pdfsign wrapper · strict revision checker · CMS · long-term rules"]
        ad_metrics["metrics<br/>platform_sealing_* collectors · spans · key_version"]
    end

    subgraph registry["Governance  -  internal/obsregistry/"]
        reg["library-local registry entries<br/>validated against platform-gincommon's registry in tests"]
    end

    subgraph core["Core  -  internal/core/  (pure logic: no network, no x/crypto, no pkg/*)"]
        verify["verify<br/>token rules · CheckSealingLeaf · chain checks"]
        canonical["canonical<br/>RFC 8785 bytes"]
        digest["digest<br/>SHA-256 · constant-time compare"]
    end

    seal_pkg --> verify
    seal_pkg --> ad_metrics
    pades_pkg --> seal_pkg
    pades_pkg --> ad_pdf
    pades_pkg --> ad_transit
    transit_pkg --> ad_transit
    tsa_pkg --> ad_tsa
    augment_pkg --> ad_augment
    sealing_pkg --> ad_metrics
    sealing_pkg --> reg
    config_pkg --> transit_pkg
    config_pkg --> tsa_pkg
    config_pkg --> augment_pkg
    config_pkg --> pades_pkg
    ad_transit --> verify
    ad_tsa --> verify
    ad_pdf --> verify
    ad_transit --> ad_metrics
    ad_tsa --> ad_metrics
    ad_augment --> ad_metrics
    ad_pdf --> ad_metrics
    ad_metrics --> reg
    verify --> canonical
    verify --> digest
    test_pkg --> pades_pkg
```

**Rule:** `core` ← `adapter` ← `pkg`. `internal/core` imports no network, no `golang.org/x/crypto` and no `pkg/*`; it holds the logic that must be identical on seal and verify (canonical bytes, digests, token and leaf rules). Only `internal/adapter/{transit,tsa,augment}` open network connections; `internal/adapter/pdf` reads and checks PDF bytes but never dials. `internal/adapter/metrics` is the only place a collector or span is created, and it does so only through `platform-gincommon`. `go-arch-lint` (`.go-arch-lint.yml`) enforces who may import whom, `golangci` depguard forbids `prometheus`, `otel`, `log`, `slog`, `database/sql` and any OpenBao or Vault SDK, and `scripts/check-network-imports.sh` rejects a network import anywhere else.

**Type exposure rule.** Everything that appears in a `pkg/` signature is a `pkg/` type: the `Signer`, `Stamper`, `ChainSource`, `PublicKeySource` and `Clock` interfaces live in `pkg/seal`, so an adopter and `pkg/sealtest` implement them without an `internal/` import (which Go would reject). `pkg/sealtest` carries the fakes (test CA, TSA, transit over TLS, OCSP and CRL responders, a PDF builder, an augmenter) and is the only package allowed to hold a private key (`TestInvariant_NoPrivateKeyInLibrary`).

---

## Package dependency graph

Arrows are Go `import` relationships (module-internal only) as `.go-arch-lint.yml` allows them. `core/digest` and `core/canonical` are common components. Test packages are excluded.

> Source: [`docs/architecture/mermaid/package-dependencies.mmd`](docs/architecture/mermaid/package-dependencies.mmd)

```mermaid
graph LR
    sealing(["pkg/sealing"])
    config(["pkg/config"])
    pades(["pkg/pades"])
    seal(["pkg/seal"])
    transit(["pkg/transit"])
    tsa(["pkg/tsa"])
    augment(["pkg/augment"])
    trust(["pkg/trust"])
    sealerr(["pkg/sealerr"])
    sealtest(["pkg/sealtest"])

    ad_transit(["adapter/transit"])
    ad_tsa(["adapter/tsa"])
    ad_augment(["adapter/augment"])
    ad_pdf(["adapter/pdf"])
    ad_metrics(["adapter/metrics"])
    obsregistry(["internal/obsregistry"])

    verify(["core/verify"])
    canonical(["core/canonical"])
    digest(["core/digest"])

    config      --> transit
    config      --> tsa
    config      --> augment
    config      --> pades
    config      --> seal
    config      --> trust
    config      --> sealerr
    sealtest    --> seal
    sealtest    --> pades
    sealtest    --> transit
    sealtest    --> tsa
    sealtest    --> trust

    sealing     --> ad_metrics
    sealing     --> obsregistry
    sealing     --> transit
    sealing     --> tsa
    sealing     --> sealerr
    pades       --> seal
    pades       --> ad_pdf
    pades       --> ad_transit
    pades       --> ad_metrics
    pades       --> verify
    pades       --> trust
    pades       --> sealerr
    seal        --> verify
    seal        --> ad_metrics
    seal        --> trust
    seal        --> sealerr
    transit     --> seal
    transit     --> ad_transit
    transit     --> trust
    transit     --> sealerr
    tsa         --> seal
    tsa         --> ad_tsa
    tsa         --> verify
    tsa         --> ad_metrics
    tsa         --> trust
    tsa         --> sealerr
    augment     --> ad_augment
    augment     --> sealerr
    trust       --> sealerr

    ad_transit  --> verify
    ad_transit  --> ad_metrics
    ad_transit  --> trust
    ad_tsa      --> verify
    ad_tsa      --> ad_metrics
    ad_tsa      --> trust
    ad_augment  --> ad_metrics
    ad_augment  --> trust
    ad_pdf      --> verify
    ad_pdf      --> ad_metrics
    ad_pdf      --> trust
    ad_metrics  --> obsregistry
    ad_metrics  --> sealerr

    verify      --> canonical
    verify      --> digest
```

`pkg/sealerr` is the dependency sink: every layer reports in its five error kinds and bounded reasons. `core/verify` is shared by sealing and verifying, so a rule such as "the token's imprint is SHA-256 of the signature" exists once. `pkg/config` is a leaf for composition only: it reads the environment into `Settings` and imports the clients' config types, nothing imports it. `pkg/sealtest` depends on the public API only.

---

## Invariants (LLD §4, §9)


| Id | Invariant |
|---|---|
| SL-INV-1 | A returned `Seal` satisfies the hash and imprint equalities (§4.1) |
| SL-INV-2 | No partial output. |
| SL-INV-3 | Misconfiguration is a startup error. |
| SL-INV-4 | One key version per operation. |
| SL-INV-5 | Only digests go to the key service and the TSA. |
| SL-INV-13 | The augmenter is not trusted. |
| SL-INV-6 | No private key material in process memory. |
| SL-INV-7 | Mark placement is a compatibility contract. |
| SL-INV-8 | The recorded TSA profile is the one used. |
| SL-INV-9 | The PDF signer is the tenant's key. |
| SL-INV-10 | Every timestamp covers what it claims. |
| SL-INV-11 | A sealed PDF has nothing after its signature except its DSS. |
| SL-INV-12 | Production PDFs are B-LT. |

Each has a named test; see LLD §9 and §14.5.

---

## Key flows (LLD §8)


### Record seal (§8.1)

> Source: [`docs/architecture/mermaid/record-seal.mmd`](docs/architecture/mermaid/record-seal.mmd)

```mermaid
sequenceDiagram
    participant A as Adopter service
    participant S as platform-sealing
    participant K as OpenBao transit
    participant T as Timestamp service
    A->>S: Record(ctx, tenant, value)
    S->>S: canonical = RFC 8785(value)
    S->>S: digest = SHA-256(canonical), at = clock.Now().UTC()
    S->>K: sign(digest, key_version=CurrentVersion)
    K-->>S: signature, key_version
    S->>T: RFC 3161 request over SHA-256(signature), nonce
    T-->>S: granted reply + token
    S->>S: check imprint, nonce, chain to trust bundle
    S-->>A: Seal with Version, Canonical, Hash, Signature, KeyVersion, Token, TSAProfile, SealedAt
    A->>A: store Seal in its own transaction
```

### PDF seal (§8.2)

> Source: [`docs/architecture/mermaid/pdf-seal.mmd`](docs/architecture/mermaid/pdf-seal.mmd)

```mermaid
sequenceDiagram
    participant A as Adopter service
    participant S as platform-sealing
    participant K as OpenBao transit
    participant V as OpenBao KV v2
    participant P as pdfsign
    participant T as Timestamp service
    participant X as DSS augmenter (EU DSS)
    A->>S: SealPDF(ctx, tenant, PDFSeal)
    S->>S: apply SealTimeout to ctx
    S->>K: LatestVersion(tenant)
    K-->>S: latest version L
    S->>V: Chain(tenant, v) for v = L, L-1, ... (cached)
    V-->>S: PEM chain, leaf first
    S->>S: N = highest v with a valid chain (pinned for the whole call)
    S->>S: leaf key equals transit key, leaf valid now, leaf chains to signing bundle
    alt no qualifying version, expired or untrusted
        S-->>A: ErrSealingUnavailable
    end
    S->>S: attributes = RFC 8785 JSON of Attributes
    S->>P: Open(pdf)
    alt PDF cannot be parsed
        S-->>A: ErrInvalidInput
    end
    S->>P: Write with PAdES_B_T, SHA-256, appearance, last page, Timestamp(TSAURL)
    P->>K: sign(digest, key_version=N) via keySigner
    K-->>P: signature
    P->>T: RFC 3161 request
    T-->>P: reply with token
    P-->>S: signed PDF
    S->>S: re-open PDF and read the signature time-stamp token
    S->>S: imprint equals SHA-256(CMS signature value)
    S->>S: token chains to timestamp bundle, critical TimeStamping EKU, policy, skew
    alt token missing, imprint differs or chain fails
        S-->>A: ErrTimestampUnavailable
    end
    S->>X: Extend(B-T PDF)
    X->>X: OCSP and CRL from Platform PKI, append DSS + VRI
    X-->>S: B-LT PDF
    alt refused, unreachable, or output fails section 7.5.4
        S-->>A: cert_revoked, ErrRevocationUnavailable or ErrSealingUnavailable
    end
    S->>S: signed revision unchanged, DSS-only update, LT verification (section 7.5.3)
    S-->>A: PDFSealed with PDF, KeyVersion N, TSAProfile, Level B-LT, SealedAt
```

### Timestamp request (§8.3)

> Source: [`docs/architecture/mermaid/timestamp-request.mmd`](docs/architecture/mermaid/timestamp-request.mmd)

```mermaid
sequenceDiagram
    participant C as Caller (RecordSealer or Anchor)
    participant G as tsa.Client
    participant T as Timestamp service
    C->>G: Stamp(signature) or Anchor(digest)
    G->>G: imprint = SHA-256(signature) or the 32-byte digest
    G->>G: build request with SHA-256, random 64-bit nonce, certReq=true
    loop up to 1 retry on network error or 5xx
        G->>T: POST application/timestamp-query
        T-->>G: application/timestamp-reply
    end
    alt 4xx or still failing after retry
        G-->>C: ErrTimestampUnavailable
    end
    G->>G: status is granted
    G->>G: hash is SHA-256, imprint and nonce match the request
    G->>G: TSA certificate chains to trust bundle at token time with TimeStamping EKU
    alt any check fails (never retried)
        G-->>C: ErrTimestampUnavailable
    end
    G-->>C: token and time
```

### Verification (§8.4)

> Source: [`docs/architecture/mermaid/verification.mmd`](docs/architecture/mermaid/verification.mmd)

```mermaid
sequenceDiagram
    participant A as Adopter service
    participant V as Verifier
    participant K as PublicKeySource (OpenBao transit)
    A->>V: Verify(ctx, tenant, seal)
    V->>V: require Version 1 and a bundle for TSAProfile
    V->>V: SHA-256(Canonical) equals Hash, constant-time compare
    alt mismatch
        V-->>A: ErrVerification hash_mismatch
    end
    V->>K: PublicKey(tenant, KeyVersion)
    alt key service unreachable
        V-->>A: ErrVerification key_unavailable
    end
    K-->>V: public key
    V->>V: require ECDSA P-256, then verify Signature over the digest
    alt signature invalid
        V-->>A: ErrVerification signature_invalid
    end
    V->>V: parse Token, imprint equals SHA-256(Signature)
    alt imprint differs
        V-->>A: ErrVerification imprint_mismatch
    end
    V->>V: chain Token to trust bundle at token time
    alt chain fails
        V-->>A: ErrVerification token_untrusted
    end
    V-->>A: nil
```

### Anchor (§8.5)

> Source: [`docs/architecture/mermaid/anchor.mmd`](docs/architecture/mermaid/anchor.mmd)

```mermaid
sequenceDiagram
    participant A as Adopter service
    participant G as tsa.Client
    participant T as Timestamp service
    A->>G: Anchor(ctx, digest)
    alt length is not 32 bytes
        G-->>A: ErrInvalidInput
    end
    G->>T: RFC 3161 request with the digest as imprint, nonce, certReq=true
    T-->>G: granted reply with token
    G->>G: validate reply as in section 7.3
    G-->>A: Anchor with Token, Serial (decimal string), At
```

---

## Decisions (LLD §1)


| Id | Decision |
|---|---|
| SL-D-1 | RFC 3161 Timestamp Authority |
| SL-D-2 | Separation of Sealing and Encryption |
| SL-D-3 | Platform libraries are the only route for observability, database and events |
| SL-D-4 | Hash algorithm |
| SL-D-5 | Sealing key type |
| SL-D-6 | Production PDF signatures are PAdES-B-LT |
| SL-D-7 | B-LT augmentation by an EU DSS service |
| SL-D-8 | Transport security to OpenBao and the TSA |

---

## PDF verification in one paragraph


`pades.Verifier.VerifyPDF` reads exactly one signature, checks that the file is the signed revision followed by at most one DSS-only incremental update (the strict checker in `internal/adapter/pdf`, §7.5.3 rule 1, §7.5.4), verifies the CMS over the covered bytes, binds the signer certificate to the tenant's key, verifies the timestamp token over the signature value, and for a B-LT file checks both chains at the token's time against the evidence in the DSS (OCSP for the two leaves, CRL for intermediates). It makes no network call. The observed EU DSS output that the checker accepts is in `test/contract/testdata/eudss-augmented-*.pdf` (`docs/spikes/sl-r-1-eudss-output.md`).

---

## Consuming service wiring

> Source: [`docs/architecture/mermaid/consuming-service-wiring.mmd`](docs/architecture/mermaid/consuming-service-wiring.mmd)

```mermaid
graph LR
    subgraph svc["Adopting service (your code)"]
        main["main.go"]
        store["store the Seal / sealed PDF<br/>in the service's own transaction"]
        verifyapi["verify endpoint / audit job"]
    end

    subgraph lib["platform-sealing  -  pkg/ only"]
        cfg["config.FromEnv()<br/>Settings: Transit · TSA · Augment · Pades · Verify · Warnings"]
        init["sealing.InitMetrics()<br/>after gincommon.ObservabilityMiddlewares"]
        probe["sealing.Probe(ctx, targets)<br/>readiness: key service, TSA, augmenter"]
        tc["transit.New(cfg)<br/>Signer + ChainSource"]
        gc["tsa.New(cfg)<br/>Stamper + Anchor"]
        ac["augment.New(cfg)"]
        rs["seal.NewRecordSealer(signer, stamper)<br/>Record(ctx, tenant, value)"]
        ps["pades.New(signer, chains, augmenter, cfg)<br/>SealPDF(ctx, tenant, PDFSeal)"]
        sv["seal.NewVerifier / pades.NewVerifier<br/>Verify · VerifyAnchor · VerifyPDF (offline)"]
        arch["transit.NewArchiveKeySource(fs)<br/>public keys for offline verification"]
    end

    subgraph ext["Outside the process"]
        bao["OpenBao transit + KV v2"]
        tsa["Timestamp service (RFC 3161)"]
        aug["platform-pades-augmenter (EU DSS)"]
    end

    main --> cfg
    cfg --> tc
    cfg --> gc
    cfg --> ac
    main --> init
    tc --> rs
    gc --> rs
    tc --> ps
    ac --> ps
    rs -->|"Seal"| store
    ps -->|"PDFSealed"| store
    verifyapi --> sv
    arch --> sv
    tc --> bao
    gc --> tsa
    ac --> aug
    probe --> bao
    probe --> tsa
    probe --> aug
    main --> probe
```

```go
cfg, err := config.FromEnv()          // required settings missing or malformed: a startup error
if err != nil { return err }
for _, w := range cfg.Warnings { log.Warn(w) }   // deprecated variables: the caller logs them

signer, err := transit.New(cfg.Transit, transit.WithSigningBundle(cfg.Pades.SigningBundle)) // Signer + ChainSource
stamper, err := tsa.New(cfg.TSA)                 // Stamp + Anchor
records, err := seal.NewRecordSealer(signer, stamper)
aug, err := augment.New(cfg.Augment)
pdfs, err := pades.New(signer, signer, aug, cfg.Pades, cfg.PadesOptions...)

// after gincommon.ObservabilityMiddlewares(cfg): the metrics go through gincommon.
_ = sealing.InitMetrics()

s, err := records.Record(ctx, tenant, value)     // store s in the caller's own transaction
out, err := pdfs.SealPDF(ctx, tenant, pades.PDFSeal{PDF: in /* ... */})
```

The exact constructor arguments are in the package documentation and the README. The rules the wiring relies on:

- **Fail at startup, not at the first seal.** Constructors return `(*T, error)` and never panic. An empty trust bundle, a missing `AUGMENTER_URL`, a TSA without a policy OID, a trust bundle with an unusable certificate: all are `ErrConfig` while the pod is booting (SL-INV-3).
- **One identity per process for metrics.** `sealing.InitMetrics` registers `platform_sealing_*` through `platform-gincommon` and warns, without failing, when it runs before `ObservabilityMiddlewares`. A registration problem is returned as `RegistrationWarning`s: sealing still works and the metrics are simply absent.
- **Readiness.** `sealing.Probe` checks the key service, the TSA and the augmenter once; wire it to the readiness probe, not to liveness.
- **Verification needs no network.** `seal.Verifier` and `pades.Verifier` take a `PublicKeySource`; `transit.NewArchiveKeySource` serves public keys from an `fs.FS`, so an auditor verifies years later with the archive and the trust bundles only.

Environment variables read by `config.FromEnv` (LLD §12): `OPENBAO_ADDR`, `OPENBAO_CA_FILE`, `OPENBAO_AUTH_ROLE`, `TRANSIT_MOUNT`, `TRANSIT_SEALING_KEY_TEMPLATE`, `TRANSIT_SEALING_CHAIN_PATH_TEMPLATE`, `TRANSIT_TIMEOUT`, `TRANSIT_RETRIES`, `OPENBAO_TOKEN_FILE`; `TSA_URL`, `TSA_MESH_MTLS`, `TSA_POLICY_OID`, `TSA_PREVIOUS_POLICY_OIDS`, `TSA_MAX_CLOCK_SKEW`, `TSA_TIMEOUT`, `TSA_RETRIES`, `TSA_TRUST_BUNDLE_ROOTS_FILE`, `TSA_TRUST_BUNDLE_INTERMEDIATES_FILE` (the single-file `TSA_TRUST_BUNDLE_FILE` is deprecated); `AUGMENTER_URL`, `AUGMENTER_MESH_MTLS`, `AUGMENTER_TIMEOUT`, `AUGMENTER_RETRIES`, `AUGMENTER_MAX_PDF_BYTES`; `SEALING_TRUST_BUNDLE_ROOTS_FILE`, `SEALING_TRUST_BUNDLE_INTERMEDIATES_FILE`, `SEALING_SEAL_TIMEOUT`, `SEALING_MAX_PDF_BYTES`, `SEALING_MAX_MARK_BYTES`, `SEALING_FIELD_LIMIT_BYTES`, `SEALING_MAX_CONCURRENT_SEALS`. Values are read once; nothing is reloaded.

---

## Error handling

Every failure is one of five kinds plus `ErrConfig`, each wrapping a **bounded reason** that is safe to use as a metric label and to show to an operator. Callers branch with `errors.Is`; the reason is for signals and tests (`sealerr.ReasonOf`).

| Kind | Meaning | Typical reasons |
|---|---|---|
| `ErrSealingUnavailable` | The seal could not be made now; nothing was produced | `key_service`, `no_chain`, `cert_expired`, `cert_untrusted`, `augmenter_unavailable`, `augment_invalid`, `timeout`, `canceled` |
| `ErrTimestampUnavailable` | The TSA did not give a valid, trusted token | `timestamp_unreachable`, `timestamp_refused`, `timestamp_untrusted` |
| `ErrRevocationUnavailable` | Revocation evidence could not be had or is missing | `revocation_unavailable`, `revocation_missing`, `cert_revoked` |
| `ErrInvalidInput` | The caller's input is refused before any call goes out | `invalid_input` (unparseable PDF, over a size limit, large integer in a record) |
| `ErrVerification` | A seal does not verify; this is tamper or mismatch, **not** an outage | `hash_mismatch`, `signature_invalid`, `imprint_mismatch`, `token_untrusted`, `key_unavailable` |
| `ErrConfig` | Misconfiguration, returned by a constructor | none (the message names the setting) |

Rules that hold everywhere:

- **No partial output (SL-INV-2).** Any error returns the zero value: no half-sealed PDF, no `Seal` without a token. `TestSeal_NoPartialOutput`, `TestPDF_AugmenterOutageWritesNothing`.
- **An outage is not tamper.** A key service that cannot be reached during `Verify` is `key_unavailable`, never `signature_invalid` (`TestVerify_OutageIsNotTamper`), so an adopter can retry instead of declaring a record forged.
- **Fail closed on evidence.** Missing revocation evidence in a B-LT file is refused (`revocation_missing`); a revoked leaf is `cert_revoked`. Revocation is a failure, not a warning.
- **Errors carry no secrets.** The text names the step and the reason, never a signature, token, OpenBao token, response body, PDF byte or `Attributes` value (`TestLogs_NoSecrets`).
- **Retries are narrow.** Network errors, 5xx and 429 are retried (bounded `Retries`) in the transit, TSA and augment clients; a 4xx, a refused TSA status and every validation failure are never retried.

---

## Timeouts and back-pressure

`SealPDF` is the only expensive operation, and it calls three services. Every one of them is bounded.

| Bound | Where | Effect when reached |
|---|---|---|
| `SEALING_SEAL_TIMEOUT` | `pades.Config.SealTimeout`, applied to the context of one `SealPDF` | `ErrSealingUnavailable` / `timeout`; nothing returned |
| `TSA_TIMEOUT`, `AUGMENTER_TIMEOUT`, transit client timeout | one attempt of one HTTP call | the attempt fails and may be retried within `Retries` |
| Caller's `ctx` | every call | `canceled` / `timeout`, not an internal error |
| `WithMaxConcurrentSeals` (default 8, `SEALING_MAX_CONCURRENT_SEALS`, below 1 means unlimited) | a bulkhead channel in `PDFSealer` | a seal that waits for a slot longer than its deadline ends with `ErrSealingUnavailable` / `timeout` instead of queuing without bound |
| `SEALING_MAX_PDF_BYTES`, `SEALING_MAX_MARK_BYTES`, `SEALING_FIELD_LIMIT_BYTES`, `AUGMENTER_MAX_PDF_BYTES` | `checkInput`, before any call | `ErrInvalidInput`; the augmenter's own limit is checked early (PDF + mark + 128 KiB headroom) so an oversized file never reaches it |

Redirects are never followed, and responses are read through size caps, so a misbehaving peer cannot hold memory or send the client elsewhere.

---

## Metrics, spans and logs

All signals go through `platform-gincommon` (SL-D-3). The library imports no `prometheus`, `otel`, `log` or `slog`.

| Signal | Name | Notes |
|---|---|---|
| Counter | `platform_sealing_operations_total{operation, outcome, reason}` | `outcome` is `success` or `error` (the registry's `failure` is unused, delta #55); `reason` is one of the bounded `sealerr` reasons |
| Histogram | `platform_sealing_duration_seconds{operation}` | one observation per operation |
| Gauge | `platform_sealing_chain_cache_entries` | size of the bounded certificate-chain cache |
| Span | client spans per call to OpenBao, the TSA and the augmenter | `gincommon.StartSpan` with `WithSpanKind`; attributes `outcome` and `key_version` through `SetSpanAttribute` |
| Logs | through the injected `gincommon.Logger` (`WithLogger`) | never contain a secret, a digest as a label, a tenant id as a label or free text from a peer |

The collectors are `NewShared*Vec` registry entries (`status: approved`, owner platform-sealing, the same status as in the central registry) validated against the platform registry in `TestMetricsStandard_ScrapeValidates`; `make metrics-lint` also fails when the status differs from the central registry's or the generated inventory in `docs/observability/metric-registry.md` drifts. A registration failure never fails a seal (FAIL-1 below). Tenant ids, digests and error text are never labels: cardinality is operations × outcomes × twenty reasons.

---

## Concurrency model

| Shared state | Protection | Hot path cost |
|---|---|---|
| `PDFSealer` bulkhead | buffered channel of `MaxConcurrentSeals` slots | one channel send per `SealPDF` |
| Transit chain cache (leaf-first chain per tenant and version) | mutex; bounded at 4096 entries, expired leaves evicted first, then least recently used | one lock per lookup, a network read only on a miss |
| Transit token (OpenBao login) | mutex; one login at a time, refreshed on 403 | one lock per request |
| Metrics collectors | registered once by `InitMetrics`; Prometheus collectors are concurrency-safe | atomic add per observation |
| `RecordSealer`, `Verifier`, `tsa.Client`, `augment.Client` | immutable after construction | none |

There is no background goroutine of the library's own: no token renewer, no cache janitor, no retry queue. Everything happens on the caller's goroutine within the caller's context. `pdfsign` is called once per seal; its `time.Now()` is the local zone and its `/Contents` size varies per run (see the byte-compat fixtures).

---

## Failure domains

**Consistency invariants (CONS-1..3):**
- **CONS-1** — Seal and verify share their rules: the same `core/verify` code checks a token at seal time and at verify time, and the same canonical bytes are produced and re-derived.
- **CONS-2** — The frozen formats cannot drift unnoticed: canonical bytes, `Seal` and `Anchor` JSON, the signed PDF revision and the mark geometry are pinned by golden fixtures in `test/contract` (`UPDATE_GOLDEN=1` refreshes them, a reviewer must approve the diff).
- **CONS-3** — Code and the metrics contract cannot drift: collectors are registry entries and `make metrics-lint` compares the inventory.

**Failure invariants (FAIL-1..5):**
- **FAIL-1** — Observability can never fail a seal: a registration problem is a returned warning, a nil logger is a no-op.
- **FAIL-2** — Misconfiguration fails at startup (`ErrConfig`), never at the first seal.
- **FAIL-3** — Nothing is returned unless every check passed: no partial `Seal`, no partial PDF (SL-INV-2).
- **FAIL-4** — An unreachable peer is never reported as tamper, and tamper is never reported as an outage.
- **FAIL-5** — A peer is never trusted for its say-so: the TSA token is re-checked against the trust bundle, and the augmenter's PDF is re-checked for an untouched signed revision, a DSS-only update and a complete long-term chain (SL-INV-13).

**Dependency degradation matrix:**

| Dependency | Failure | Effect | Signal |
|---|---|---|---|
| OpenBao transit | unreachable or 5xx / 429 | retried, then `SealRecord` / `SealPDF` fail with `ErrSealingUnavailable` | `key_service` |
| OpenBao transit | unreachable during `Verify` | `ErrVerification` / `key_unavailable`, retryable by the caller; offline verification through the key archive is unaffected | `key_unavailable` |
| OpenBao KV (chain) | no valid chain for any version | `ErrSealingUnavailable` / `no_chain`; an expired or untrusted leaf is `cert_expired` / `cert_untrusted` | reason label |
| Timestamp service | unreachable, refused or untrusted reply | `ErrTimestampUnavailable`; never retried on a validation failure | `timestamp_*` |
| Augmenter | down, refuses or returns an invalid PDF | `ErrSealingUnavailable` / `augmenter_unavailable` or `augment_invalid`; no B-T PDF is returned as if it were B-LT | reason label |
| Platform PKI (through the augmenter) | revocation answers missing | `ErrRevocationUnavailable` or `cert_revoked` | reason label |
| Prometheus / tracing backend | not collecting | none | none |
| Adopter's database | unavailable after a seal | not the library's concern: the adopter stores the `Seal` in its own transaction | adopter's |

---

## Key invariants (code level)

| Invariant | Where enforced |
|---|---|
| Only digests go to the key service and the TSA | `Signer.Sign(digest)` takes 32 bytes; `TestSeal_OnlyDigestLeaves` checks the wire |
| No private key in process memory | no `crypto.Signer` or `PrivateKey` outside `pkg/sealtest`: `TestInvariant_NoPrivateKeyInLibrary` |
| One key version per operation | the version is pinned once per `SealPDF`; the `Seal` records the version that signed |
| Canonical bytes are RFC 8785 and refuse what is not portable | `core/canonical`; a large integer is `ErrInvalidInput` (`TestCanonical_LargeIntegerRefused`) |
| Hash comparison is constant-time | `core/digest` |
| An intermediate is never a trust anchor | `trust.Bundle` keeps roots and intermediates apart (`TestTrust_IntermediateIsNotAnchor`) |
| The sealing leaf is an end-entity signing certificate | `verify.CheckSealingLeaf`: not a CA, key usage includes `digitalSignature` or `contentCommitment` when present; applied at seal, at chain load and in `CheckSignerChain` |
| A TSA token covers what it claims | imprint is SHA-256 of the signature (record) or the digest (anchor); nonce, hash algorithm, critical `TimeStamping` EKU, recorded policy and clock skew are checked |
| The PDF signer is the tenant's key | the leaf's public key must equal the transit key's (`TestPDF_ChainSourceIsNotTrusted`) |
| A sealed PDF is the signed revision plus at most one DSS-only update | strict checker in `internal/adapter/pdf` (SL-INV-11) |
| Mark placement is a compatibility contract | geometry 360, 36, 200×70 on the last page; golden-pinned (SL-INV-7) |
| Chain cache is bounded | 4096 entries, expired leaves first, then LRU |
| Concurrency is bounded | `WithMaxConcurrentSeals`, default 8 |
| Only three packages open connections | `.go-arch-lint.yml`, depguard and `scripts/check-network-imports.sh` |
| Logs, metrics and traces only through platform-gincommon | depguard forbids `prometheus`, `otel`, `log`, `slog` |
| No `os.Exit`, no panic in constructors or library paths | constructors return `(*T, error)` |

---

## Release and distribution

### Nothing is deployed

| Artefact | Built by | Consumed by |
|---|---|---|
| Go module version (`vX.Y.Z` tag on the root module) | `release.yml` | adopting services via `go get` |
| GitHub Release with the CHANGELOG notes | `release.yml` (`publish`, after every gate including the end-to-end suite) | humans |

There is no image, no binary and no command line. `test/` and `tools/` are separate Go modules and are not tagged. `go 1.27.0` is forced by `digitorus/pdfsign` and `pkcs7`, so adopters need Go 1.27 (delta #49); sibling Platform modules that are still on 1.26 must move before they import this library.

### Versioning

SemVer over `pkg/*` ([VERSIONING.md](VERSIONING.md)). The sealed formats are frozen: a change to canonical bytes, the `Seal` JSON, the PAdES profile, the mark geometry or the `Contact` form is a **new format version**, not a minor release. A release requires a `## [X.Y.Z]` CHANGELOG section and a tag that points at HEAD and is reachable from `origin/main` (`verify-release-tag.sh`). Nobody has tagged `v0.1.0` yet.

---

## Testing strategy

- **Unit** (`test/unit/`, no Docker). The fakes in `pkg/sealtest` stand in for OpenBao (over TLS), the TSA, OCSP and CRL, and the augmenter. Areas: canonical bytes and large-integer refusal; record seal and verify (`record_test`, `verify_test`); the TSA client and token rules (`tsa_client_test`, `tsa_profile_test`); the transit client, 429 retry and the bounded chain cache (`transit_client_test`, `throttle_cache_test`); the PDF path (`seal_pdf_test`, `seal_pdf_augment_test`, `seal_pdf_limit_test`, `pdf_*`, `pades_verify_test`); the sealing leaf rule (`sealing_leaf_test`); the invariants (`invariants_test`); logs without secrets (`logs_test`); metrics, the standard scrape and the inventory (`metrics_test`, `metrics_standard_test`, `metrics_lint_test`); error kinds (`sealerr_test`); `FuzzParseToken` (`token_fuzz_test`).
- **Contract** (`test/contract/`). Byte-compat fixtures of the library's own output: canonical vectors, `Seal` and `Anchor` JSON, and signed-revision goldens for PDFs, plus observed EU DSS output (`testdata/eudss-augmented-*.pdf`). The xref-stream data is masked because it varies per run. Golden fixtures from Tender's code are not here yet (delta #50).
- **Integration** (`test/integration/`). A real OpenBao in Docker: transit signing, KV chain reads, rotation.
- **E2E** (`test/e2e/`, build tag `e2e`, `make test-e2e`; the `e2e` job of `ci.yml` against the published augmenter image; manual workflow `e2e.yml` for an augmenter built from any ref). Real OpenBao, the Sigstore TSA, a PKI (`pkisrv`) and the real `platform-pades-augmenter` image: SealPDF through the augmenter, record seal and verify, key rotation, certificate states, probe, outages, offline verification, revocation as failure, concurrent seals, PDF content kept out of the augmenter's logs, and the 20 MiB size limit.
- **Fuzz.** `FuzzOpenPDF` and `FuzzParseToken`, a short run in CI (`make fuzz-smoke`).

The coverage gate (`.github/scripts/coverage-gate.sh`, in `make test-ci`) is **≥ 98% in `pkg/` (without `pkg/sealtest`, delta #59) and in `internal/core/`**, measured on the merged profile of unit, contract and integration tests under `-race`. `docs/test-matrix.md` maps each SL-INV and each LLD §14.5 test to the test that pins it.

---

## Adopter conformance checklist

Before a service ships on `v0.x`, verify:

**Configuration and startup**
- [ ] `config.FromEnv()` (or explicit configs) runs at startup and its error stops the process; `Settings.Warnings` are logged.
- [ ] Trust bundles are the Platform's: the signing bundle for the PDF signer, and the timestamp bundle for each `TSAProfile`. An intermediate is never listed as a root.
- [ ] `sealing.InitMetrics()` runs after `gincommon.ObservabilityMiddlewares`.
- [ ] `sealing.Probe` is on the readiness probe.

**Use**
- [ ] The `Seal` returned by `Record` is stored in the service's own transaction, with `Version`, `Canonical`, `Hash`, `Signature`, `KeyVersion`, `Token`, `TSAProfile` and `SealedAt`; nothing is dropped.
- [ ] A seal error is handled by kind: `ErrSealingUnavailable`, `ErrTimestampUnavailable` and `ErrRevocationUnavailable` are retryable by the caller; `ErrInvalidInput` is not; `ErrVerification` is a finding, not an outage.
- [ ] Callers set a deadline on `ctx`; `SEALING_SEAL_TIMEOUT` is the backstop.
- [ ] `WithMaxConcurrentSeals` is sized for the augmenter's capacity, and the PDF size limits match `AUGMENTER_MAX_PDF_BYTES`.

**Verification and retention**
- [ ] The public keys of every key version ever used are archived (`transit.NewArchiveKeySource`), so a seal verifies after the key service is gone.
- [ ] Verification uses the recorded `KeyVersion` and `TSAProfile`; the trust bundles of retired profiles stay available.

**Operations**
- [ ] Alerts use `platform_sealing_operations_total{outcome="error"}` by `reason`; `key_service`, `timestamp_*` and `augmenter_unavailable` page differently from `invalid_input`.
- [ ] Logs carry no PDF bytes, signatures, tokens or `Attributes` values (the library keeps them out; keep them out of the adopter's wrapper too).

---

## Registry lifecycle

| Step | Where | Gate |
|---|---|---|
| Propose a metric | add the entry to `internal/obsregistry` with `status: proposed` (or the central status, once ratified), owner `platform-sealing`, labels, help, buckets | `make metrics-lint` |
| Regenerate inventory | `docs/observability/metric-registry.md` | inventory drift check in `make metrics-lint` and the pre-commit hook |
| Validate the scrape | `TestMetricsStandard_ScrapeValidates` against platform-gincommon's registry (`library="platform-sealing"`) | `make test-ci` |
| Ratify | observability governance flips `proposed` → `approved` in the central registry (platform-gincommon) | not this repo's decision; this library then bumps platform-gincommon and follows the status (the three `platform_sealing_*` entries: delta #60, v2.10.2) |

---

## Threat model

STRIDE analysis of `platform-sealing` as embedded in an adopting service. Every row maps to a mechanism in this repo.

| STRIDE | Threat | Component | Mitigation |
|---|---|---|---|
| **Spoofing** | A forged certificate signs a PDF as the tenant | `pades.Verifier`, `checkChain` | The signer's key must equal the tenant's transit key; the chain must reach the signing bundle; `CheckSealingLeaf` rejects a CA or a non-signing key usage |
| **Spoofing** | A fake timestamp service | `tsa.Client`, `core/verify` | The token must chain to the timestamp bundle at token time, carry a critical `TimeStamping` EKU and the recorded policy; the nonce and imprint must match |
| **Spoofing** | A man in the middle of OpenBao, the TSA or the augmenter | clients | TLS (or mesh mTLS), a pinned CA file for OpenBao, redirects never followed; the augmenter's output is not trusted anyway |
| **Tampering** | A sealed record or PDF is altered | `seal.Verifier`, `pdf` checker | Hash equality (constant time), signature over the digest, imprint equality; a PDF must be exactly the signed revision plus one DSS-only update |
| **Tampering** | The augmenter rewrites the signed revision or adds content | `internal/adapter/pdf` | The signed revision must be byte-identical, the update may contain only DSS objects (SL-INV-11, SL-INV-13) |
| **Tampering** | A crafted PDF or token crashes the parser | `pdf`, `ParseToken` | Strict parsing with size caps; `FuzzOpenPDF` and `FuzzParseToken`; errors, never panics |
| **Repudiation** | A signer denies a record | record seal | Signed digest plus an RFC 3161 token over the signature proves the key and the time; the key version is recorded |
| **Information disclosure** | Record or PDF content leaves the process | clients | Only digests go to OpenBao and the TSA (SL-INV-5); the augmenter receives the PDF by design and its logs are checked for content (`e2e`) |
| **Information disclosure** | Secrets in logs, errors or labels | all | No signature, token, OpenBao token, body or `Attributes` value in any message (`TestLogs_NoSecrets`); labels are bounded reasons only |
| **Information disclosure** | A private key in memory | `pkg/` | None exists: signing is remote; `TestInvariant_NoPrivateKeyInLibrary` |
| **Denial of service** | Oversized PDF, mark or field | `checkInput` | Size limits before any call; the augmenter limit is checked early |
| **Denial of service** | Seals exhaust the augmenter or memory | `PDFSealer` | Bulkhead (default 8 concurrent), per-seal deadline, response size caps |
| **Denial of service** | A tenant-id flood grows the chain cache | transit client | Bounded at 4096 entries with eviction |
| **Denial of service** | A throttling peer (429) | clients | Retried like a 5xx, bounded, then a typed error |
| **Elevation of privilege** | A leaf certificate for another purpose signs PDFs | `CheckSealingLeaf` | End-entity only; signing key usage when present |
| **Elevation of privilege** | A dependency introduces network or telemetry access | build | `go-arch-lint`, depguard and `check-network-imports.sh`; only §3.1 dependencies |

**Out of scope (platform controls):** the security and availability of OpenBao, the TSA and the Platform PKI; network isolation and mesh policy; who may call a service that uses this library; protection of the adopter's stored `Seal`s; long-term preservation beyond B-LT (no B-LTA).

---

## Developer tools

| Tool | Command | Purpose |
|---|---|---|
| Help | `make help` | List the targets |
| Full gate | `make ci` | tidy, fmt-check, vet, lint (golangci + arch-lint), docs-check, metrics-lint, test-ci, vuln-check |
| Tests | `make test-unit`, `make test-contract`, `make test-ci`, `make race`, `make cover` | Unit and contract, the race + coverage gate, a coverage report |
| End-to-end | `make test-e2e` | Real OpenBao, TSA, PKI and augmenter image (needs Docker; the image defaults to the published GHCR one, `AUGMENTER_IMAGE` overrides) |
| E2E cleanup | `make e2e-clean` | Remove `sealing-e2e-*` containers and networks and `test/e2e/.run` |
| Diagrams | `make docs-check` | Fail when `ARCHITECTURE.md` and the `.mmd` files differ |
| Metrics | `make metrics-lint` | Registry self-check and inventory drift |
| Fuzz | `make fuzz-smoke` | A short `FuzzOpenPDF` and `FuzzParseToken` run |
| `mkbt` | `go run ./test/e2e/mkbt` | Make a B-T PDF under a running `pkisrv` PKI; with `-augmenter`, extend it through the real augmenter |
| pkgsite | `make godoc` | Browse the public API |
| Hooks | `make setup` | pre-commit (tidy, fmt, lint, docs, metrics) and pre-push (unit and contract tests, vuln-check) |

---

## Session-specific decisions

Judgment calls made while building v0.1.0, each recorded with its number in [Appendix B of the LLD](docs/lld/platform-sealing-lld.md#appendix-b--implementation-delta-report):

1. **Go 1.27 as the baseline (delta #49).** `digitorus/pdfsign` v1.0.0 and `pkcs7` require it. The alternative, a vendored fork, was a larger risk than a newer toolchain. Sibling Platform modules on 1.26 must move before they import this library.
2. **Extraction validation, not backward compatibility (delta #50).** The Tender golden fixtures check the extraction of the code, not production compatibility. They gate Tender's adoption and are still open.
3. **Plain HTTPS for the PDF timestamp path (SL-OQ-17).** `pdfsign` makes its own timestamp request; the library keeps it and re-verifies the token afterwards rather than wrapping the transport.
4. **A Sigstore TSA in the test stack (delta #53).** It answers 201, uses its own policy OID and needs the `timeStamping` EKU on every CA; the tests accept the documented profile and refuse anything else.
5. **Byte-compat fixtures of our own output (delta #54).** Because the formats are frozen, the library's output is pinned with goldens, with the xref-stream data masked.
6. **`outcome` is `success` or `error` (delta #55).** The registry enum also has `failure`; the library never emits it.
7. **Production-readiness hardening (delta #56).** A sealing-leaf rule (not a CA, a signing key usage), a bulkhead (`WithMaxConcurrentSeals`), an early size refusal that matches the augmenter's limit, 429 retried like 5xx, a bounded chain cache, and the real module version in the metrics label.
8. **Metrics only through platform-gincommon (deltas #35, #37).** `platform_sealing_*` are registry entries built with `NewShared*Vec`, ratified by governance, not by this repo.
9. **Verification never needs the network.** A seal must verify years later with the archived public keys and trust bundles alone; that decision shapes `PublicKeySource` and `NewArchiveKeySource`.

---

## Documentation assets

Architecture diagrams live as standalone Mermaid files under `docs/architecture/mermaid/` and are embedded into this document verbatim, each under a `> Source:` link back to its `.mmd` file, so a diagram only has to be correct in one place. `make docs-check` fails when they differ. Keep both in sync when either changes.

> Source: [`docs/architecture/mermaid/documentation-assets.mmd`](docs/architecture/mermaid/documentation-assets.mmd)

```mermaid
graph LR
    subgraph sources["Documentation sources"]
        mmd["docs/architecture/mermaid/<br/>.mmd source diagrams"]
        arch["ARCHITECTURE.md<br/>embeds every .mmd verbatim + prose"]
        readme["README.md<br/>mental model · usage · operations"]
        lld["docs/lld/<br/>design (rev 1.12; Appendix B is the delta report)"]
        delta["LLD Appendix B<br/>where code departs from the LLD"]
        obsdocs["docs/observability/<br/>metric-registry.md (generated)"]
        matrix["docs/test-matrix.md<br/>invariants against tests"]
        policy["VERSIONING.md · CHANGELOG.md · SECURITY.md · CONTRIBUTING.md"]
    end

    subgraph rendered["Rendered / checked by"]
        github["GitHub - Markdown + Mermaid"]
        ide["IDE Mermaid preview · go doc"]
        pkgsite["make godoc - pkgsite"]
        docscheck["make docs-check - diagram drift gate"]
        metricslint["make metrics-lint - inventory drift gate"]
    end

    mmd -->|"embedded as fenced blocks"| arch
    arch --> github
    mmd --> ide
    mmd --> docscheck
    arch --> docscheck
    readme --> github
    lld --> github
    delta --> github
    matrix --> github
    obsdocs --> github
    obsdocs --> metricslint
    policy --> github
    pkgsite --> ide
```

| Document | Description |
|---|---|
| [README.md](README.md) | Mental model, usage, local development, operations |
| [`docs/lld/platform-sealing-lld.md`](docs/lld/platform-sealing-lld.md) | Low-level design (rev 1.12): requirements, formats, invariants, flows, open questions |
| [Appendix B of the LLD](docs/lld/platform-sealing-lld.md#appendix-b--implementation-delta-report) | Where the code departs from the LLD (code and tests win) |
| [`docs/test-matrix.md`](docs/test-matrix.md) | Each invariant and canonical test against the test that pins it |
| [`docs/observability/metric-registry.md`](docs/observability/metric-registry.md) | Generated metric inventory |
| [`docs/spikes/`](docs/spikes) | Spike findings, including SL-R-1 (observed EU DSS output) |
| [`test/e2e/README.md`](test/e2e/README.md) | How to run the end-to-end suite and `mkbt` |
| [VERSIONING.md](VERSIONING.md) · [CHANGELOG.md](CHANGELOG.md) · [SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md) | Release policy, history, vulnerability reporting, contribution guide |

Render a diagram locally in a Mermaid-aware IDE (VS Code + Mermaid Preview, IntelliJ + Mermaid plugin), or paste it into [mermaid.live](https://mermaid.live).
