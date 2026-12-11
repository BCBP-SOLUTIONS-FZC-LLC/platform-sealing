# platform-sealing: Architecture

The design is `docs/lld/platform-sealing-lld.md`. Where code and LLD differ, the difference is in `docs/lld-delta.md`; once code lands, code and tests win.

Diagrams below come from `docs/architecture/mermaid/*.mmd` and are embedded byte for byte; `make docs-check` fails on drift.

## Status of this version

| Area | State |
|---|---|
| Record seal (`seal.RecordSealer`), `seal.Verifier` (`Verify`, `VerifyAnchor`), `Canonical`, `trust` | Implemented |
| `pades.Verifier.VerifyPDF`: revision checker, CMS, long-term rules (§7.5.3, §8.6) | Implemented |
| `augment.Client` (§5.6a) | Implemented |
| `sealtest`: test CA, TSA, transit over TLS, OCSP/CRL, PDF, augmenter | Implemented |
| Metrics, spans, `sealing.InitMetrics` (§11) | Implemented. The `platform_sealing_*` metrics stay disabled until governance ratifies them (delta #35) |
| `transit` and `tsa` adapters and packages, `pdfsign` wrapper, `pades.PDFSealer` (`SealPDF`), `transit.NewArchiveKeySource`, `sealing.Probe`, `config.FromEnv` | Implemented |
| Byte-compat fixtures of the library's own output (§14.3 item 2) | Implemented (delta #54) |
| Golden fixtures from Tender's code (§14.3 item 1) | **Not yet:** extraction validation before Tender adopts the library (delta #50) |

## Package layout (LLD §3)

```
pkg/      seal  pades  augment  trust  sealerr  sealing  sealtest   (public API)
          transit  tsa  config                                      (to come)
internal/ core/{canonical,digest,verify}   pure logic, no network, no pkg/*
          adapter/{pdf,augment,metrics}    PDF reading and checking, HTTP, collectors
          obsregistry                       library-local metric entries
```

`go-arch-lint` (`.go-arch-lint.yml`) enforces who may import whom; `golangci` depguard forbids `prometheus`, `otel`, `log` and `slog`. Only `internal/adapter/{transit,tsa,augment}` open network connections; `internal/core` imports no network, no `x/crypto` and no `pkg/*`.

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

## Key flows (LLD §8)

### Record seal (§8.1)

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

## PDF verification in one paragraph

`pades.Verifier.VerifyPDF` reads exactly one signature, checks that the file is the signed revision followed by at most one DSS-only incremental update (the strict checker in `internal/adapter/pdf`, §7.5.3 rule 1, §7.5.4), verifies the CMS over the covered bytes, binds the signer certificate to the tenant's key, verifies the timestamp token over the signature value, and for a B-LT file checks both chains at the token's time against the evidence in the DSS (OCSP for the two leaves, CRL for intermediates). It makes no network call. The observed EU DSS output that the checker accepts is in `test/contract/testdata/eudss-augmented-*.pdf` (`docs/spikes/sl-r-1-eudss-output.md`).
