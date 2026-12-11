# platform-sealing — Low-Level Design

## Tender Management SaaS Platform — Shared Platform Libraries

| Field | Value |
|---|---|
| Document type | Low-Level Design (LLD) |
| Component | `platform-sealing` (shared Go library: sealing of records and PDFs with a per-tenant transit signing key, and RFC 3161 timestamping) |
| Go module | `github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing` (`go 1.27.0`, `toolchain go1.27.5`, forced by `pdfsign` v1.0.0; approved as the baseline on 2026-12-11, delta #49). `v0.x` until two adopters run it in production (§13.1) |
| Status | **Draft, rev 1.12 (2026-12-11). Implemented in code as `v0.1.0` (2026-12-12).** The library is built and its tests pass; the Tender golden fixtures are still to run before Tender adopts it (delta #50). The code and its tests win over this document where they differ, and Appendix B records each difference. It is an extraction of code the Tender Service already runs (Appendix A) |
| Origin | Tender LLD §7.4.1 and open items §16.16 (key service) and §16.17 (timestamp service, item B8). Tender asked Platform and IAM who should own signing and timestamping. IAM answered on 2026-12-10: a shared library, not an IAM service (§1.2) |
| Contract owners | Tender Service LLD §7.4.1, §16.16 and §16.17 define the first adopter's contract. The OpenBao transit mount, per-tenant keys, certificates and policies are Platform's (§2.2). This library implements those contracts and never redefines them. Where this LLD and the Tender LLD disagree on what the Tender Service needs, the Tender LLD wins and the gap is recorded in §16 |
| Governing standard | Enterprise Platform Observability Standard (`docs/observability/`, see [`metric-registry.md`](../observability/metric-registry.md)) |
| Sibling designs | `platform-gincommon` (registry, `metricslint`, identity rules), `platform-audit` (the closest model for a ports-and-adapters library with Tier 1 metrics), `platform-events`, `platform-pgcommon` |
| Companion documents | [`ARCHITECTURE.md`](../../ARCHITECTURE.md) (diagrams, invariants), [`README.md`](../../README.md) (integration guide), [`VERSIONING.md`](../../VERSIONING.md), [`CHANGELOG.md`](../../CHANGELOG.md).|
| Deployment stage | Library — **never deployed**. Consumed with `go get`. No service image |

### Revision history

| Rev | Date | Change |
|---|---|---|
| 1.12 | 2026-12-11 | **Implementation delta report merged as Appendix B** (entries #1 to #56, from the Go baseline of 1.27 to the production-readiness hardening); `docs/lld-delta.md` removed. Status changed from "Not implemented" to implemented in code, `v0.1.0` in development. No design decision changed in this revision |
| 1.11 | 2026-12-11 | §7.5.2 and §7.5.1 aligned with the built augmenter (`platform-pades-augmenter` `docs/delta/lld-delta-report.md`): the output is not byte-reproducible (second `/ID`, `/Certs` order); the augmenter's own output is validated by EU DSS as B-LT and passes `TestPDF_EUDSSOutput`; revoked and stale evidence are decided by the augmenter's own recorder; the augmenter's deployed size limit must not be below the library's (§7.5.4) |
| 1.10 | 2026-12-11 | Implementation delta #20–#31 and the SL-OQ-17 and SL-R-1 spikes folded in. **#25:** the library wraps `pdfsign`'s fluent API (`Format(PAdES_B_T)`, nonce checked); the byte-compat reference becomes the library's own output frozen at `v0.1.0` (Tender is in development, SL-P5). **SL-OQ-17 resolved** (spike plus SL-D-8). **#31:** OCSP freshness `producedAt ≥ T − 60 s`; CRLs for intermediates by validity window. **#28:** signed revisions with xref streams and object streams are supported; synthetic tender sample fixtures added. **SL-R-1 closed:** allowlist aligned with the observed EU DSS 6.5.1 output for classic and object-stream inputs; the second `/ID` element is replaced and the update follows the input's cross-reference form (§7.5.2). **#27:** DSS parsing in `internal/adapter/pdf`, rules in `internal/core/verify`; `digitorus/pdf` added. **#30:** §8.6.1 verification clarifications. **#20:** CMS signing-time check noted |
| 1.9 | 2026-12-11 | Implementer's blocking question answered: verification options carry the policy OIDs with the bundle. `seal.TSATrust{Bundle, PolicyOIDs}`; `VerifyOptions.TSABundles` renamed `VerifyOptions.TSA map[TSAProfile]TSATrust` in `pkg/seal` and `pkg/pades`; accepted policy OIDs are a list (old OIDs stay verifiable); `TSA_PREVIOUS_POLICY_OIDS` added. SL-INV-1a, §5.4, §5.5, §8.4, §8.6, §8.7, §12, §17.2, §20.4 aligned |
| 1.8 | 2026-12-11 | **SL-D-8 recorded** (§1.11): OpenBao over its own end-to-end HTTPS (servers outside the mesh, CA pinned by `OPENBAO_CA_FILE`); TSA through Istio mTLS with an `AuthorizationPolicy` (`TSA_MESH_MTLS`). §5.3, §5.5, §5.6, §6.2, §10.1, §12, §16 (SL-OQ-17), §17.2, §18.3 aligned |
| 1.7 | 2026-12-11 | Augmenter transport aligned with Istio (augmenter LLD rev 0.3): `AUGMENTER_URL` is plain `http://` to the in-mesh service and Istio provides mTLS; `augment.Config.MeshMTLS` must be set to allow it outside local environments (§5.6a, §10.1) |
| 1.6 | 2026-12-10 | EU DSS pinned to 6.5.1 (augmenter LLD rev 0.2). EU DSS defaults `includeVRIDictionary` to `false`: the augmenter sets it `true` to meet §7.5.2, and the SL-R-1 spike runs with the same settings (6.5.1, explicit PDFBox factory, VRI on) |
| 1.5 | 2026-12-10 | **Accepted risk SL-R-1 recorded** (§16.4): the exact objects stock EU DSS appends during B-LT augmentation are unverified; closed by an EU DSS spike in §19.1 step 3 before the §7.5.4 checker is implemented. §7.5.2, §7.5.4 and §19.1 reference it |
| 1.4 | 2026-12-10 | Confirmed: Sigstore TSA endpoint `POST /api/v1/timestamp` (and `GET /api/v1/timestamp/certchain`); OpenBao transit has no CSR endpoint, so certificates for transit-held keys are requested with a CSR built outside OpenBao and signed through transit `sign` (§10.5, SL-OQ-1, SL-OQ-2). `transit.Client.CryptoSigner` added for provisioning tools |
| 1.3 | 2026-12-10 | SL-OQ-21 and SL-OQ-22 recommendations agreed: Legal confirms the EU DSS licence from the pinned release; Platform owns `platform-pades-augmenter`, writes its LLD, and exposes the thin `POST /v1/extend` API. §1.10 and §16 updated |
| 1.2 | 2026-12-10 | **SL-D-7 recorded** (§1.10): the library creates B-T; an EU DSS augmentation service (`platform-pades-augmenter`) extends it to B-LT; the library verifies the output itself (§7.5.4). §7.5.1 and §7.5.2 become the augmenter's contract; `pkg/revocation` replaced by the `Augmenter` port and `pkg/augment`. SL-OQ-21 (EU DSS licence) and SL-OQ-22 (augmenter ownership, LLD and wire contract) added |
| 1.1 | 2026-12-10 | **SL-D-6 recorded** (§1.9): production PDF signatures are PAdES-B-LT; Legal accepted B-LT, so SL-OQ-6 is resolved. New §7.5 (revocation evidence acquisition, DSS and VRI embedding, LT verification rules); `RevocationSource` port and `pkg/revocation` adapter; `ErrRevocationUnavailable`; SL-INV-11 now allows exactly one DSS-only update; SL-INV-12 added; §8.2, §8.6, §9 to §14, §17 to §21 aligned. B-LTA deferred as SL-OQ-20. §19.2 rule for pre-B-LT dev evidence |
| 1.0 | 2026-12-10 | SL-OQ-6 set to High, blocking production release (Legal decision); SL-OQ-17 set to Medium, non-blocking, resolved in the implementation spike before first production integration. **Design review applied.** Security: `VerifyPDF` binds the signer to the tenant's transit key and a signing trust bundle (SL-OQ-3 resolved); PDF timestamp imprint re-checked; ByteRange and incremental-update rules; root and intermediate pools separated (`trust.Bundle`). Rotation: seals pin the latest version **that has a chain** (§7.2); sealing certificate validity checked; chain cache bounded by `NotAfter`. API: `pkg/sealing` (`InitMetrics`, `Probe`), constructors return errors, `Anchor` type and `VerifyAnchor`, per-package options, `Seal` JSON form, RFC 8785 integer rule, `VerifyError`, mark geometry fixed. TSA checks: policy OID, critical EKU, `ESSCertIDv2`, `genTime` skew. §16 answered: SL-OQ-1/3/4/7/9/11/12/13 resolved, SL-OQ-14/15 deferred with triggers, SL-OQ-16 to SL-OQ-19 added. §19.1 order fixed; v1 criterion changed (§13.1) |
| 0.9 | 2026-12-10 | §7 review: SL-D-5 locks ECDSA P-256 + SHA-256 (SL-OQ-4 resolved); KV chain rules; nonce rule; mark-placement invariant SL-INV-7 |
| 0.8 | 2026-12-10 | SL-INV-1a reworded to what the v0 API can express; SL-D-4 notes that `Version` implies the algorithm in v0 |
| 0.7 | 2026-12-10 | §5 review: `PublicKeySource` for the verifier, `seal.CurrentVersion`, `Anchor` 32-byte check, `Clock` option, `Seal.Version`, typed `TSAProfile` |
| 0.6 | 2026-12-10 | §4 review: `TSAProfile` added to `Seal` and `PDFSealed` (always `platform` in v0); `SealedAt` and `Hash` wording; key-naming and trust-bundle boundary notes |
| 0.5 | 2026-12-10 | **SL-D-4 recorded** (§1.7): SHA-256 is the initial and mandatory hash algorithm; others only through versioned configuration. SL-OQ-15 added |
| 0.4 | 2026-12-10 | **SL-D-3 recorded** (§1.6): logs, metrics and traces only through `platform-gincommon`; database only through `platform-pgcommon`; events, outbox and inbox only through `platform-events`. §2.3, §3.1 to §3.3, §10.3, §11 and SL-P6 updated |
| 0.3 | 2026-12-10 | **SL-D-2 recorded** (§1.5): encryption is the separate `platform-encryption` library. §2.2, §2.4 and SL-OQ-9 updated |
| 0.2 | 2026-12-10 | **Timestamp authority decision SL-D-1 recorded** (§1.4): Sigstore timestamp-authority on EKS, key in OpenBao Transit. §4.4, §7.3, §12 and §16 (SL-OQ-1) aligned |
| 0.1 | 2026-12-10 | **First draft.** Scope, boundaries, package layout, public API, flows, security, observability, configuration, tests, adoption by the Tender Service, and an open-question register. Written from the Tender Service code and LLD, not from running code |

> **Scope note.** Until the library exists this document is a specification, not a description. Once code lands, the code and its tests win over this document, as in `platform-gincommon`. Statements marked **(from Tender)** describe behaviour verified in the Tender Service source on 2026-12-10. Statements marked **(proposed)** are new design that no code yet implements. Items that need an answer from Platform or another team are in §16.

### Table of Contents

1. [Document Overview](#1-document-overview)
2. [Library Responsibilities and Boundaries](#2-library-responsibilities-and-boundaries)
3. [Architecture and Package Layout](#3-architecture-and-package-layout)
4. [Domain Model and Contracts](#4-domain-model-and-contracts)
5. [Public Go API](#5-public-go-api)
6. [Process State and Initialisation](#6-process-state-and-initialisation)
7. [Wire Contracts (OpenBao transit, KV, RFC 3161, PAdES)](#7-wire-contracts-openbao-transit-kv-rfc-3161-pades)
8. [Key Flows](#8-key-flows)
9. [Concurrency, Consistency, and Failure Handling](#9-concurrency-consistency-and-failure-handling)
10. [Security](#10-security)
11. [Observability](#11-observability)
12. [Configuration](#12-configuration)
13. [Versioning, Release and CI](#13-versioning-release-and-ci)
14. [Testing Strategy](#14-testing-strategy)
15. [Privacy and Data Handling](#15-privacy-and-data-handling)
16. [Open Questions and Sign-off Register](#16-open-questions-and-sign-off-register)
17. [Appendix — Error Taxonomy](#17-appendix--error-taxonomy)
18. [Integration Details per Adopter](#18-integration-details-per-adopter)
19. [Adoption and Migration Strategy](#19-adoption-and-migration-strategy)
20. [Operational Considerations](#20-operational-considerations)
21. [Performance Considerations](#21-performance-considerations)
- [Appendix A — Extraction map from the Tender Service](#appendix-a--extraction-map-from-the-tender-service)
- [Appendix B — Implementation delta report](#appendix-b--implementation-delta-report)

---

## 1. Document Overview

This document is the low-level design for **`platform-sealing`**, the shared Go library that lets a service **seal** evidence: sign it with a tenant's key that never leaves the platform secret manager, and prove when it was signed with a trusted timestamp. It owns four things:

1. **Canonical record sealing.** Serialise a value as RFC 8785 canonical JSON, take its SHA-256, sign the digest with the tenant's sealing key in OpenBao transit, timestamp the signature, and return a `Seal` the caller stores.
2. **PAdES PDF sealing.** Sign a PDF as a PAdES-B-T approval signature through `digitorus/pdfsign` and have it extended to **PAdES-B-LT** by the EU DSS augmentation service, which adds a DSS of certificates and revocation evidence (SL-D-6, SL-D-7, §7.5), using the same key service, embed the key's certificate chain (checked against the signing trust bundle), attach a visible mark and signed attributes, and refuse the result unless its timestamp covers the signature and chains to the timestamp trust bundle.
3. **RFC 3161 timestamping.** A client that builds the request, posts it, and refuses any reply that is not granted, does not match the request, or does not chain to the timestamp trust bundle. It serves both signature timestamps and standalone anchors over a digest.
4. **Verification.** Check a `Seal`, a sealed PDF or an `Anchor` against the recorded key version's public key and the trust bundles. Verification needs no network when the `PublicKeySource` is an offline one (an archived public key or certificate, §8.4); with the transit adapter it reads the public key from OpenBao.

It refines the Tender Service's requirements (LLD §7.4.1, §16.16, §16.17) into an implementable spec: exact public signatures, validation rules, algorithms, error behaviour, flows, invariants and test obligations.

**Why a library.** Several services need sealed evidence, and IAM has no service whose charter covers it (§1.2). A library keeps the private key in OpenBao, adds no network hop and no new service that would hold tender documents, and gives every adopter the same checks. The one exception is B-LT augmentation, which SL-D-7 (§1.10) deliberately places in a separate service.

**What it is not.** It is not a service, holds no key material, stores nothing, emits no events and has no tenant, tender or approver concepts. The caller decides which tenant, which bytes and what to do with the result.

### 1.1 Relationship to source documents

| Source | What it specifies | Where this LLD refines it |
|---|---|---|
| Tender LLD §7.4.1 | Signing responsibilities: the caller builds the bytes, only a digest goes to the key service, the private key never leaves it, the timestamp is over the SHA-256 of the signature, a failure writes nothing | §2, §8, §9 |
| Tender LLD §16.16 | OpenBao transit calls (`sign`, `keys`), key naming from templates, timeouts and retry, role limits | §7.1, §12 |
| Tender LLD §16.17 | The timestamp call and the three refusal rules (status granted, imprint and nonce match, chain to the bundle) | §7.3, §8.3 |
| Tender LLD §7.4.13 step 13 | The PAdES document for a deliverable: visible mark, signed attributes | §7.4, §8.2 |
| Tender LLD §3.9 | Tenant checkpoint anchor: an RFC 3161 token whose imprint is a digest itself | §5.6 (`Anchor`) |
| Observability Standard | Tier 1 `platform_*` naming, identity labels, registry governance | §11 |

### 1.2 Origin and decision

The Tender Service asked Platform and IAM whether in-service PDF signing is acceptable, which RFC 3161 service to use, and whether either capability should be owned elsewhere. IAM's review of its own services found no fit:

| Candidate | Finding |
|---|---|
| User Profile | Stores each approver's signature image (presign, confirm, hash verification, erasure). It performs no cryptographic signing |
| Token Service | Uses OpenBao **KV v2** for the per-tenant automation principal's keypairs. It has no transit usage, and its charter is non-human credential lifecycle |
| Audit Log | Uses S3 Object Lock and SSE-KMS for its archive. It consumes events and does not sign. Anchoring hash-chain heads could be a later, post-MVP addition there |

The decision, recorded in the Tender doc on 2026-12-10: signing and timestamping are a **shared library**. The Tender Service keeps calling OpenBao transit and the timestamp service through it. No IAM service owns either capability.

### 1.3 Design principles

| ID | Principle |
|---|---|
| SL-P1 | **No key material in the library.** Signing is a call to the key service with a digest. The library never sees, caches or logs a private key |
| SL-P2 | **Domain-neutral.** No tender, deliverable, approver or tenant-policy types. Tenant identity is an opaque id used to name a key |
| SL-P3 | **Fail closed, write nothing.** A seal either returns complete, verified output or an error. There is no partial seal |
| SL-P4 | **Ports and adapters.** `Signer`, `Stamper` and `ChainSource` are interfaces. OpenBao and the HTTP timestamp client are default adapters. Adopters and tests can substitute them |
| SL-P5 | **Output compatibility.** Sealed bytes must verify the same way across library versions. The byte-compat reference is the library's own output frozen at `v0.1.0`, not Tender's legacy output: the Tender Service is still in development, has no production evidence, and its legacy `pdfsign` path is deprecated (§19.3) |
| SL-P6 | **No persistence, no events.** The caller stores the result and emits its own events through its own `platform-events` outbox (SL-D-3) |

### 1.4 Decision SL-D-1: RFC 3161 Timestamp Authority

**Decision.** Platform operates a centrally managed RFC 3161 Time Stamp Authority (TSA) using Sigstore `timestamp-authority` (`timestamp-server`) on AWS EKS. Its signing key is protected by OpenBao Transit and is never exported. It issues RFC 3161 / RFC 5816-compliant tokens for all platform sealing operations. Per-environment TSA endpoints and the trust bundle (Root CA and Intermediate CA certificates) are Platform-managed configuration.

**Rationale.**

- Private signing keys stay in OpenBao and are never exported (SL-P1).
- One shared timestamping capability for every adopter, with no external commercial dependency.
- Meets the RFC 3161 needs of canonical record sealing, PAdES-B-LT sealing and offline verification.
- Stateless and horizontally scalable on EKS, run like the rest of Platform's Kubernetes and OpenBao estate.
- Verification stays offline through the distributed trust bundle.

**Requirements.**

- The TSA signing certificate carries the `id-kp-timeStamping` extended key usage.
- The TSA includes its signing certificate chain in the response when the request sets `certReq=true`. The TSA owns this behaviour; the library always sets `certReq=true`.
- The TSA certificate's extended key usage extension is **critical** and holds only `id-kp-timeStamping` (RFC 3161 §2.3). The TSA issues tokens under one fixed Platform policy OID per environment.
- `platform-sealing` validates: status is granted; message imprint (and nonce) match the request; the TSA certificate chains through the bundle's intermediates to a bundle root; the TSA certificate has the critical timestamping EKU; the policy OID matches configuration; the `ESSCertIDv2` signing-certificate attribute (RFC 5816) matches the signer; `genTime` is within the allowed clock skew (§7.3).
- TSA URLs, the policy OID and trust bundles are configuration (§12), never hard-coded.

**Trust model.**

```text
Platform Root CA
└── TSA Intermediate CA
    └── RFC 3161 TSA certificate
         ↔ corresponding private key in OpenBao Transit

Sigstore timestamp-authority
└── signs timestamp tokens through OpenBao Transit (key never exported)
```

The first tree is the certificate hierarchy. The Transit key is not part of it: it holds the private key matching the TSA certificate's public key. The second tree is the runtime path.

**Ownership.**

| Component | Owner |
|---|---|
| Sigstore TSA deployment | Platform |
| EKS runtime | Platform |
| OpenBao Transit key | Platform Security |
| TSA certificate issuance and rotation | Platform Security |
| Trust bundle distribution | Platform |
| TSA availability, monitoring and incident response | Platform |
| Timestamp verification in consuming services | `platform-sealing` |

**Consequences.** No commercial TSA subscription. Verification does not depend on external services. Consumers trust timestamps through the platform trust bundle, not public trust anchors. External parties can verify timestamps only if they trust the platform Root CA or are given the platform trust bundle; this is the main trade-off against a public TSA such as DigiCert or GlobalSign. If regulation or customers later require publicly trusted or eIDAS-qualified timestamps, the TSA endpoint can be swapped for a compliant provider without changing the `platform-sealing` public API.

**Scope for v0: platform trust for every plan.** All tenants and plans use the platform TSA and the platform trust bundle. There is one TSA configuration per process and no per-tenant or per-plan selection. `Seal` and `PDFSealed` already carry a `TSAProfile` field, always `"platform"` in v0, so the later extension needs no domain-model change. Publicly trusted timestamps for specific plans (for example an enterprise plan) are a future extension: named TSA profiles, each with its own URL, roots, timeout and credentials, chosen by the adopter per call and recorded in `TSAProfile` so verification uses the matching bundle. Public-TSA credentials, egress and eIDAS qualification are not designed here (SL-OQ-14). v0 types must not block the extension: `Stamper` stays an interface (SL-P4) and no code may assume a single global TSA.

### 1.5 Decision SL-D-2: Separation of Sealing and Encryption

Cryptographic sealing and encryption are separate platform capabilities. `platform-sealing` owns signing, timestamping and verification. `platform-encryption` owns envelope encryption, decryption, data-key generation and cryptographic erasure workflows. The two libraries use different keys, permissions, operational controls and failure semantics, and remain independently deployable and versioned. Neither depends on the other (§3.2).

### 1.6 Decision SL-D-3: Platform libraries are the only route for observability, database and events

| Concern | Only route | Effect on `platform-sealing` |
|---|---|---|
| Logs, metrics, traces | `platform-gincommon` | The library imports `platform-gincommon` for its logger, metric registration (`MetricsRegisterer`, `NewCounterVec`, `NewGaugeVec`, `NewHistogramVec`, `MetricsConstLabels`) and tracer (`NewTracer`, `RecordSpanError`). It imports no Prometheus, OpenTelemetry or logging package directly (§3.1, §3.2) |
| Database connection, configuration, operations | `platform-pgcommon` | The library has no database (SL-P6) and does not import `platform-pgcommon`. Any future persistence goes through it and is a new decision |
| Events, outbox, deduplication of processed messages | `platform-events` | The library emits no events and has no outbox or inbox (SL-P6). Adopters emit seal events through the `platform-events` outbox and deduplicate consumption through its inbox |

The rule is enforced by import rules (§3.2).

### 1.7 Decision SL-D-4: Hash algorithm

The initial platform hash algorithm is **SHA-256**. Future algorithms may be added through versioned configuration, but all compliant implementations must support SHA-256 for interoperability.

**Effect in v0.** `Seal.Version` 1 implies SHA-256. SHA-256 is the only algorithm: record digests (§4.1), the digest sent to transit (`hash_algorithm: sha2-256`, `prehashed: true`), the RFC 3161 message imprint (§7.3) and the PAdES digest (§7.4). No algorithm is configurable and there is no algorithm field on `Seal` or `PDFSeal`.

**Rules for any later algorithm.**

- It is selected by a versioned configuration entry, never by a code default or by the caller's input alone.
- SHA-256 stays supported by every implementation, so a seal made under SHA-256 remains verifiable by any adopter on any later version.
- A new algorithm must be recorded on the seal (an algorithm identifier next to `Hash` and `KeyVersion`), and `Verify` must read it from the seal and refuse an unknown identifier with `ErrInvalidInput`, not fall back silently.
- The timestamp authority and the transit key must support it before it is enabled (§1.4).

The seal format change and the configuration schema are SL-OQ-15, which also decides whether `Version` alone is enough once several algorithms coexist or an explicit algorithm identifier is needed next to it.

### 1.8 Decision SL-D-5: Sealing key type

Sealing keys are **ECDSA P-256** transit keys, signing SHA-256 digests, with ASN.1 DER signatures. Together with SL-D-4 this locks v0 to ECDSA P-256 + SHA-256. The record sealer, the verifier, the PAdES signer, the test fixtures and the golden records all assume it. Another key type (for example RSA, which needs an explicit transit `signature_algorithm`) is a new decision and a seal format change (`Seal.Version`, §4.1), not a configuration change. Platform creates tenant keys of this type at onboarding (§2.2).

### 1.9 Decision SL-D-6: Production PDF signatures are PAdES-B-LT

**Decision.** Production PDF signatures shall be **PAdES-B-LT**. Legal accepted B-LT on 2026-12-10, which closes SL-OQ-6.

**What it means.** Every PDF that `SealPDF` returns is a B-T signature (signature plus signature timestamp, unchanged from Tender) **extended to B-LT** by one incremental update that adds a Document Security Store (DSS). The augmentation service of SL-D-7 (§1.10) writes that update; the library verifies it. The DSS holds every certificate and the revocation evidence (OCSP responses and CRLs) a verifier needs for both the signer chain and the TSA chain, as of the signature time. A B-LT PDF stays verifiable offline after its certificates expire, without reaching any Platform service (§7.5).

**Scope.**

- Applies to PDF signatures only. Record seals (`Seal`) and anchors keep the token-plus-bundle model of §8.4 and §8.7; long-term evidence for them is SL-OQ-20.
- Applies in every environment, so dev and staging exercise the same path. Unit tests use the `pkg/sealtest` fake augmenter; integration tests run the real EU DSS augmenter container (§5.8, §14.2). There is no B-T-only sealing mode.
- Archive timestamps (**B-LTA**) are not part of this decision. They protect against TSA certificate expiry and algorithm weakening over very long periods and are deferred to SL-OQ-20.

**Requirements on Platform (PKI).**

- The sealing leaf and the TSA leaf carry an Authority Information Access extension with an OCSP URL. The Sealing Intermediate and TSA Intermediate certificates carry a CRL Distribution Point naming the Platform Root's CRL.
- OpenBao PKI runs an OCSP responder for the Sealing Intermediate and TSA Intermediate mounts, and publishes the Root CRL with a `nextUpdate` of at least 24 hours, rebuilt before it lapses.
- OCSP responses are signed by the issuing CA or by a delegated responder certificate issued by it, with `id-kp-OCSPSigning` and `id-pkix-ocsp-nocheck`, and are never signed with SHA-1.
- OCSP and CRL endpoints are a production dependency with the same availability target as the TSA. If they are down, no PDF can be sealed (§20.3).

**Compatibility.** The signed revision (the bytes the signature covers, plus `/Contents`) is unchanged by augmentation and stays byte-compatible with the library's own frozen B-T output (SL-P5, SL-INV-7). The DSS revision is appended after it and is excluded from the byte-compat comparison (§14.3).

### 1.10 Decision SL-D-7: B-LT augmentation by an EU DSS service

**Decision.** `platform-sealing` creates PAdES-B-T signatures. A dedicated **DSS augmentation component** based on the EU Digital Signature Services (DSS) library upgrades the document to PAdES-B-LT by embedding OCSP and CRL validation material in DSS and VRI structures before the PDF is returned to the caller. The library then verifies the augmented PDF itself before returning it (§7.5.4).

**Rationale.**

- EU DSS is the reference open-source implementation of the ETSI signature profiles (ETSI EN 319 142 for PAdES). It already does revocation retrieval, DSS and VRI creation, and B-LT and B-LTA extension. Writing and maintaining that in Go is the riskiest part of SL-D-6.
- It supports B-LTA, so SL-OQ-20 can later be met by configuration instead of new code.
- No commercial licence cost. **Legal confirms the licence from the pinned release (SL-OQ-21, agreed):** the proposal records Apache-2.0, but the `esig/dss` project has been distributed under LGPL-2.1. Either allows commercial use. LGPL-2.1 obligations are met by running the library unmodified inside a separate service, and both the service image and the third-party notices must say so.

**Component.**

| Item | Value |
|---|---|
| Name | `platform-pades-augmenter` (agreed, SL-OQ-22) |
| Owner | Platform (agreed, SL-OQ-22). Platform writes the augmenter's own LLD |
| Runtime | A stateless Java service on AWS EKS, in the same cluster as its callers, built on the EU DSS library at a pinned release |
| Interface | A thin Platform API in front of EU DSS (agreed, SL-OQ-22): `POST /v1/extend`, `Content-Type: application/pdf` in and out (B-T in, B-LT out), over Istio mTLS (sidecar to sidecar; the application uses plain HTTP to its sidecar, augmenter LLD §4.1, §10.4). Errors are a structured JSON body with `code` `revoked`, `evidence_unavailable` or `bad_input` (and the chain, `signer` or `tsa`, for `revoked`). The augmenter also answers `unavailable` (overload, shutdown, internal fault; 503 or 500), which the library treats like any unrecognised 5xx: retried once, then `augmenter_unavailable`. The library never depends on EU DSS's own REST shapes |
| Evidence policy | Configured to meet §7.5.1 and §7.5.2: OCSP for both leaves produced no earlier than 60 s before the signature time (§7.5.1 rule 1), the Root CRL for the intermediates, a VRI per signature, PKI URLs only under Platform's prefixes |
| Trust | The service's trusted list holds the Platform Root only (the same roots as the signing and timestamp bundles) |
| Data handling | Receives whole PDFs, which are tender documents. No persistence, no request or response bodies in logs, traces or metrics, in-memory only for one call, size limit equal to `WithMaxPDFSize`. Reachable only from adopter namespaces (network policy) |

**What changes in the library.** It does not fetch OCSP or CRLs and does not write DSS. `SealPDF` sends the verified B-T PDF to the augmenter through the `pades.Augmenter` port (§5.5, default adapter `pkg/augment`) and accepts the result only after its own checks (§7.5.4). `VerifyPDF` stays in Go and offline: reading and checking a DSS is far smaller than producing one (§7.5.3).

**Consequences.**

- This is a **deliberate exception to §1 "Why a library"**: the platform now has one service that holds tender documents, briefly and in memory. The controls above and the §10 threat rows are the price of that exception.
- A new production dependency: if the augmenter is down, no PDF can be sealed (§20.3). Its availability target must match the TSA's.
- The library does not trust the augmenter. A faulty or compromised augmenter cannot forge a signature (it holds no key) and cannot change the signed revision without detection (§7.5.4); at worst it can refuse service or return invalid evidence, which the library rejects.
- Running Java adds operational cost (JVM sizing, patching, CVE scanning) for Platform.

### 1.11 Decision SL-D-8: Transport security to OpenBao and the TSA

**Decision.** The library reaches **OpenBao over its own HTTPS, end to end**, and reaches the **TSA (and the augmenter) through Istio mTLS**. Recorded 2026-12-11, before either OpenBao or the TSA is deployed.

| Dependency | Transport | Caller authorization | Library setting |
|---|---|---|---|
| OpenBao (transit, KV, Kubernetes auth) | Native TLS terminated **by OpenBao itself**. OpenBao server pods are **excluded from Istio sidecar injection**. A meshed client's sidecar passes the TLS connection through untouched | OpenBao Kubernetes-auth roles and policies (§10.1), plus a NetworkPolicy limiting ingress to adopter and Platform namespaces | `transit.Config.Addr` is `https://` outside local environments; `transit.Config.CAFile` (`OPENBAO_CA_FILE`) pins OpenBao's server CA |
| Sigstore TSA | Istio mTLS, STRICT, sidecar to sidecar. The library sends plain HTTP to its own sidecar | Istio `AuthorizationPolicy` on the TSA allowing only adopter ServiceAccount principals to `POST /api/v1/timestamp` | `tsa.Config.MeshMTLS` and `pades.Config.TSAMeshMTLS` (`TSA_MESH_MTLS`); `TSA_URL` is `http://…/api/v1/timestamp` |
| Augmenter | As above (SL-D-7, augmenter LLD §10.4) | As above | `augment.Config.MeshMTLS` (`AUGMENTER_MESH_MTLS`) |

**Rationale.**

- **OpenBao traffic carries secrets.** The Kubernetes-auth login carries the pod's ServiceAccount token, every call carries an OpenBao client token, and the signing calls cover every tenant key. With TLS terminated by OpenBao, only the client and OpenBao see them. Under Istio, each sidecar would see them in plaintext, so a compromised proxy or node could read them. OpenBao is the platform's root of trust, so no extra component is added to its path.
- **OpenBao's own clustering** (HA request forwarding, Raft, unseal) uses its own TLS and is a known source of trouble behind sidecars.
- **The TSA's transport protects little; its access does.** A request carries only a digest, and the library checks every reply (signature chain, nonce, imprint, policy, §7.3), so a tampered reply fails whatever the transport. What the TSA lacks is caller authorization: Sigstore's TSA has none of its own, so without the mesh anything that can reach it gets platform-signed timestamps. Istio's `AuthorizationPolicy` adds that, and the augmenter needs no TSA access.
- **Speed is not a factor.** Two sidecar hops add a few milliseconds; a TLS handshake per connection is amortised by keep-alive. Both are noise against the 1 s transit and 2 s TSA budgets.
- **Side effect for SL-OQ-17.** With the TSA in the mesh, `pdfsign`'s own timestamp request also gets mTLS and authorization from the sidecar, whatever HTTP client `pdfsign` uses. The egress-mTLS concern in SL-OQ-17 no longer applies; its deadline, retry and nonce questions still do.

**Requirements on Platform.**

- OpenBao's server certificate comes from a CA **outside** OpenBao (for example cert-manager with a private issuer), so OpenBao never depends on itself to start. That CA is distributed to adopters as `OPENBAO_CA_FILE`.
- OpenBao server pods carry `sidecar.istio.io/inject: "false"`.
- The TSA runs with Istio injection, `PeerAuthentication` STRICT, and an `AuthorizationPolicy` listing the adopter principals per environment.

---

## 2. Library Responsibilities and Boundaries

### 2.1 In scope

| Concern | Mechanism |
|---|---|
| Canonical serialisation | RFC 8785 JSON through `gowebpki/jcs` (from Tender: `sealing.Canonical`) |
| Digest signing | OpenBao transit `sign` with `prehashed: true`, `hash_algorithm: sha2-256`, optional pinned key version |
| Key version and public key reads | OpenBao transit `keys/<sealing key>` |
| Certificate chain read | OpenBao KV v2 path per tenant, one PEM chain per key version; validity checked at seal time; cached until the leaf's `NotAfter` |
| Sealable version | The highest key version ≤ transit `latest_version` that has a chain in KV (§7.2) |
| OpenBao authentication | Kubernetes auth with the pod ServiceAccount token, renewed before expiry; static token file for local dev |
| RFC 3161 client | Request with nonce and `certReq`, reply validation, trust-bundle chain check |
| PAdES sealing | `digitorus/pdfsign`: `PAdES_B_T`, SHA-256, approval signature, visible appearance, signed attributes in the signature dictionary; then a DSS incremental update to B-LT (SL-D-6) |
| B-LT augmentation | Call the augmentation service (`Augmenter` port, `pkg/augment`) and accept its output only after the §7.5.4 checks (SL-D-7) |
| Verification | `Verify` for a `Seal`, `VerifyAnchor` for an `Anchor`, `pades.Verifier.VerifyPDF` for a sealed PDF |
| Trust bundle loading | `trust.Bundle`: roots and intermediates in separate pools, from files or bytes. Two bundles: **timestamp** (TSA chain) and **signing** (sealing certificate chain) (§4.4) |
| Metrics | Tier 1 `platform_*` collectors, identity labels injected centrally (§11) |
| Test kit | `pkg/sealtest`: fake transit server, fake KV, fake timestamp authority, test CA (§14.6) |

### 2.2 Out of scope (owned elsewhere)

| Concern | Owner |
|---|---|
| Operating OpenBao; the transit mount; creating each tenant's sealing key at onboarding; key rotation and key-store backup; policies; Kubernetes auth roles | **Platform** (Tender deployment notes, Transit engine; open item B7) |
| Issuing each sealing key's signing certificate and chain, and writing it to the KV path | **Platform** (open question SL-OQ-2) |
| Operating the RFC 3161 timestamp service (Sigstore timestamp-authority on EKS, key in OpenBao Transit, per SL-D-1 §1.4), its address per environment, the trust bundle, and egress | **Platform** (deployment, bundle); **Platform Security** (key, certificate issuance and rotation). Open item B8, SL-OQ-1 |
| What bytes to seal, which tenant, which key version to verify against, and where to store the `Seal` | The adopting service |
| Erasure-key encryption, decryption and data-key wrapping (transit `encrypt`, `decrypt`, `datakey`) | `platform-encryption` (SL-D-2, §1.5). These never sign (Tender LLD §7.4.1 step 7). **Not in this library** (§2.4) |
| Key destruction at tenant departure | The adopting service's departure job. Before destruction, each version's public key and certificate must be archived so existing evidence stays verifiable (SL-OQ-16) |
| Audit records of seals | Audit Log, through the adopter and `platform-audit` |
| Signature image storage and delivery | User Profile Service |
| Archive timestamps (PAdES-B-LTA) and long-term evidence for record seals and anchors | Not in v0 (SL-OQ-20). B-LT is in scope (SL-D-6) |
| Operating the OCSP responders and publishing CRLs | **Platform** (SL-D-6 requirements, §1.9) |
| Fetching OCSP and CRLs and writing the DSS and VRI; operating the EU DSS augmentation service | **Platform** (SL-D-7, §1.10; SL-OQ-22) |
| Authorization of who may seal | The adopting service |

### 2.3 Ownership split with sibling libraries

| Shared concern | platform-sealing | platform-gincommon | platform-audit | platform-events |
|---|---|---|---|---|
| Metric identity (`domain`, `service`, `environment`) | Same precedence and value rule, injected centrally | Same | Same | Same |
| Registry | Library-local Tier 1 entries, ratified through governance (§11.3) | Central copy | Library-local | Library-local |
| Tracing | Creates client spans per call through `gincommon.NewTracer` (SL-D-3) | Installs the provider | Uses it | Uses it |
| HTTP server middleware | None. It is a client library | Owns it | None | None |

### 2.4 Why transit encryption is excluded

The Tender Service's encryption calls (`encrypt`, `decrypt`, `datakey`) use a **different key** (the tenant's erasure key, a derived key bound to tenant, table and row), a different role and a different failure code (`ENCRYPTION_UNAVAILABLE`). Putting both in one library would blur the rule that **a call that encrypts never signs** and would force every sealing adopter to take an encryption surface it does not use. Encryption is therefore provided by the separate `platform-encryption` library, and `platform-sealing` stays responsible only for signing, timestamping and verification (SL-D-2, §1.5).

---

## 3. Architecture and Package Layout

```
platform-sealing/
├── cmd/
│   └── sealverify/               # (v0.2, SL-OQ-8) offline verifier for a Seal JSON or a sealed PDF
├── docs/
│   ├── lld/platform-sealing-lld.md
│   ├── architecture/mermaid/*.mmd
│   └── observability/{README.md, metric-registry.md, runbooks.md}
├── internal/
│   ├── core/
│   │   ├── canonical/            # RFC 8785 serialisation
│   │   ├── digest/               # SHA-256 helpers, constant-time compare
│   │   └── verify/               # signature + token verification logic
│   ├── adapter/
│   │   ├── transit/              # OpenBao transit sign/keys + KV chain + auth
│   │   ├── tsa/                  # RFC 3161 HTTP client
│   │   ├── augment/              # HTTP client for the augmentation service
│   │   ├── pdf/                  # digitorus/pdfsign wrapper, revision checker, DSS reader
│   │   └── metrics/              # collectors, registration
│   └── obsregistry/              # library-local registry entries
├── pkg/
│   ├── sealing/                  # InitMetrics, Probe, RegistrationWarning (process-level helpers)
│   ├── seal/                     # RecordSealer, Seal, Anchor, Verifier, Canonical
│   ├── pades/                    # PDFSealer, PDFSeal, Verifier (VerifyPDF)
│   ├── transit/                  # Signer + ChainSource default adapter, Config
│   ├── tsa/                      # Stamper default adapter, Config
│   ├── augment/                  # pades.Augmenter default adapter, Config
│   ├── trust/                    # Bundle, LoadBundle, ParseBundle
│   ├── sealerr/                  # error kinds, VerifyError (§17)
│   ├── config/                   # FromEnv (optional)
│   └── sealtest/                 # fakes and test CA (importable by adopters)
├── test/{unit,integration,contract}/
├── tools/                        # lint, arch-lint (separate module, as platform-audit)
├── Makefile  go.mod  README.md  ARCHITECTURE.md  VERSIONING.md  CHANGELOG.md  CONTRIBUTING.md  SECURITY.md
```

### 3.1 Library dependencies (direct, proposed)

| Dependency | Use | Licence | Source of the pin |
|---|---|---|---|
| `github.com/digitorus/pdfsign` | PAdES signing through its **fluent API** (`pdfsign.Open`, `doc.Sign(...).Format(pdfsign.PAdES_B_T).Timestamp(url)`); the deprecated legacy `sign.SignData` API is not used (delta #25) | BSD-2-Clause | `v1.0.0` |
| `github.com/digitorus/pdf` | PDF reader for the revision checker and DSS reader in `internal/adapter/pdf` (already a transitive dependency of `pdfsign`; direct since delta #27) | BSD-3-Clause (fork of `rsc.io/pdf`; confirm from its LICENSE) | `v0.3.0` |
| `github.com/digitorus/pkcs7` | CMS parse and chain verification | MIT | Tender `go.mod` |
| `github.com/digitorus/timestamp` | RFC 3161 request, response and token parse | BSD-2-Clause | Tender `go.mod` |
| `github.com/gowebpki/jcs` | RFC 8785 canonicalisation | Apache-2.0 | Tender `go.mod`: `v1.0.2` |
| `github.com/google/uuid` | Tenant id type in signatures | BSD-3-Clause | Platform standard |
| `golang.org/x/sync` | `singleflight` around OpenBao login and chain reads (SL-OQ-11) | BSD-3-Clause | Latest release |
| `golang.org/x/crypto` (`ocsp`) | OCSP response parsing for LT verification (§7.5.3) | BSD-3-Clause | Latest release |
| `github.com/BCBP-SOLUTIONS-FZC-LLC/platform-gincommon/v2` | Logger, metric registration and const labels, tracer (SL-D-3). Brings Prometheus and OpenTelemetry in transitively | Internal | Platform release |

The library depends on `platform-gincommon` for observability only (SL-D-3), not on its HTTP server parts. It does **not** depend on `platform-pgcommon` or `platform-events` (no database, no outbox), and not on the OpenBao SDK: it speaks the small HTTP surface of §7 directly, as the Tender adapter does, so a Vault-API-compatible server of any flavour works. The pins of the four `digitorus` and `jcs` modules are copied from the Tender Service today, and Tender's `digitorus/pkcs7` and `digitorus/timestamp` pins are pseudo-versions; the pinning policy is SL-OQ-10. All eight Go third-party dependencies (every row except `platform-gincommon`) are open source under permissive licences (BSD, MIT, Apache-2.0; checked on GitHub 2026-12-10; Prometheus and OpenTelemetry arrive through `platform-gincommon`, both Apache-2.0): commercial use is allowed, there is no copyleft obligation, and their licence notices must be kept in the adopter's third-party notices file. The EU DSS library is not a Go dependency: it runs inside the augmentation service, whose licence obligations are SL-OQ-21.

### 3.2 Dependency rules

| Rule | Enforced by |
|---|---|
| `pkg/*` may import `internal/core` and `internal/adapter`; `internal/core` imports no adapter and no `pkg/*` | `go-arch-lint` |
| `internal/core` imports only the standard library, `jcs`, and the `digitorus` parse packages it needs for verification. It does **not** import `x/crypto`: OCSP and CRL parsing happens in `internal/adapter/pdf` (the DSS reader), which hands core-defined structs to `internal/core/verify`, where every §7.5.3 rule (freshness, revocation time and reason, algorithms) is decided (delta #27) | `go-arch-lint` |
| Only `internal/adapter/transit`, `internal/adapter/tsa` and `internal/adapter/augment` open network connections | `go-arch-lint` + review |
| Only `internal/adapter/pdf` imports `digitorus/pdfsign`, `digitorus/pdf` and `golang.org/x/crypto/ocsp` | `go-arch-lint` |
| No package imports a service's domain types | Module boundary |
| Logs, metrics and traces go only through `platform-gincommon`: no direct import of `prometheus/*`, `go.opentelemetry.io/*`, `log/slog`, `log` or any logging module | `go-arch-lint` (deny list) |
| No database driver or `database/sql`; only `platform-pgcommon` may be used for a database, and v0 uses none | `go-arch-lint` (deny list) |
| No outbox, inbox, queue or broker client; only `platform-events` | `go-arch-lint` (deny list) |
| `platform-sealing` does not import `platform-encryption`, and the reverse (SL-D-2) | `go.mod` review + `go-arch-lint` |
| No package logs a signature value, digest of secret material, token, certificate private data or PDF bytes (§10.3) | Tests (§14.5) |

### 3.3 Integration points with sibling libraries

| Library | Integration |
|---|---|
| `platform-gincommon` | **Required (SL-D-3).** Logger, metric registration into `gincommon.MetricsRegisterer()` with `gincommon.MetricsConstLabels()`, and `gincommon.NewTracer`. The adopter's `InitTracing` provider is the one the spans use |
| `platform-audit` | Not used by this library. An adopter that must audit a seal calls `platform-audit` itself, inside its own transaction |
| `platform-events` | Not used by the library (SL-D-3). An adopter emits its own seal events through the `platform-events` outbox and deduplicates through its inbox |
| `platform-pgcommon` | Not used by the library (SL-D-3). An adopter stores the `Seal` through `platform-pgcommon` |

---

## 4. Domain Model and Contracts

The library has no database. These are the in-memory types the API exchanges.

### 4.1 `Seal` (record seal)

| Field | Type | JSON name | Meaning |
|---|---|---|---|
| `Version` | `int` | `version` | The seal format version. Always `1` in v0. `Verify` refuses a version it does not know with `ErrInvalidInput`. Any change to the hash algorithm (SL-D-4), signature format or timestamp profile model bumps it |
| `Canonical` | `[]byte` | `canonical` (base64) | The RFC 8785 bytes that were signed |
| `Hash` | `string` | `hash` | Lower-case hex SHA-256 digest of `Canonical`. v1 supports SHA-256 only (SL-D-4) |
| `Signature` | `[]byte` | `signature` (base64) | The key service's signature over the digest (ASN.1 DER ECDSA P-256) |
| `KeyVersion` | `int` | `key_version` | The sealing-key version that made `Signature`, ≥ 1 |
| `Token` | `[]byte` | `token` (base64) | DER RFC 3161 timestamp token over SHA-256 of `Signature`. This is the authoritative time evidence |
| `TSAProfile` | `seal.TSAProfile` | `tsa_profile` | The TSA profile that issued `Token`. Always `"platform"` in v0 (SL-D-1). Reserved so a later `"public"` profile needs no domain-model change |
| `SealedAt` | `time.Time` | `sealed_at` (RFC 3339, UTC) | The local UTC time at which sealing began. Metadata only, **not authoritative**: the RFC 3161 `Token` carries the authoritative time. The caller truncates to its storage precision (Tender truncates to microseconds) |

**JSON form.** The JSON names above are part of the sealed format (§13.1): `encoding/json` tags on `seal.Seal`, `[]byte` as standard base64, no field omitted. `cmd/sealverify` (SL-OQ-8) reads this form. Unknown JSON fields are refused by `seal.ParseSeal`.

**Canonical input rules.** RFC 8785 serialises every number as an IEEE-754 double, so an integer outside ±2^53 would change silently. `Canonical` walks the value and returns `ErrInvalidInput` for any integer outside that range; adopters send large identifiers as strings. Times are serialised by the caller's type; adopters truncate them to their storage precision **before** sealing so the canonical bytes are reproducible.

Invariant SL-INV-1: `Hash == hex(SHA-256(Canonical))`, and the token's message imprint equals `SHA-256(Signature)`. Both are re-checked by `Verify`.

Invariant SL-INV-1a: in v0 the only valid `TSAProfile` is `platform`. `Verify` looks the profile up in `VerifyOptions.TSA` (§5.4), which in v0 holds only `platform`, and returns `ErrInvalidInput` for a profile with no entry. Each entry carries both the bundle and the accepted policy OIDs, so a profile cannot be configured with one and not the other. Adding a profile later (SL-OQ-14) adds a map entry, not an API change.

### 4.2 `PDFSeal` and `PDFSealed`

| Type | Field | Meaning |
|---|---|---|
| `PDFSeal` | `PDF []byte` | The unsigned PDF |
| | `Mark []byte` | PNG or JPEG bytes for the visible mark (Tender: the approver's signature image); may be empty (no mark). At most `WithMaxMarkSize` bytes (default 512 KiB); other formats or larger images are `ErrInvalidInput` |
| | `SignerName` | Written to the signature dictionary `Name`. Callers pass an opaque id, never a personal name (§15) |
| | `Location` | Written to `Location`. Opaque id (Tender: the department id) |
| | `Reason` | Written to `Reason`. Default `"approved"` |
| | `Attributes` | `map[string]string`, canonicalised with RFC 8785 and written to `Contact`. The signature covers it. Tender puts role level, authentication time and signature-image hash here |
| `PDFSealed` | `PDF []byte` | The signed PDF |
| | `KeyVersion int` | The key version that signed |
| | `SealedAt time.Time` | The local UTC time the seal began. Metadata only, not authoritative; the embedded RFC 3161 timestamp is the authoritative time evidence |
| | `TSAProfile seal.TSAProfile` | The TSA profile that issued the embedded timestamp. Always `"platform"` in v0 |

Generalisation (proposed): the Tender code fixes the three attribute names. The library takes a free `map[string]string` and the adopter chooses the names, so no tender vocabulary enters the library. Canonical output for the same three keys is byte-identical to Tender's (§19.3 golden test).

### 4.3 Key naming

Keys are named from templates filled with the tenant id (from Tender):

| Template | Example value | Resolves to |
|---|---|---|
| `SealingKeyTemplate` | `tenant-{tenant_id}-sealing` | the transit key under `<mount>` |
| `ChainPathTemplate` | `kv/data/tenants/{tenant_id}/sealing-chain` | the KV v2 path holding `{"<version>": "<PEM chain>"}` |

The example values are illustrative; Platform fixes them (SL-OQ-2). The `-sealing` suffix keeps sealing keys distinct from the erasure keys that `platform-encryption` owns (SL-D-2), for example `tenant-{tenant_id}-erasure`. The two libraries never share a key.

### 4.4 Trust bundles

A `trust.Bundle` holds two pools: `Roots` (trust anchors) and `Intermediates` (chain elements only). Keeping them apart matters: an intermediate placed in the roots pool would become a trust anchor of its own.

| Bundle | Contents | Verifies | Configuration |
|---|---|---|---|
| **Timestamp bundle** | Platform Root CA (root) + TSA Intermediate CA (intermediate) (SL-D-1, §1.4) | RFC 3161 tokens: record seals, PDF signature timestamps, anchors | `TSA_TRUST_BUNDLE_ROOTS_FILE`, `TSA_TRUST_BUNDLE_INTERMEDIATES_FILE` (§12) |
| **Signing bundle** | Platform Root CA (root) + Sealing Intermediate CA (intermediate) (SL-OQ-3) | The sealing certificate chain read from KV at seal time and embedded in PDFs | `SEALING_TRUST_BUNDLE_ROOTS_FILE`, `SEALING_TRUST_BUNDLE_INTERMEDIATES_FILE` (§12) |

The two bundles may share the Platform Root, but they are configured separately so a TSA intermediate can never vouch for a sealing certificate and the reverse. The signing bundle is mandatory in `staging` and `prod`; in local environments a nil signing bundle disables only that check and logs a warning at startup.

### 4.5 `Anchor` (standalone timestamp)

| Field | Type | JSON name | Meaning |
|---|---|---|---|
| `Token` | `[]byte` | `token` (base64) | DER RFC 3161 token whose message imprint is the 32-byte digest itself |
| `Serial` | `string` | `serial` | The token's serial number, decimal |
| `At` | `time.Time` | `at` | The token's `genTime`, UTC. Authoritative |
| `TSAProfile` | `seal.TSAProfile` | `tsa_profile` | Always `"platform"` in v0 |

An anchor carries no signature and no key version. It is verified with `Verifier.VerifyAnchor(ctx, digest, anchor)` (§8.7).

---

## 5. Public Go API

### 5.1 Conventions

- Every call takes a `context.Context` and honours its deadline. A `Config.Timeout` bounds one outbound call, and `pades.Config.SealTimeout` bounds a whole PDF seal.
- Errors wrap a kind from `sealerr` (§17). Callers test with `errors.Is(err, sealerr.ErrSealingUnavailable)`. A verification failure is also a `*sealerr.VerifyError` carrying a `Reason` (`errors.As`). When the context ended the call, the error also wraps `ctx.Err()`, so `errors.Is(err, context.DeadlineExceeded)` works. The library never returns an HTTP status.
- No package-level mutable state except the metrics collectors (§6.1).
- **Every constructor validates and returns `(*T, error)`**, with `ErrConfig` for bad input (nil signer, stamper, key source or bundle; bad template; bad URL). They never panic on bad configuration.
- Methods are safe for concurrent use.
- Each package defines its own `Option` type. The options are listed per package below; an option not listed does not exist.

### 5.2 Ordering rules

1. `trust.LoadBundle` and the adapter constructors run at startup, before the first seal.
2. `sealing.InitMetrics` (package `pkg/sealing`, §5.9) runs once, before the first seal (optional; absent means no-op collectors).
3. A PDF seal begins by choosing the **sealable version** (the highest version ≤ `latest_version` that has a chain, §7.2) once and pinning it for the whole operation, so the signature, the embedded chain and the recorded `KeyVersion` agree (§8.2). A record seal signs with the current version and records the version that signed (§8.1).

### 5.3 `pkg/transit`

```go
type Config struct {
    Addr               string        // OPENBAO_ADDR; https outside local environments
    Mount              string        // transit mount, e.g. transit-sealing
    SealingKeyTemplate string        // contains {tenant_id}
    ChainPathTemplate  string        // KV v2 path template, contains {tenant_id}
    AuthRole           string        // Kubernetes auth role
    TokenFile          string        // static token for local dev; empty = Kubernetes auth
    Timeout            time.Duration // one call; default 1 s
    Retries            int           // default 1
    CAFile             string        // OPENBAO_CA_FILE; OpenBao's server CA (SL-D-8). Required outside local environments
    HTTPClient         *http.Client  // optional; proxy settings. Its TLS config gets the CAFile pool if it has none
}

func New(cfg Config, opts ...Option) (*Client, error)

// Options: WithLogger(gincommon logger), WithClock(seal.Clock), WithSigningBundle(*trust.Bundle).

// Client implements seal.Signer, seal.ChainSource and seal.PublicKeySource.
func (c *Client) Sign(ctx context.Context, tenant uuid.UUID, keyVersion int, digest []byte) (sig []byte, signedWith int, err error)
func (c *Client) LatestVersion(ctx context.Context, tenant uuid.UUID) (int, error)
func (c *Client) SealableVersion(ctx context.Context, tenant uuid.UUID) (int, error) // highest version ≤ latest with a valid chain (§7.2)
func (c *Client) PublicKey(ctx context.Context, tenant uuid.UUID, keyVersion int) (crypto.PublicKey, error)
func (c *Client) Chain(ctx context.Context, tenant uuid.UUID, keyVersion int) ([]*x509.Certificate, error)

// CryptoSigner returns a crypto.Signer bound to one tenant key version, for
// provisioning tools that build a CSR (§10.5). It signs SHA-256 digests only.
func (c *Client) CryptoSigner(ctx context.Context, tenant uuid.UUID, keyVersion int) (crypto.Signer, error)
```

`keyVersion == seal.CurrentVersion` (`0`) in `Sign` means "the current version"; the returned `signedWith` is always the version that signed. The `Signer`, `ChainSource` and `PublicKeySource` interfaces are defined in `pkg/seal` (§5.4) so adopters can fake them.

`PublicKey` refuses any key that is not an `*ecdsa.PublicKey` on P-256 with `ErrSealingUnavailable` (SL-D-5).

**Offline key source.** `transit.NewArchiveKeySource(fsys fs.FS)` (proposed) implements `seal.PublicKeySource` from archived per-version PEM files (`<tenant_id>/<version>.pem`, a public key or a certificate). `cmd/sealverify` and post-departure verification use it (SL-OQ-16).

### 5.4 `pkg/seal`

```go
// CurrentVersion asks Sign for the key's current version. The version that
// signed is always returned.
const CurrentVersion = 0

// TSAProfile names a timestamp authority profile with its own trust bundle.
type TSAProfile string

const TSAPlatform TSAProfile = "platform" // the only profile in v0 (SL-D-1)

// PublicKeySource is all a verifier needs.
type PublicKeySource interface {
    PublicKey(ctx context.Context, tenant uuid.UUID, keyVersion int) (crypto.PublicKey, error)
}
type Signer interface {
    PublicKeySource
    Sign(ctx context.Context, tenant uuid.UUID, keyVersion int, digest []byte) ([]byte, int, error)
    LatestVersion(ctx context.Context, tenant uuid.UUID) (int, error)
}
type ChainSource interface {
    Chain(ctx context.Context, tenant uuid.UUID, keyVersion int) ([]*x509.Certificate, error) // leaf first
    SealableVersion(ctx context.Context, tenant uuid.UUID) (int, error)
}
type Stamper interface {
    Stamp(ctx context.Context, signature []byte) (token []byte, at time.Time, err error) // imprint = SHA-256(signature)
    Anchor(ctx context.Context, digest []byte) (Anchor, error)                            // imprint = digest; rejects len != 32 with ErrInvalidInput
}

func Canonical(v any) ([]byte, error)    // RFC 8785; HTML escaping off; trailing newline trimmed; integers outside ±2^53 refused (§4.1)
func ParseSeal(b []byte) (Seal, error)   // the §4.1 JSON form; unknown fields refused
func ParseAnchor(b []byte) (Anchor, error)

type RecordSealer struct{ /* unexported */ }
func NewRecordSealer(s Signer, t Stamper, opts ...Option) (*RecordSealer, error)
func (r *RecordSealer) Record(ctx context.Context, tenant uuid.UUID, v any) (Seal, error)

// TSATrust is everything a verifier needs to trust one TSA profile's tokens.
type TSATrust struct {
    Bundle     *trust.Bundle // timestamp bundle (§4.4)
    PolicyOIDs []string      // accepted TSA policy OIDs, dotted form; at least one (§7.3 rule 4)
}

type VerifyOptions struct {
    TSA map[TSAProfile]TSATrust // v0: exactly one entry, TSAPlatform
}

type Verifier struct{ /* unexported */ }
func NewVerifier(k PublicKeySource, o VerifyOptions, opts ...Option) (*Verifier, error)
func (v *Verifier) Verify(ctx context.Context, tenant uuid.UUID, s Seal) error
func (v *Verifier) VerifyAnchor(ctx context.Context, digest []byte, a Anchor) error

// Options: WithClock(Clock), WithLogger(gincommon logger).
```

`Anchor` accepts only a 32-byte digest (a SHA-256 value) and returns `ErrInvalidInput` for any other length, so a SHA-512 value or arbitrary data cannot be anchored by mistake. `NewVerifier` returns `ErrConfig` if `VerifyOptions.TSA` is empty, if any entry has a nil `Bundle` or an empty `PolicyOIDs`, or if any OID does not parse as an ASN.1 object identifier. `PolicyOIDs` is a list so that evidence stamped under an earlier Platform policy OID stays verifiable for the retention period; sealing itself uses exactly one OID (`tsa.Config.PolicyOID`, `pades.Config.TSAPolicyOID`). `NewVerifier` takes a `PublicKeySource`, not a `Signer`, so a verifier cannot sign. The transit `Client` and the archive key source both satisfy it.

**Clock.** Time is injectable for tests:

```go
type Clock interface{ Now() time.Time }
func WithClock(c Clock) Option // default: the system clock; used for SealedAt, certificate validity and genTime skew checks
```

The clock never affects the authoritative time, which is the timestamp token's.

`Canonical` and `Record` are the Tender code (`sealing.Canonical`, `Sealer.Record`), generalised from the Tender types; the integer-range rule is new. `Verify` and `VerifyAnchor` are new and replace Tender's own verification paths (SL-OQ-7, resolved).

### 5.5 `pkg/pades`

```go
// Mark geometry is fixed (SL-INV-7) and not configurable.
const (
    MarkX, MarkY          = 360.0, 36.0  // PDF points, last page
    MarkWidth, MarkHeight = 200.0, 70.0
)

type Config struct {
    SealTimeout   time.Duration // bounds the whole seal; default 12 s (B-LT augmentation, §21.1)
    TSAURL        string
    TSAMeshMTLS   bool          // TSA_MESH_MTLS; same rule as tsa.Config.MeshMTLS (SL-D-8)
    TSAPolicyOID  string        // required; the Platform TSA policy (§7.3 rule 4)
    TSABundle     *trust.Bundle // timestamp bundle (§4.4)
    SigningBundle *trust.Bundle // signing bundle (§4.4); nil only in local environments
    MaxClockSkew  time.Duration // genTime vs local clock; default 5 min
}

// Augmenter extends a B-T PDF to B-LT (SL-D-7). The default is pkg/augment.
// Its output is never trusted: SealPDF checks it (§7.5.4).
type Augmenter interface {
    Extend(ctx context.Context, pdf []byte) ([]byte, error)
}

type Level string

const (
    LevelBT  Level = "B-T"
    LevelBLT Level = "B-LT" // the only level SealPDF produces (SL-D-6)
)

func New(s seal.Signer, c seal.ChainSource, a Augmenter, cfg Config, opts ...Option) (*PDFSealer, error)
func (p *PDFSealer) SealPDF(ctx context.Context, tenant uuid.UUID, in PDFSeal) (PDFSealed, error)

type VerifyOptions struct {
    TSA           map[seal.TSAProfile]seal.TSATrust // same type and constructor rules as seal.VerifyOptions (§5.4)
    SigningBundle *trust.Bundle
    AcceptBT      bool // accept a PDF with no DSS (pre-SL-D-6 dev evidence only); default false
}
type VerifyResult struct {
    KeyVersion  int              // read from the expected version passed in
    SignerName  string           // signature dictionary Name
    Location    string
    Reason      string
    Attributes  map[string]string // parsed from Contact
    TimestampAt time.Time         // the embedded token's genTime
    TSAProfile  seal.TSAProfile
    Level       Level             // B-LT, or B-T when AcceptBT allowed it
    ValidatedAt time.Time         // the time T the chains and revocation were validated at (= TimestampAt)
}

func NewVerifier(k seal.PublicKeySource, o VerifyOptions, opts ...Option) (*Verifier, error)
func (v *Verifier) VerifyPDF(ctx context.Context, tenant uuid.UUID, keyVersion int, pdf []byte) (VerifyResult, error)

// Options: WithClock, WithLogger, WithMaxPDFSize (default 64 MiB), WithMaxMarkSize (default 512 KiB), WithFieldLimit (default 256 bytes), WithMaxDSSSize (default 1 MiB).
```

`SealPDF` is the Tender `pades.Sealer.SealPDF` generalised and extended to B-LT (§8.2, §7.5). `PDFSealed` gains `Level` (always `B-LT`). `VerifyPDF` (§8.6) checks that the PDF carries exactly one signature whose `/ByteRange` covers the signed revision, followed by at most one DSS-only update (§7.5.3); that the CMS signature verifies; that the leaf certificate's public key **equals the tenant's public key for `keyVersion`** from the `PublicKeySource`; that the leaf chains to the signing bundle at the token's time; that the embedded timestamp covers the signature and chains to the timestamp bundle; and the LT rules of §7.5.3 (chains and revocation at the signature time, from the DSS, with no network). The caller passes `keyVersion` from its stored `PDFSealed.KeyVersion`. Without the key check, a PDF signed with any certificate plus a genuine platform timestamp would pass.

### 5.6 `pkg/tsa`

```go
type Config struct {
    URL          string        // http:// to the in-mesh TSA when MeshMTLS (SL-D-8), else https
    MeshMTLS     bool          // TSA_MESH_MTLS; Istio sidecar provides mTLS. Required for an http URL outside local environments
    Bundle       *trust.Bundle // timestamp bundle (§4.4)
    PolicyOID    string        // required; checked on every token (§7.3 rule 4)
    Timeout      time.Duration // default 2 s
    Retries      int           // default 1
    MaxClockSkew time.Duration // default 5 min
    HTTPClient   *http.Client
}
func New(cfg Config, opts ...Option) (*Client, error) // implements seal.Stamper

// Options: WithClock, WithLogger.
```

`Anchor` serves a tenant checkpoint (Tender LLD §3.9): the token's message imprint is the 32-byte digest itself, not the digest of a signature. It returns `seal.Anchor{Token, Serial, At, TSAProfile}` (§4.5).

### 5.6a `pkg/augment`

```go
type Config struct {
    URL        string        // AUGMENTER_URL; http:// to the in-mesh service when MeshMTLS, else https
    MeshMTLS   bool          // AUGMENTER_MESH_MTLS; true when an Istio sidecar provides mTLS. Required for an http URL outside local environments
    Timeout    time.Duration // one call; default 3 s
    Retries    int           // default 1; network error or 5xx only
    MaxBytes   int64         // request and response limit; default = WithMaxPDFSize + 1 MiB
    HTTPClient *http.Client
}
func New(cfg Config, opts ...Option) (*Client, error) // implements pades.Augmenter

// Options: WithLogger. Never logs request or response bodies.
```

### 5.7 `pkg/trust`

```go
type Bundle struct {
    Roots         *x509.CertPool // trust anchors
    Intermediates *x509.CertPool // chain elements only
}

func LoadBundle(rootsPath, intermediatesPath string) (*Bundle, error) // intermediatesPath may be ""; refuses an empty or certificate-less roots file
func ParseBundle(rootsPEM, intermediatesPEM []byte) (*Bundle, error)
```

`LoadBundle` refuses a self-signed certificate in the intermediates file and a non-CA certificate in either file, so a misplaced file is a startup error (SL-INV-3).

### 5.8 `pkg/sealtest`

Fakes for adopters' tests: `NewTransit(t)` (an `httptest` server speaking §7.1 and §7.2 with an in-memory ECDSA P-256 key per tenant and version, and a chain per version issued by the test CA), `NewTSA(t)` (RFC 3161 responder with the critical EKU, a policy OID and `ESSCertIDv2`, signed by a test CA), `NewCA(t)` (returns a root, a TSA intermediate and a sealing intermediate as `trust.Bundle`s, with AIA and CDP extensions), `NewRevocation(t)` (an OCSP responder and CRL server for the test CA, with switches for `revoked`, `unknown`, stale `producedAt`, SHA-1 signatures and outages), `NewAugmenter(t)` (a **test-only** Go augmenter that writes a minimal DSS from `NewRevocation`, with switches that alter the signed revision, add a non-DSS object, omit evidence or fail; not a conformance implementation), and `NewPDF(t)` (a minimal valid single-page PDF). Fault switches cover every refusal rule (wrong nonce, wrong imprint, untrusted chain, wrong policy, expired certificate, missing chain). An adopter's unit test seals and verifies end to end with no Docker.

### 5.9 `pkg/sealing`

```go
// InitMetrics registers the library's collectors with gincommon.MetricsRegisterer()
// and gincommon.MetricsConstLabels(). It never fails startup.
func InitMetrics() []RegistrationWarning

type RegistrationWarning struct {
    Metric string // e.g. platform_sealing_operations_total
    Err    error  // why the collector was disabled
}

// Probe checks reachability without sealing anything (§20.1).
type ProbeTargets struct {
    Transit     *transit.Client
    ProbeTenant uuid.UUID     // a dedicated Platform probe tenant (§20.1); zero skips the key read
    TSA         *tsa.Client   // stamps a fixed 32-byte digest
}
func Probe(ctx context.Context, t ProbeTargets) error
```

---

## 6. Process State and Initialisation

### 6.1 Process-wide state inventory

| State | Where | Lifetime | Notes |
|---|---|---|---|
| OpenBao client token and renewal time | `transit.Client`, mutex-guarded | Process, renewed before expiry | Never logged |
| Certificate chains by `tenant/version` | `transit.Client`, mutex-guarded map | Until the leaf's `NotAfter` | An entry is dropped when its leaf expires and is re-read on next use, so a re-issued certificate is picked up. Platform rotates the key version rather than re-issuing for the same version (SL-OQ-18). Memory grows with tenants × live versions |
| Sealable version per tenant | Not cached | — | Read on every PDF seal (§21.2) |
| Revocation evidence | Not held by the library | — | The augmenter fetches and may cache CRLs; OCSP responses are fetched per seal (§7.5.1) |
| Metrics collectors | `internal/adapter/metrics` | Process | No-ops until `InitMetrics` |
| Trust bundles (timestamp, signing) | Caller-owned `*trust.Bundle` | Process | Immutable after load; a bundle change needs a restart (§20.4) |

There is no global singleton for sealers or clients. Adopters construct them in `main` and inject them.

### 6.2 Initialisation algorithm

1. Load the timestamp bundle and the signing bundle (`trust.LoadBundle`). An unreadable or empty bundle, or a missing signing bundle in `staging` or `prod`, is a startup error, never a runtime one (SL-INV-3).
2. Build `transit.New(cfg)`. It validates templates (each contains `{tenant_id}`), mount, address (HTTPS outside local environments, and a CA file, SL-D-8) and auth settings. It does **not** call OpenBao at construction.
3. Build `tsa.New(cfg)`. It validates the URL (HTTPS in non-local environments, or HTTP with `MeshMTLS`, SL-D-8), the bundle and the policy OID.
4. Build `seal.NewRecordSealer(transit, tsa)`, `seal.NewVerifier(transit, opts)`, `pades.New(transit, transit, cfg)` and `pades.NewVerifier(transit, opts)`. Each returns an error on bad input.
5. Optionally call `sealing.InitMetrics()` (§5.9; identity and registerer come from `platform-gincommon`); it returns `RegistrationWarning`s and never fails startup.
6. Optionally call `sealing.Probe` (§5.9, §20.1) to check reachability at startup without sealing anything.

**Environment.** The library reads the environment name from the `platform-gincommon` identity (the same source as the metric const labels), never from its own variable. Local environments are `local` and `dev-local`; everything else is treated as non-local.

### 6.3 Token lifecycle

OpenBao login uses the Kubernetes auth method with the ServiceAccount token at `/var/run/secrets/kubernetes.io/serviceaccount/token` (from Tender). The client renews at two thirds of the lease (`renewAt`) and re-logs in on a `403`. Concurrent logins collapse into one through `singleflight` (SL-OQ-11). After a `403` the client re-logs in **once** and retries the call **once**; that retry counts against `Retries`, so a call is never sent more than `1 + Retries` times. With `TokenFile` set, it reads the file instead (local dev only; refused at construction in `staging` and `prod`).

---

## 7. Wire Contracts (OpenBao transit, KV, RFC 3161, PAdES)

The library implements these contracts as clients and never redefines them. The OpenBao paths are those of Tender LLD §16.16.

### 7.1 Transit calls

| Call | Request essentials | Response essentials | Timeout, retry |
|---|---|---|---|
| `POST /v1/<mount>/sign/<sealing key>` | `input` base64 of the 32-byte digest, `prehashed: true`, `hash_algorithm: sha2-256`, optional `key_version` | `data.signature` as `vault:v<N>:<base64>`, optionally `data.key_version` | 1 s (600 ms at approval); one retry |
| `GET /v1/<mount>/keys/<sealing key>` | none | `data.latest_version`, `data.keys.<version>.public_key` (PEM) | 1 s; one retry |

Parsing rules (from Tender): the signature must start with `vault:v`, carry a version ≥ 1 and valid base64. Anything else is `ErrSealingUnavailable` ("answered no versioned signature"). `latest_version == 0` is also `ErrSealingUnavailable`. When a `key_version` was requested, the version in the `vault:v<N>:` prefix must equal it, else `ErrSealingUnavailable`. The key's `type` in the `keys` response must be `ecdsa-p256`, else `ErrSealingUnavailable` (SL-D-5).

**Key type and signature format.** The Tender code names the signature "ASN.1" and sends no `signature_algorithm`, which matches an ECDSA P-256 key (transit default marshaling is ASN.1 DER). An RSA key would sign PSS by default, which CMS `rsaEncryption` does not expect. v0 supports **ECDSA P-256 with SHA-256 only**, and `Sign` refuses any other `hash_algorithm` the PDF signer asks for. This is locked by SL-D-5 (§1.8).

### 7.2 KV v2 read (certificate chain)

`GET /v1/<ChainPathTemplate>` returns `data.data["<version>"]` as one PEM string holding the chain, leaf first. The chain is parsed with `x509.ParseCertificate` per PEM block and cached (§6.1). Platform writes the map with KV v2 check-and-set (`cas`) so two writers cannot overwrite each other (SL-OQ-2).

- The first certificate is the leaf and is treated as the signer certificate. At least one certificate must be present.
- An empty value, a missing version key, or a block that does not parse is `ErrSealingUnavailable` (`reason="no_chain"`). There is no partial chain.
- The leaf's public key must equal the transit public key for the same key version; otherwise the seal is refused (`no_chain`).
- **Validity.** The leaf must be valid at the seal's clock time (`NotBefore ≤ now ≤ NotAfter`), else `ErrSealingUnavailable` (`reason="cert_expired"`). An expired certificate would make the PDF show as invalid in every reader.
- **Signing chain.** When a signing bundle is configured (mandatory in `staging` and `prod`, §4.4), the leaf must chain through the KV chain and the bundle's intermediates to a bundle root, at the seal's clock time, else `ErrSealingUnavailable` (`reason="cert_untrusted"`). Duplicates and ordering beyond "leaf first" are tolerated because `x509.Verify` builds the path itself.

**Sealable version.** Transit `rotate` makes version N+1 the latest at once, before Platform has issued its certificate and written it to KV. To avoid a `no_chain` window on every rotation, `SealableVersion` returns the **highest version ≤ `latest_version` whose chain is present and valid**, and a PDF seal pins that version. Platform's rotation order is therefore: rotate, issue the certificate, write KV; the library switches to the new version on its own once the chain appears (§20.4). If no version qualifies, the result is `ErrSealingUnavailable` (`no_chain`). Record seals do not need a certificate and keep signing with the current version (§8.1).

### 7.3 RFC 3161 call

`POST {URL}` with `Content-Type: application/timestamp-query`. For the Platform Sigstore TSA the URL is `https://<host>/api/v1/timestamp`, the default path of `sigstore/timestamp-authority` (confirmed 2026-12-10). The request is built with `digitorus/timestamp`: SHA-256, the hashed message, `Certificates: true`, the configured policy OID as `reqPolicy`, and a random 64-bit nonce from `crypto/rand`. The reply content type is `application/timestamp-reply`. Timeouts from Tender LLD §16.17: 2 s, 1.6 s at approval, one retry.

**Reply validation (all four must pass, else `ErrTimestampUnavailable`):**

1. The status is **granted** (parsed by `timestamp.ParseResponse`).
2. The hash algorithm is SHA-256 and the hashed message equals the request digest, and the **nonce** equals the request nonce. A reply with no nonce, or a different one, fails this rule.
3. The token's CMS signing certificate chains through the bundle's intermediates to a bundle root, verified at the token's own time. The TSA certificate must carry the `id-kp-timeStamping` extended key usage, marked **critical** and with no other usage (RFC 3161 §2.3, SL-D-1); the request sets `certReq=true` so the chain arrives in the token.
4. **Token profile.** The token's policy OID equals the configured `PolicyOID`; the signed `ESSCertIDv2` (RFC 5816) or `ESSCertID` attribute matches the certificate that signed the token; and `genTime` is within `MaxClockSkew` (default 5 min) of the local clock at the time of the request. The skew rule catches a TSA with a wrong clock; it is a request-time rule and is **not** applied by `Verify` later.

**CMS signing-time (delta #20).** `digitorus/pkcs7`, inside `timestamp.Parse`, also checks the token's CMS signing-time attribute against the TSA leaf's validity. A token whose signing time lies outside the leaf's validity is refused even if `genTime` is inside. For a real TSA the two times are equal to within its clock, so this only matters for test fakes, which cannot back-date the signing time. Verification still passes after the TSA certificate expires.

Revocation is not checked for the tokens of record seals and anchors (SL-OQ-20). For PDF signatures it is fetched and embedded by the augmenter and checked by the library as part of B-LT (§7.5). Rules 1 to 3 are the Tender §16.17 rules; rule 4 is new in rev 1.0.

### 7.4 PAdES document

| Property | Value (from Tender) |
|---|---|
| Format | `pdfsign` fluent API `Format(pdfsign.PAdES_B_T)` (ETSI CAdES detached, signature timestamp) in the signed revision, extended to **PAdES-B-LT** by one DSS incremental update written by the augmenter (§7.5, SL-D-6, SL-D-7). `pdfsign`'s own `PAdES_B_LT` is "not yet supported" in v1.0.0 and is not used |
| Signature type | `ApprovalSignature` |
| Digest | SHA-256 |
| Embedded chain | leaf = signer certificate; the rest = chain |
| Signature dictionary | `Name` = `SignerName`, `Location` = `Location`, `Reason` = `Reason` (default `approved`), `Contact` = canonical JSON of `Attributes` |
| Visible mark | The `Mark` image fitted into a 200 × 70 point rectangle at (360, 36) on the **last page**: the `pades.Mark*` constants, not configuration |
| Timestamp | Requested by `pdfsign` from `TSAURL`, then re-verified by the library: imprint over the signature, chain, policy, skew (§8.2 step 9) |

Invariant SL-INV-7: the mark rectangle (200 × 70 points), its position (360, 36) and the last-page rule are part of byte compatibility with Tender (SL-P5). They are constants, not configuration. Any change to them is a compatibility-breaking change, requires a version bump, and is guarded by the §19.3 golden test. They are not cosmetic.

The library re-verifies the timestamp itself and does not rely on `pdfsign`'s handling of RFC 3161.

**The `pdfsign` timestamp request (SL-OQ-17, resolved).** `pdfsign` sends the RFC 3161 request itself. It honours the context deadline, sends a 128-bit `crypto/rand` nonce and checks the reply's status, imprint and **nonce** (so §7.3 rule 2 holds in full on the PDF path). It does not take an injected `*http.Client` and does not retry. Transport security and caller authorization come from the Istio sidecar (SL-D-8), so the missing client does not matter; `SealTimeout` on the context bounds the call. It does not check the chain, policy OID, critical EKU, `ESSCertIDv2` or `genTime` skew: step 9 does. `pdfsign` may re-create the signature (and so re-sign and re-timestamp) up to five times when the CMS exceeds the reserved space; the library reserves enough space (`SignatureMaxLength`) to avoid it, and §11 counts calls, not seals. `pdfsign` logs that retry with the standard `log` package, carrying no secret.

### 7.5 PAdES-B-LT: revocation evidence, DSS and VRI, LT verification

This subsection implements SL-D-6 (§1.9) through SL-D-7 (§1.10). §7.5.1 and §7.5.2 are the **contract the augmentation service must meet**, enforced by its EU DSS configuration and checked by the library on every output (§7.5.4). §7.5.3 is the library's own LT verifier, in Go. It is new design (proposed); no Tender code implements it.

#### 7.5.1 Revocation evidence policy (augmenter)

The augmenter acquires evidence after `pdfsign` has embedded the signature timestamp, so the signature time **T** (the token's `genTime`) is known.

**Certificates covered.** Two chains, each from leaf to root:

| Chain | Certificates | Evidence required |
|---|---|---|
| Signer | Sealing leaf → Sealing Intermediate → Platform Root | OCSP for the leaf; Root CRL for the intermediate |
| TSA | TSA leaf → TSA Intermediate → Platform Root | OCSP for the TSA leaf; Root CRL for the intermediate |

Roots need no revocation evidence: they are trust anchors. A delegated OCSP responder certificate with `id-pkix-ocsp-nocheck` needs none either.

**Rules the augmenter's configuration must enforce.**

1. **End-entity certificates (both leaves): OCSP**, from the leaf's AIA OCSP URL. Acceptable only if: `responseStatus` is `successful`; signed by the issuer or by a delegated responder issued by it with `id-kp-OCSPSigning`; not SHA-1 signed; `certStatus` is `good`; **`producedAt ≥ T − 60 s`**. A fresh response per seal: no OCSP cache that could return an older response. The 60 s tolerance (`OCSPFreshnessTolerance`, fixed) exists because Go's `ocsp.CreateResponse` truncates `producedAt` to the minute (delta #23), and OpenBao's responder may do the same; a strict `≥ T` would then fail most seals made within the minute after the timestamp. A revocation in the minute before signing could be missed; that is accepted. OpenBao's real `producedAt` granularity is checked in the dev end-to-end run (§19.1 step 8).
2. **Intermediate certificates: CRL** from the intermediate's CRL Distribution Point, signed by the Root, current at acquisition, the serial not listed. CRLs may be cached until `nextUpdate`.
3. **Revoked or `unknown`**: the augmenter refuses the extension and reports it. The library maps that to `ErrSealingUnavailable` (signer chain) or `ErrTimestampUnavailable` (TSA chain), `reason="cert_revoked"`. Stock EU DSS 6.5.1 does not detect a revoked TSA leaf, stale OCSP or a revoked intermediate, so the augmenter decides this from its own record of the evidence it fetched; the library must not expect the DSS dictionary to prove it, and relies on this refusal plus §7.5.3.
4. **No evidence obtainable**: the augmenter refuses; the library returns `ErrRevocationUnavailable`, `reason="revocation_unavailable"`. No fallback from OCSP to CRL for leaves, because a CRL fetched now usually predates `T`.
5. **URLs only under Platform's PKI prefixes**, enforced by the augmenter's configuration and by egress network policy, so certificate-driven requests cannot reach arbitrary hosts.

#### 7.5.2 DSS and VRI output contract (augmenter)

The augmenter appends **one incremental update** to the B-T PDF and never rewrites the signed revision.

| Object | Content |
|---|---|
| Catalog (new revision of the same object number) | The previous catalog dictionary unchanged, plus exactly one added key, `/DSS`. No `/Extensions /ESIC` (not written by EU DSS 6.5.1). Any other change (`/AcroForm`, `/OpenAction`, `/Names`, `/AA`, …) is refused |
| DSS dictionary | `/Certs`: one DER certificate per stream (both chains, roots included, de-duplicated); `/OCSPs`: one DER `OCSPResponse` per stream; `/CRLs`: one DER CRL per stream; `/VRI`. A `/Type` entry is allowed but not required (EU DSS omits it) |
| VRI dictionary | One entry for the signature, keyed by the **upper-case hex SHA-1 of the whole `/Contents` value as stored, including the zero padding** (observed, SL-R-1), with `/Cert`, `/OCSP`, `/CRL` referencing the DSS streams. `/TU` and `/TS` are optional (EU DSS writes neither) |
| Trailer | `/Size`, `/Root`, `/Info` (the Info object is not rewritten; its value is the one in force in the signed revision, which may come from an earlier trailer because `pdfsign`'s update trailer omits it), `/Prev`, and `/ID`: **the first element unchanged, the second replaced by a new 32-byte value** (observed on both samples), or newly added (two equal 16 to 32 byte strings) if the input had none. For a cross-reference stream the same entries are the stream dictionary's |
| Cross-reference | **The same form as the signed revision's** (observed): a classic table for a classic input; for an input with cross-reference streams, one cross-reference stream (`/Type /XRef`, `/W` and `/Index` chosen by EU DSS, `/Filter /FlateDecode`) that lists itself and every other object of the update, with `/Prev` at the previous section. The update never contains an `/ObjStm` and no type 2 entry |

**VRI is required in the output.** EU DSS 6.x writes no VRI unless `PAdESSignatureParameters.setIncludeVRIDictionary(true)` is set; the augmenter sets it (augmenter LLD §6.1).

Rules: the update holds only the new catalog object, the DSS and VRI dictionaries and their streams; streams carry `/Length` only (no `/Filter`, as observed); DER content is stored as received; VRI is written for reader compatibility, but the library's verifier does not depend on it. The library disables `pdfsign`'s own revocation embedding, where present, because it would change the signed bytes (SL-P5; confirmed in the SL-OQ-17 spike).

**Observed (SL-R-1, closed 2026-12-11, §16.4, `docs/spikes/sl-r-1-eudss-output.md`).** The rows above match what EU DSS 6.5.1 wrote for three B-T inputs: the `pdfsign` test file (classic table, no `/ID`), and both sealed tender samples, `tender-sample-classic.pdf` (classic table) and `tender-sample-objstm.pdf` (cross-reference stream and `/ObjStm` in the input). Each output is the input byte for byte followed by one update of 4.5 to 4.7 KB: the catalog rewritten with only `/DSS` added, one DSS with five certificates, one CRL and two OCSP responses, one VRI entry, and the cross-reference section in the input's form. For the object-stream input the update is a cross-reference stream (`/W [1 2 0]`, `/Index [0 1 23 12]`) with no `/ObjStm`; the catalog it rewrites is the one `pdfsign` had already written uncompressed, so EU DSS never read an object stream. No page, form, annotation, font or Info change in any run. Outputs: `test/contract/testdata/eudss-augmented-classic.pdf` and `eudss-augmented-objstm.pdf` with object listings and the PKI (`*-pki.pem`) that lets `pades.Verifier.VerifyPDF` check them offline. Both pass §7.5.4 and `VerifyPDF`. **Observed on the built augmenter** (`platform-pades-augmenter`, Phase 3): its output is read by the EU DSS validator as PAdES-B-LT (TOTAL_PASSED) and passes `TestPDF_EUDSSOutput` once placed as `eudss-augmented-classic.pdf`, with the PKI file ordered root, leaf, sealing intermediate, TSA intermediate. **The output is not byte-reproducible:** the second `/ID` element is derived from the clock and the order of the `/Certs` streams varies between runs. The §7.5.4 checker and any fixture comparison must ignore both (the checker already treats the second `/ID` element as replaced; it must also accept `/Certs` in any order). Any later alignment may only add objects that carry no page content, form, annotation or action; it can never relax §7.5.4 rule 1 (signed revision byte-identical). **Evidence per intermediate depends on the CA's certificates:** when an intermediate carries an OCSP Authority Information Access URL as well as a CRL Distribution Point, EU DSS evidences it by OCSP. Through the augmenter's compose stack (`sealtest`-style PKI, whose intermediates advertise OCSP) the update held five certificates, four OCSP responses and no CRL, and `SealPDF` accepted it; the SL-R-1 fixtures (two OCSP responses and one CRL) came from intermediates that advertise only the CRL. Both forms satisfy §7.5.3; which one production gets depends on the OpenBao PKI's issued intermediates (to confirm with Platform).

#### 7.5.3 LT verification rules

`VerifyPDF` (§8.6) applies these rules when the PDF carries a DSS. Production verification **requires** a DSS; a B-T-only PDF fails with `signature_invalid` unless the caller sets `VerifyOptions.AcceptBT` (for dev evidence made before SL-D-6).

1. **Revision structure.** The file is the signed revision followed by **at most one** incremental update, and that update contains only what §7.5.2 allows. Each changed or added object is checked against that list. Anything else is `signature_invalid` (SL-INV-11).
2. **Validation time.** `T` = the verified signature timestamp's `genTime` (§8.6 step 7). All chain and revocation checks are made at `T`, **not** at the current time. The verifier makes no network call and does not require any certificate to be valid now: that is the LT property.
3. **Chains at T.** The signer chain is built from the CMS certificates, the DSS `/Certs` and the signing bundle's intermediates to a signing bundle root, valid at `T`. The TSA chain is built the same way to a timestamp bundle root. DSS certificates are candidates for path building only; they never become trust anchors.
4. **Revocation at T.** For every non-root certificate in both chains, the DSS must contain evidence from that certificate's issuer:
   - **OCSP** (required for both leaves): signed as in §7.5.1 rule 1; `certStatus` `good`; `producedAt ≥ T − 60 s` (§7.5.1 rule 1); `producedAt` within the certificate's own validity period.
   - **CRL** (accepted for intermediates only; a CRL cannot be issued after every signature, SL-R-1 finding D, delta #31): signed by the issuer; `thisUpdate ≤ T < nextUpdate`, or `thisUpdate ≥ T`; the serial not listed.
   - A certificate listed as revoked with a revocation time at or before `T`, or with reason `keyCompromise` or `cACompromise` at any time, fails with `cert_revoked`.
   - Missing evidence for any certificate fails with `revocation_missing`.
5. **Algorithms.** Signature and evidence must use the algorithms of SL-D-4 and SL-D-5, or those Go's `crypto/x509` accepts for the TSA and CA keys, never SHA-1-based signatures.
6. **Result.** `VerifyResult.Level` is `B-LT` (or `B-T` when `AcceptBT` allowed a PDF without a DSS), and `VerifyResult.ValidatedAt` is `T`.

The seal path runs these rules on the augmenter's output before returning (§7.5.4, §8.2 step 11), so a returned `PDFSealed` always passes them (SL-INV-2).

#### 7.5.4 Augmentation call and output acceptance (library)

`SealPDF` calls `Augmenter.Extend(ctx, pdf)` with the B-T PDF that passed §8.2 step 9. The default adapter `pkg/augment` posts it to the augmenter (`Timeout` default 3 s, one retry on a network error or 5xx, inside `SealTimeout`; a 4xx is never retried). Then, before returning anything, the library checks the output itself. It never relies on the augmenter's word:

1. **Signed revision unchanged.** The output's first `len(input)` bytes equal the input byte for byte. Anything else is `ErrSealingUnavailable`, `reason="augment_invalid"`.
2. **One DSS-only update.** The remaining bytes are exactly one incremental update holding only what §7.5.2 allows (the same revision checker as §7.5.3 rule 1), else `augment_invalid`. **Signed revisions using cross-reference streams and object streams are supported** (delta #28): the checker resolves the signed revision's cross-reference sections (classic or stream, `FlateDecode` with PNG predictors, following `/Prev`) and the previous catalog, including one inside an `/ObjStm`, with its own bounded reader (standard library only), and stays strict and byte-level on the appended update. EU DSS writes the update in the form of its input (classic table, or one cross-reference stream that lists itself); the checker requires the same form as the signed revision and applies the same allowlist to every object the update carries. An update that holds an `/ObjStm`, a type 2 entry or a table in the other form is refused. Fixtures: `test/contract/testdata/tender-sample-classic.pdf` and `tender-sample-objstm.pdf`, synthetic tender-shaped inputs that stand in for the Tender renderer until it exists (§14.3).
3. **LT rules pass.** §7.5.3 rules 2 to 6 pass on the output, offline, with the library's bundles and the tenant's public key, else `augment_invalid` (or `cert_revoked` if the evidence shows a revocation).
4. **Size.** The output is at most the input plus `WithMaxDSSSize` (default 1 MiB), else `augment_invalid`.

An augmenter refusal is mapped by its error `code` (§1.10): `revoked` → `cert_revoked` (`ErrSealingUnavailable` for `signer`, `ErrTimestampUnavailable` for `tsa`); `evidence_unavailable` → `ErrRevocationUnavailable`; `bad_input` → `ErrSealingUnavailable`, `reason="augment_invalid"` (the library sent a PDF it had just verified, so this is a defect, not caller input); augmenter unreachable or 5xx after the retry → `ErrRevocationUnavailable`, `reason="augmenter_unavailable"`.

---

## 8. Key Flows

### 8.1 Record seal (`RecordSealer.Record`)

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

Steps (from Tender `Sealer.Record`):

1. Serialise canonically. A marshal error or an integer outside ±2^53 returns `ErrInvalidInput`.
2. Compute the digest and set `SealedAt = clock.Now().UTC()` (§5.4 `Clock`). This is local metadata only; the authoritative signing time is the RFC 3161 timestamp token.
3. Sign with key version `seal.CurrentVersion` (currently `0`, meaning the latest version). The returned version is recorded.
4. Timestamp the **signature**, not the record (the token proves the signature existed at that time).
5. Validate the reply (§7.3 rules 1 to 4). Return the `Seal`.

A failure at 3 returns `ErrSealingUnavailable`. A failure at 4 returns `ErrTimestampUnavailable` **after** a signature was made. The signature is discarded. On any timestamping failure the method returns an error and no `Seal` value (SL-INV-2), so a seal is atomic: a record is either signed and timestamped, or not sealed at all. The adopter must write nothing (Tender LLD §7.4.1 step 9).

### 8.2 PDF seal (`PDFSealer.SealPDF`)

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

Steps:

1. Apply `SealTimeout` to the context.
2. `SealableVersion` once (§7.2): the highest version ≤ `latest_version` with a valid chain. Pin it.
   - **2a.** Record `SealedAt = clock.Now().UTC()` immediately after pinning the key version, the same semantics as record sealing (§8.1 step 2). It is local metadata only; the authoritative timestamp is the RFC 3161 token embedded in the PDF.
3. `Chain` for that version (already read in step 2 and cached). Check that the leaf's public key equals the transit public key for the version, that the leaf is valid now, and that it chains to the signing bundle (§7.2). Any failure is `ErrSealingUnavailable`.
4. Build the attribute string: canonical JSON of `Attributes`.
5. Check limits: PDF size ≤ `WithMaxPDFSize`, `Mark` format and size, each of `SignerName`, `Location`, `Reason` and every `Attributes` key and value ≤ `WithFieldLimit` bytes and free of control characters (§15.2). Then `pdfsign.Open` the input inside a `recover` (SL-OQ-12). A parse failure or a recovered panic returns `ErrInvalidInput` (Tender maps it to its render-unavailable code).
6. Build the visible appearance from `Mark` if present, at the fixed `pades.Mark*` geometry (SL-INV-7).
7. Configure the signature: `ApprovalSignature`, `PAdES_B_T`, SHA-256, name, location, reason, contact, appearance, last page, `Timestamp(TSAURL)`, context. The `keySigner` adapter implements `crypto.Signer`: `Public()` returns the leaf's public key, and `Sign` calls transit with the **pinned** version and refuses any hash other than SHA-256.
8. `doc.Write`. Classify a failure:
   - the signer itself failed → return that error (`ErrSealingUnavailable`);
   - writing failed **after** a signature was made → `ErrTimestampUnavailable`. This relies on the current `pdfsign` implementation, where timestamp acquisition is the only external operation after the signer returns. It is an implementation assumption about a third-party library, not a protocol guarantee, and must be re-checked on every `pdfsign` upgrade;
   - writing failed before any signature → `ErrSealingUnavailable`.
9. **Re-verify the output.** Re-open the written PDF, read the single signature's CMS unsigned attribute `1.2.840.113549.1.9.16.2.14` (signature time-stamp token). The unsigned attributes must hold **exactly one** such attribute: zero or several is `ErrTimestampUnavailable`. Parse the token and check:
   - the token's hash algorithm is SHA-256 and its **message imprint equals SHA-256 of the `SignerInfo` signature value**, so the token provably covers this signature (Tender §16.17 rule 2, without the nonce, §7.4);
   - the status was granted and the token chains to the timestamp bundle at its own time, with the critical `TimeStamping` EKU (rule 3);
   - policy OID, `ESSCertIDv2` and `genTime` skew (§7.3 rule 4).

   Any failure is `ErrTimestampUnavailable`. This is the check that makes `pdfsign`'s own timestamp request trustworthy.
10. **Augment to B-LT** (§7.5.4): send the B-T PDF to the augmenter, which fetches the evidence (§7.5.1) and appends the DSS and VRI (§7.5.2). A revocation is `cert_revoked`; an unavailable augmenter or unobtainable evidence is `ErrRevocationUnavailable`.
11. **Accept the output** (§7.5.4): signed revision byte-identical to the input, one DSS-only update, §7.5.3 LT rules passing offline against the library's bundles and the tenant's key. A failure is `ErrSealingUnavailable` (`augment_invalid`); nothing is returned to the caller.
12. Return `PDFSealed{PDF, KeyVersion, TSAProfile, Level: B-LT, SealedAt}`.

Invariant SL-INV-8: `PDFSealed.TSAProfile` identifies the TSA profile whose configured `TSAURL` was used to obtain the embedded timestamp token, and whose trust bundle step 9 validated it against. In v0 it is always `platform`.

### 8.3 Timestamp request (`tsa.Client`)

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

Steps 1 to 3 of §7.3, with one retry on a network error or a 5xx. A `4xx`, a not-granted status, an imprint or nonce mismatch, or a chain failure is **not** retried (retrying cannot help and a mismatch could indicate tampering).

### 8.4 Verification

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

`Verify(ctx, tenant, seal)`:

0. Require `seal.Version == 1` and an entry for `seal.TSAProfile` in `VerifyOptions.TSA` (in v0 only `platform`, SL-INV-1a), else `ErrInvalidInput`.
1. Recompute `SHA-256(seal.Canonical)` and compare to `seal.Hash` in constant time.
2. Read the public key of `seal.KeyVersion` (`PublicKey`). Require an `*ecdsa.PublicKey` on P-256, else `signature_invalid`. Verify `seal.Signature` over the digest (`ecdsa.VerifyASN1`).
3. Parse `seal.Token`; require `HashedMessage == SHA-256(seal.Signature)` and SHA-256; verify the chain to the profile's `Bundle` at the token's time with the critical `TimeStamping` EKU, and require the token's policy OID to be in the profile's `PolicyOIDs`, else `token_untrusted`. The `genTime` skew rule is not applied (it is a request-time rule, §7.3).
4. Return nil, or `ErrVerification` as a `*sealerr.VerifyError` with a reason (`hash_mismatch`, `signature_invalid`, `imprint_mismatch`, `token_untrusted`, `key_unavailable`).

`key_unavailable` (the key service cannot be reached, or the version's public key no longer exists) is distinct from the other reasons, so an adopter does not report a sealed record as tampered because of an outage.

**Offline verification.** With `transit.Client` as the `PublicKeySource`, `Verify` needs OpenBao. With `transit.NewArchiveKeySource` (§5.3) it needs no network: the public key or certificate for each version comes from an archive, and the bundles are files. The archive is also what keeps evidence verifiable after Platform destroys a tenant key or raises `min_available_version` (SL-OQ-16).

### 8.5 Anchor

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

`Anchor(ctx, digest)` requires exactly 32 bytes, else `ErrInvalidInput`. It runs §7.3 with the digest as the imprint and returns the token, serial number (decimal string), time and TSA profile (§4.5).

### 8.6 PDF verification (`pades.Verifier.VerifyPDF`)

`VerifyPDF(ctx, tenant, keyVersion, pdf)`:

1. Refuse a PDF larger than `WithMaxPDFSize` and open it inside a `recover`: `ErrInvalidInput`.
2. Require **exactly one** signature field with a value. Several signatures, or none, is `ErrVerification` (`signature_invalid`).
3. **Coverage.** The signature's `/ByteRange` must be `[0, a, b, c]` with `a` the start of `/Contents`, `b` its end, and `b + c` equal to the end of the **signed revision** (its `%%EOF`): the signature covers every byte of that revision except its own `/Contents` hole. After it, the file may contain **at most one** incremental update, and only the DSS-only content of §7.5.2 (§7.5.3 rule 1). Anything else is `ErrVerification` (`signature_invalid`). This stops shadow attacks and content appended after signing. Without a DSS revision the PDF is B-T and is refused unless `AcceptBT` is set.
4. Verify the CMS signature over the covered bytes (`digitorus/pkcs7`), SHA-256 only.
5. **Signer binding.** Read the tenant's public key for `keyVersion` from the `PublicKeySource`; the CMS leaf certificate's public key must equal it, else `signature_invalid`. An unreachable key source is `key_unavailable`.
6. **Signing chain.** When `SigningBundle` is set, the leaf must chain through the embedded certificates, the DSS certificates and the bundle's intermediates to a bundle root at the token's `genTime`, else `ErrVerification` (`cert_untrusted`).
7. **Timestamp.** Exactly one signature time-stamp token; imprint equals SHA-256 of the signature value (`imprint_mismatch`); chain to the profile's `Bundle` at its own time with the critical EKU, and the token's policy OID in the profile's `PolicyOIDs` (`token_untrusted`).
8. **Long-term validation** (§7.5.3): chains and revocation evidence from the DSS, at `T`, with no network call (`cert_revoked`, `revocation_missing`). Skipped only for a B-T PDF accepted through `AcceptBT`, which then uses the step 6 and 7 checks alone.
9. Return a `VerifyResult` with the dictionary fields, the parsed `Attributes`, the token time, `Level` and `ValidatedAt`.

#### 8.6.1 Clarifications (implementation delta #30)

| Case | Rule |
|---|---|
| Step order | Step 7 (timestamp) runs before step 6 (signing chain), because the chain is checked at the token's `genTime`; reasons are unchanged |
| Covered bytes altered | A signed digest that no longer matches the covered bytes is `hash_mismatch`; any other CMS failure is `signature_invalid` |
| Several TSA profiles | **v0 only:** the token is tried against each configured profile in name order and the first that accepts it wins; if none does, the first profile's error is returned. SL-OQ-14 will make the expected profile an explicit input |
| Field limits | At verification, `WithFieldLimit` applies to `Name`, `Location` and `Reason`; `ContactInfo` must be a JSON object of strings. Either violation is `ErrInvalidInput`. At sealing, the limit still applies to **each `Attributes` key and value** (§8.2 step 5) |
| No signing bundle | The signer chain and its revocation evidence are not checked; the TSA chain always is. `pades.NewVerifier` refuses a nil `SigningBundle` in `staging` and `prod` (§4.4) |
| Unusable evidence | OCSP `unknown`, or evidence that is stale, SHA-1/MD2/MD5 signed, from a responder without `id-kp-OCSPSigning`, or outside the certificate's validity, counts as no evidence: `revocation_missing`. The verifier rejects SHA-1 itself, because `x/crypto/ocsp` only reports the algorithm (delta #24) |
| Revocation after T | A certificate revoked after `T` for a reason other than `keyCompromise` or `cACompromise` is valid at `T`, and its evidence is accepted |
| CRL window | Intermediates only; `thisUpdate ≤ T < nextUpdate`, or `thisUpdate ≥ T` |
| Truncated PDF | A truncated file that the reader recovers carries no signature: `signature_invalid`, not `ErrInvalidInput` |
| Malformed signature parts | A malformed `/Contents`, an unsupported digest or a second token is `signature_invalid`. The signature dictionary's key for `Contact` is `/ContactInfo` |

### 8.7 Anchor verification (`Verifier.VerifyAnchor`)

`VerifyAnchor(ctx, digest, a)` requires a 32-byte digest (`ErrInvalidInput`), an entry for `a.TSAProfile` in `VerifyOptions.TSA`, a token whose imprint equals `digest` with SHA-256 (`imprint_mismatch`), whose serial and `genTime` equal `a.Serial` and `a.At` (`token_untrusted`), and whose chain (to the entry's `Bundle`), EKU and policy OID (in the entry's `PolicyOIDs`) pass at the token's time (`token_untrusted`). It needs no key source.

---

## 9. Concurrency, Consistency, and Failure Handling

### 9.1 Concurrency model

All clients are safe for concurrent use. The token and the chain cache are guarded by a mutex held only around the map and token reads, never across a network call. Concurrent first reads of the same chain, and concurrent logins, collapse into one call through `singleflight` (SL-OQ-11, resolved).

### 9.2 Idempotency

A seal is **not** idempotent: each call signs again and obtains a new timestamp, so two calls over the same bytes give two different `Seal`s. The adopter guards against duplicate sealing with its own idempotency key (Tender LLD §7.4.2 step 5). The library offers no cache of seals.

### 9.3 Failure scenarios

| Scenario | Library behaviour | Adopter's expectation |
|---|---|---|
| OpenBao unreachable or refuses | `ErrSealingUnavailable`; metric `outcome="error"`, `reason` per §11.2 | Answer 503, write nothing |
| OpenBao answers an unversioned signature | `ErrSealingUnavailable` | Same |
| Latest key version has no chain in KV yet (rotation in progress) | PDF seal uses the previous version that has one (§7.2); no error | None |
| No key version has a valid chain | `ErrSealingUnavailable`, `reason="no_chain"` | Answer 503; page Platform (§20) |
| Sealing certificate expired or not trusted by the signing bundle | `ErrSealingUnavailable`, `reason="cert_expired"` or `"cert_untrusted"` | Answer 503; page Platform |
| Timestamp service unreachable | `ErrTimestampUnavailable` after one retry | Answer 503, write nothing |
| Timestamp reply not granted, imprint or nonce wrong, wrong policy, `genTime` outside the skew | `ErrTimestampUnavailable`, no retry | Same |
| Token does not chain to the bundle | `ErrTimestampUnavailable` | Same; check bundle rotation (§20) |
| Signature made, timestamp failed | The signature is dropped and the error returned (SL-INV-2) | Retry the whole operation; the discarded signature has no effect |
| Context deadline exceeded or cancelled | The in-flight call is cancelled; the error wraps the kind of the step in progress **and** `ctx.Err()`; `reason="timeout"` or `"canceled"` | Same |
| Panic in `pdfsign` on a malformed PDF | Recovered at the `internal/adapter/pdf` boundary and returned as `ErrInvalidInput`; stack logged without PDF bytes (SL-OQ-12, resolved; not in the Tender code) | Reject the input |
| Augmenter unreachable, or it cannot obtain evidence | `ErrRevocationUnavailable` after one retry; `reason="augmenter_unavailable"` or `"revocation_unavailable"`; nothing returned | Answer 503, write nothing; Platform incident |
| Augmenter output changes the signed revision, adds non-DSS content or carries invalid evidence | `ErrSealingUnavailable`, `reason="augment_invalid"`, no retry | Answer 503; Platform investigates the augmenter |
| A certificate in either chain is revoked or `unknown` | `ErrSealingUnavailable` (signer chain) or `ErrTimestampUnavailable` (TSA chain), `reason="cert_revoked"`, no retry | Answer 503; page Platform Security |
| Public key of a version no longer readable (key destroyed or trimmed) | `Verify` and `VerifyPDF` return `key_unavailable` | Verify with the archive key source (SL-OQ-16) |
| Bad configuration | Constructor error at startup | Pod fails to start |

### 9.4 Consistency guarantees

| ID | Guarantee |
|---|---|
| SL-INV-1 | A returned `Seal` satisfies hash and imprint equalities (§4.1) |
| SL-INV-2 | **No partial output.** A returned `Seal` or `PDFSealed` has a valid signature **and** a trusted timestamp, and a returned `PDFSealed` is also complete B-LT (§7.5). A signature without a timestamp, or a PDF without its DSS, is never returned |
| SL-INV-3 | **Misconfiguration is a startup error.** An empty trust bundle, a template without `{tenant_id}`, or a missing address never reaches a runtime seal |
| SL-INV-4 | **One key version per operation.** The version that signs is the version whose chain is embedded and whose number is returned |
| SL-INV-5 | **Only digests go to the key service and the TSA.** Transit and the TSA receive digests, never the record or PDF. The only component that receives a whole PDF is the augmentation service (SL-D-7), and only the B-T PDF |
| SL-INV-13 | **The augmenter is not trusted.** A returned `PDFSealed` has a signed revision byte-identical to what the library signed, and its DSS passed the library's own LT verification (§7.5.4) |
| SL-INV-6 | **No private key material in process memory.** The library holds no `crypto.PrivateKey` (the test CA in `sealtest` is excluded and test-only) |
| SL-INV-7 | **Mark placement is a compatibility contract.** The visible mark's size, position and last-page rule match Tender byte for byte; changing them is a breaking change (§7.4, SL-P5) |
| SL-INV-8 | **The recorded TSA profile is the one used.** `PDFSealed.TSAProfile` names the profile whose `TSAURL` obtained the embedded token and whose bundle verified it (§8.2) |
| SL-INV-9 | **The PDF signer is the tenant's key.** A returned `PDFSealed`, and a PDF that `VerifyPDF` accepts, is signed by a certificate whose public key equals the tenant's transit public key for the recorded version, and which chains to the signing bundle where one is configured (§7.2, §8.6) |
| SL-INV-10 | **Every timestamp covers what it claims.** A record-seal token's imprint is SHA-256 of `Signature`; a PDF token's imprint is SHA-256 of the CMS signature value; an anchor's imprint is the anchored digest. Checked at seal time and at verification (§7.3, §8.2, §8.6, §8.7) |
| SL-INV-11 | **A sealed PDF has nothing after its signature except its DSS.** The signature covers its whole revision except `/Contents`, and at most one later incremental update exists, holding only the catalog's `/DSS` entry, the DSS and VRI dictionaries and their streams (§7.5.2, §7.5.3, §8.6) |
| SL-INV-12 | **Production PDFs are B-LT.** Every PDF `SealPDF` returns carries, in its DSS, every non-root certificate's revocation evidence from its issuer, produced no earlier than 60 s before the signature time for both leaves, and passes §7.5.3 offline (SL-D-6) |

### 9.5 Operational invariants

The library never retries a `sign` call after a response arrived (a repeated sign would produce a different but equally valid signature, and a duplicate wastes a key-service call). A retry happens only on a transport error before any response, or after a `403` and one re-login (§6.3), and never more than `Retries` times in total.

---

## 10. Security

### 10.1 Trust boundary

| Boundary | Trust |
|---|---|
| Adopter → library | In-process. The caller is trusted to pass the right tenant id. The library cannot check authorization (§2.2) |
| Library → OpenBao | Workload identity (Kubernetes auth, ServiceAccount token) over **TLS terminated by OpenBao itself**, server CA pinned (`OPENBAO_CA_FILE`); no sidecar on the OpenBao servers (SL-D-8). The role may `sign` and read keys and the chain path. It may not export, rewrap or delete (Tender LLD §16.16 item 3) |
| Library → timestamp service | Istio mTLS (STRICT) sidecar to sidecar; the TSA's `AuthorizationPolicy` admits only adopter ServiceAccounts (SL-D-8). No user identity. Reply integrity rests on the library's token checks (§7.3), not on the transport |
| Library → augmentation service | Istio mTLS (STRICT) between the adopter's sidecar and the augmenter's; the augmenter's `AuthorizationPolicy` admits only adopter ServiceAccounts. The library sends plain HTTP to its own sidecar (`MeshMTLS`). In-cluster only. The service receives the B-T PDF and returns B-LT; its output is checked, never trusted (§7.5.4). It holds no key |
| Augmentation service → Platform PKI | Only URLs under Platform's prefixes (its configuration plus egress policy). Responses are trusted only through their signatures |
| Timestamp token | Trusted only if it chains to the configured bundle (§7.3) |
| Key service | Trusted to hold the private key and return signatures. A compromised key service can forge seals: this is Platform's boundary |

### 10.2 Threat notes

| Threat | Control |
|---|---|
| Forged timestamp reply | Imprint, nonce and chain checks; reply content type checked |
| Replay of an old timestamp reply | Fresh random nonce per request |
| Swapped key version | Version pinned and returned; the PDF chain is read for the same version |
| Tampered PDF after sealing | CMS signature covers the PDF byte ranges; `VerifyPDF` re-checks |
| Tenant confusion (sealing under another tenant's key) | Key name derives from the tenant id; the adopter must pass the right id. Platform's per-tenant policy limits blast radius where it can |
| Token theft from memory | Token is memory-only, never logged; short lease; role has no export right |
| Token or ServiceAccount JWT read in transit by a compromised proxy | OpenBao TLS terminates in OpenBao, not in a sidecar (SL-D-8) |
| Unauthorized use of the TSA to obtain platform-signed timestamps | Istio `AuthorizationPolicy` on the TSA (SL-D-8) |
| Algorithm downgrade | The PDF signer refuses any hash other than SHA-256; v0 supports one key type, checked on the `keys` response and on every public key read |
| PDF signed with a foreign certificate plus a genuine platform timestamp | `VerifyPDF` requires the leaf key to equal the tenant's transit key for the version, and the leaf to chain to the signing bundle (SL-INV-9) |
| Shadow attack or content appended after signing | `/ByteRange` covers the signed revision; only one DSS-only update may follow, checked object by object (SL-INV-11) |
| Content smuggled into the DSS update (a changed page, form field or annotation) | The revision checker allows only the catalog's new `/DSS` entry and the DSS and VRI objects (§7.5.3 rule 1) |
| Certificate-driven request to an arbitrary host (SSRF) through AIA or CDP URLs | The augmenter's URL prefix configuration and egress network policy (§7.5.1 rule 5) |
| Augmenter alters the document or injects content | Byte-prefix check of the signed revision and the DSS-only revision checker (§7.5.4) |
| Tender documents exposed by the augmenter | No persistence, no bodies in logs or traces, in-memory only, network policy limits callers to adopter namespaces (§1.10) |
| Stale "good" evidence from before a revocation | OCSP `producedAt ≥ T − 60 s` for both leaves (§7.5.1); no OCSP cache; key-compromise revocations fail at any date (§7.5.1, §7.5.3) |
| Forged OCSP response or CRL | Signature by the issuer or a delegated responder it issued; no SHA-1; the transport is not trusted |
| Timestamp over other data placed in a PDF | Imprint re-checked against the signature value (SL-INV-10) |
| Intermediate CA acting as a trust anchor | Roots and intermediates kept in separate pools (`trust.Bundle`, §4.4) |
| TSA with a wrong clock | `genTime` within `MaxClockSkew` of the local clock at request time (§7.3 rule 4) |
| Forged sealing chain written to KV | Signing bundle check at seal time (§7.2) |
| Cross-use of one tenant key for records and PDFs | A record digest is SHA-256 of RFC 8785 JSON; a PDF digest is SHA-256 of DER signed attributes. Neither encoding can be made to equal the other, so one signature cannot be replayed as the other. Domain-separated keys are not needed in v0 |

### 10.3 Logging rules

The library logs through the `platform-gincommon` logger (`pkg/logger`, SL-D-3), injected with an `Option` and defaulting to a no-op. It never creates its own logger and imports no logging package. It **never** logs: signatures, digests of record content, tokens, OpenBao tokens, certificates' subject details beyond serial and issuer, PDF bytes, `Attributes` values, or request bodies. Log fields are limited to `operation`, `outcome`, `reason`, `key_version`, `duration_ms`, a certificate's serial and issuer, and, at debug level only, `tenant_id`. A recovered `pdfsign` panic logs its stack trace, never its input.

### 10.4 Supply chain

`govulncheck` is a blocking gate. `digitorus/*` modules are pinned and reviewed on each bump, because they parse untrusted PDF and CMS input. Fuzz targets for the PDF open and token parse paths are part of §14.

### 10.5 Certificates for transit-held keys (CSR)

OpenBao transit has no CSR endpoint (confirmed 2026-12-10); CSR generation exists only in the PKI engine, for keys PKI holds itself. So a certificate for a key that lives in transit, whether a tenant sealing key or the TSA key, is requested like this:

1. Read the key version's public key from transit `keys/<name>`.
2. Build the CSR with Go's `x509.CreateCertificateRequest`, passing a `crypto.Signer` whose `Public()` returns that key and whose `Sign` calls transit `sign` with `prehashed: true`, `hash_algorithm: sha2-256` and the pinned `key_version`. `transit.Client.CryptoSigner` (§5.3) is that signer, the same adapter as the PDF signer's `keySigner`. The CSR's self-signature proves possession of the key without the key leaving OpenBao.
3. Submit the CSR to the issuing CA's PKI `sign` endpoint (Sealing Intermediate for sealing keys, TSA Intermediate for the TSA key) with a role that fixes the key usage and extended key usage: `digitalSignature` for sealing certificates; `digitalSignature` plus a critical `id-kp-timeStamping` for the TSA, with AIA and CDP as SL-D-6 requires.
4. Check that the issued certificate's public key equals the transit public key, then write the chain to KV (sealing keys, §7.2) or to the TSA's certificate-chain configuration.

This runs in Platform's provisioning job, under Platform's role, never in an adopter. An adopter's role may also call transit `sign`, but `CryptoSigner` gives it nothing it cannot already do, so exposing the helper widens no permission.

---

## 11. Observability

The library follows the Enterprise Platform Observability Standard as implemented by `platform-gincommon` and applied by `platform-audit`. Adopters in any domain use it with identical meaning, so every metric is **Tier 1** (`platform_*`). The library has no domain or service of its own.

### 11.1 SLO (per adopter)

| SLI | Target | Measured by |
|---|---|---|
| Seals returned without an error | 99.9 % / 30 d, excluding declared Platform outages of OpenBao or the timestamp service | `platform_sealing_operations_total` outcome ratio |
| Record seal latency | p95 ≤ 2.5 s | `platform_sealing_duration_seconds{operation="record"}` |
| PDF seal latency | p95 ≤ 5 s | `platform_sealing_duration_seconds{operation="pdf"}` |

The numbers derive from the Tender per-call budgets (sign 1 s, timestamp 2 s, each with one retry) and are **proposed** (SL-OQ-5). The SLO is the adopter's: a service-level objective belongs to the service that exposes the user route.

### 11.2 Prometheus metrics (proposed, not yet registered)

**Identity.** Every metric carries `domain`, `service`, `environment` as const labels. They come from `gincommon.MetricsConstLabels()`, so the library neither reads `APP_ENV` nor defines its own identity (SL-D-3). Collectors are built with the `gincommon` constructors (`NewCounterVec`, `NewGaugeVec`, `NewHistogramVec`) against `gincommon.MetricsRegisterer()`, never with `prometheus.New*` directly.

**Shared metrics first.** Where an existing registry metric already means what the library measures, it emits that one:

| Signal | Shared metric | Notes |
|---|---|---|
| Call latency and outcome of OpenBao, the timestamp service and the augmenter | `platform_dependency_request_seconds{dependency="openbao"\|"tsa"\|"augmenter", operation, outcome}` | Registry status Proposed at the time of `platform-audit` rev 1.0; check before use |
| A call left for retry | `platform_retry_total{operation, ...}` | Approved at that time; label set to be checked |
| Library version | `platform_library_info{library="platform-sealing"}` | Shared by every platform library |

**Library-specific metrics (names proposed; need governance ratification, SL-OQ-5).** Labels come only from the registry's existing vocabulary (`operation`, `outcome`, `reason`).

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `platform_sealing_operations_total` | Counter | `operation` (`record`, `pdf`, `stamp`, `anchor`, `verify`, `verify_pdf`, `verify_anchor`), `outcome` (`ok`, `error`), `reason` | One per call |
| `platform_sealing_duration_seconds` | Histogram | `operation` | Wall time of one operation |
| `platform_sealing_chain_cache_entries` | Gauge | — | Cached `tenant/version` chains |

`reason` values: `key_service` (OpenBao refused or unreachable), `no_chain`, `cert_expired`, `cert_untrusted`, `cert_revoked`, `revocation_unavailable`, `revocation_missing`, `augmenter_unavailable`, `augment_invalid`, `timestamp_unreachable`, `timestamp_refused` (not granted, imprint, nonce, policy or skew), `timestamp_untrusted` (chain or EKU), `invalid_input`, `timeout`, `canceled`, `hash_mismatch`, `signature_invalid`, `imprint_mismatch`, `token_untrusted`, `key_unavailable`. All are bounded. No tenant id, key name or tender id is ever a label.

If `InitMetrics` is never called, every collector is a no-op: sealing works, nothing is exported. Registration is fail-soft: a name already registered with a different shape disables that collector and returns a `RegistrationWarning`; startup never fails.

### 11.3 Registry and governance

New `platform_sealing_*` entries go into the library-local registry and then through the observability governance process, as `platform_audit_*` did. Until ratified they are `Proposed`: no alert depends on them, and any reference rule sits in a `*.proposed` group.

### 11.4 Alerts and runbooks (proposed)

| Alert | Condition | Runbook |
|---|---|---|
| `PlatformSealingKeyServiceFailing` | `reason="key_service"` rate > 50 % over 5 min | Check OpenBao health, the adopter's role and token renewal |
| `PlatformSealingTimestampFailing` | `reason=~"timestamp_.*"` rate > 50 % over 5 min | Check the timestamp service, egress, and the trust bundle |
| `PlatformSealingNoChain` | any `reason="no_chain"` | No key version of a tenant has a valid certificate in KV: Platform onboarding did not finish |
| `PlatformSealingAugmentFailing` | `reason=~"augmenter_unavailable\|revocation_unavailable"` rate > 50 % over 5 min | Check the augmentation service, its view of the OpenBao PKI OCSP responder and Root CRL, and egress |
| `PlatformSealingAugmentInvalid` | any `reason="augment_invalid"` | The augmenter returned output the library rejected: Platform investigates the augmenter (configuration drift, version change, or compromise) |
| `PlatformSealingCertRevoked` | any `reason="cert_revoked"` | A sealing, TSA or intermediate certificate is revoked: Platform Security incident |
| `PlatformSealingCertProblem` | any `reason=~"cert_expired\|cert_untrusted"` | A sealing certificate expired or does not chain to the signing bundle: Platform rotation or bundle distribution is late |
| `PlatformSealingTokenUntrusted` | any `reason="timestamp_untrusted"` | The authority's certificate rotated and the bundle was not updated |

### 11.5 Tracing

Each public call creates a client span (`sealing.record`, `sealing.pdf`, `sealing.stamp`, `sealing.anchor`, `sealing.verify`, `sealing.verify_pdf`, `sealing.verify_anchor`) from `gincommon.NewTracer("platform-sealing")` and records failures with `gincommon.RecordSpanError`, with child spans for the transit, timestamp and augmenter calls. Attributes: `key_version` and `outcome` only. No tenant id, no digest.

---

## 12. Configuration

The library takes explicit `Config` structs. `pkg/config.FromEnv()` is an **optional** convenience that fills them from environment variables, so an adopter can keep its existing names.

| Variable | Used by | Status |
|---|---|---|
| `OPENBAO_ADDR` | `transit.Config.Addr` | Exists in Tender (LLD §16.16). `https://` outside local environments (SL-D-8) |
| `OPENBAO_CA_FILE` | `transit.Config.CAFile` | Proposed (SL-D-8). Required outside local environments |
| `TRANSIT_MOUNT` | `transit.Config.Mount` | Exists in Tender |
| `TRANSIT_SEALING_KEY_TEMPLATE` | `transit.Config.SealingKeyTemplate` | Exists in Tender |
| `TSA_URL` | `tsa.Config.URL`, `pades.Config.TSAURL` | Exists in Tender. `http://<tsa-service>/api/v1/timestamp` in mesh environments (SL-D-8) |
| `TSA_MESH_MTLS` | `tsa.Config.MeshMTLS`, `pades.Config.TSAMeshMTLS` | Proposed (SL-D-8). `true` in every mesh environment |
| `TSA_TRUST_BUNDLE_FILE` | — | Exists in Tender. **Replaced** by the two variables below; `FromEnv` accepts it for one minor release as the roots file and logs a deprecation warning |
| `TSA_TRUST_BUNDLE_ROOTS_FILE`, `TSA_TRUST_BUNDLE_INTERMEDIATES_FILE` | `trust.LoadBundle` (timestamp bundle) | Proposed. Platform `root.pem` and TSA `intermediate.pem` (SL-D-1) |
| `SEALING_TRUST_BUNDLE_ROOTS_FILE`, `SEALING_TRUST_BUNDLE_INTERMEDIATES_FILE` | `trust.LoadBundle` (signing bundle) | Proposed (SL-OQ-3). Required in `staging` and `prod` |
| `TSA_POLICY_OID` | `tsa.Config.PolicyOID`, `pades.Config.TSAPolicyOID`; first entry of `TSATrust.PolicyOIDs` for `platform` | Proposed. Platform supplies it per environment (SL-OQ-1). The only OID requested and checked at seal time |
| `TSA_PREVIOUS_POLICY_OIDS` | Further entries of `TSATrust.PolicyOIDs` for `platform` | Proposed. Optional, comma-separated. Earlier policy OIDs, kept for the retention period so older evidence still verifies; never used at seal time |
| `TSA_MAX_CLOCK_SKEW` | `MaxClockSkew` | Proposed. Default `5m` |
| `TRANSIT_TIMEOUT`, `TRANSIT_RETRIES`, `TSA_TIMEOUT`, `TSA_RETRIES` | `Config.Timeout`, `Config.Retries` | Proposed. Defaults below |
| `SEALING_MAX_PDF_BYTES`, `SEALING_MAX_MARK_BYTES`, `SEALING_FIELD_LIMIT_BYTES` | `pades` options | Proposed. Defaults 64 MiB, 512 KiB, 256 |
| `AUGMENTER_URL` | `augment.Config.URL` | Proposed. Platform supplies it per environment, for example `http://platform-pades-augmenter.<ns>.svc.cluster.local:8080/v1/extend` (SL-OQ-22). Required |
| `AUGMENTER_MESH_MTLS` | `augment.Config.MeshMTLS` | Proposed. `true` in every mesh environment; an `http` URL is refused at startup outside local environments unless it is set |
| `AUGMENTER_TIMEOUT`, `AUGMENTER_RETRIES` | `augment.Config` | Proposed. Defaults `3s`, `1`. PKI URL prefixes are the augmenter's configuration, not the library's |
| `TRANSIT_SEALING_CHAIN_PATH_TEMPLATE` | `transit.Config.ChainPathTemplate` | **Proposed name.** Tender has the field `ChainPathTemplate` in its adapter config; confirm its env name in Tender before adopting |
| `OPENBAO_AUTH_ROLE`, `OPENBAO_TOKEN_FILE` | `transit.Config` | **Proposed names.** Confirm against Tender |
| `SEALING_SEAL_TIMEOUT` | `pades.Config.SealTimeout` | Proposed |

Defaults: transit 1 s and one retry, timestamp 2 s and one retry, augmenter 3 s and one retry, PDF seal 12 s, clock skew 5 min. The mark geometry is not configuration (SL-INV-7). At approval the adopter passes tighter per-call timeouts through the context (Tender: sign 600 ms, timestamp 1.6 s).

---

## 13. Versioning, Release and CI

### 13.1 Versioning

SemVer. `v0.x` while the API settles with the first adopter (the Tender Service). `v1.0.0` once the Tender Service has run it in production for 30 days and an API review by Platform and one other prospective adopter has signed off. (The earlier "two services in production" rule could never be met while no second adopter exists, §18.2.) Breaking changes after v1 require `/v2` per Go module rules.

**Sealed formats are frozen from `v0.1.0`, whatever the module version.** The `Seal` and `Anchor` fields and JSON names (§4.1, §4.5), the canonical form, the PAdES profile, the mark geometry and the `Contact` attribute canonicalisation are part of the evidence, not just the API. A Go API change is allowed in a `v0` minor release; a change that alters sealed bytes for the same input is not, and requires a new `Seal.Version` (SL-P5).

### 13.2 CI

Mirrors `platform-audit`:

| Gate | Make target | Detail |
|---|---|---|
| Module hygiene | `tidy`, `mod-verify`, `toolchain-check` | `go.mod` tidy for the root, `test/` and `tools/`; pinned toolchain |
| Format, vet, lint | `fmt-check`, `vet`, `lint`, `arch-lint` | `golangci-lint`, `go-arch-lint` with the §3.2 rules |
| Diagram drift | `docs-check` | Every `docs/architecture/mermaid/*.mmd` embedded byte-identically in `ARCHITECTURE.md` |
| Observability standard | `metrics-lint` | Collectors vs registry entry; generated `metric-registry.md` up to date |
| Tests | `test-ci` | Unit with `-race`, integration (OpenBao container), contract (§14.3); coverage gate ≥ 98 % in `pkg/*` (without `pkg/sealtest`, delta #59) and `internal/core/...` |
| Fuzz | `fuzz-smoke` | 30 s each on PDF open and token parse |
| Vulnerabilities | `vuln-check` | `govulncheck`, blocking |
| Release | — | Tag → GitHub release with a CHANGELOG section |

### 13.3 Distribution

A Go module, fetched with `go get github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing@v0.x`. No image is published. `cmd/sealverify` (SL-OQ-8, from `v0.2`) is a CI and operator tool, not a service.

---

## 14. Testing Strategy

### 14.1 Unit tests (`test/unit`, no Docker)

Canonicalisation vectors (RFC 8785 appendix cases, plus HTML characters not escaped); digest handling; key-template validation; transit response parsing (every malformed shape of §7.1); chain parsing; timestamp reply validation (not granted, wrong hash, wrong nonce, wrong chain, non-critical EKU, wrong policy, `ESSCertIDv2` mismatch, `genTime` outside skew); `trust.LoadBundle` refusals (intermediate in roots file, self-signed in intermediates file); `Canonical` integer-range rule; `Seal` JSON round trip; sealable-version selection; error-kind mapping; the PDF failure classification of §8.2 step 8; retry rules (§8.3, §9.5); metric label bounds.

### 14.2 Integration tests (`test/integration`)

An OpenBao container (dev mode with the transit and KV engines enabled) with a real ECDSA P-256 sealing key and a test chain; a fake timestamp authority from `sealtest`. Cases: record seal and verify; PDF seal through the real EU DSS augmenter container and `VerifyPDF`; key rotation mid-life (an old seal still verifies against its recorded version, a new seal uses the new version); rotation **before** the new chain is written (PDF seals keep using the previous version, then switch); expired sealing certificate; token renewal and `403` re-login; chain-cache behaviour; OpenBao and timestamp outages; verification through the archive key source with OpenBao stopped.

### 14.3 Contract tests (`-tags=contract`)

1. **Golden fixtures from the Tender Service**: a set of sealed records and sealed PDFs the Tender Service produced, verified with the library's `Verify` and `VerifyPDF`. They prove the library reads existing evidence (SL-P5).
2. **Byte-compat fixtures**: given a fixed key, a fixed clock and a fixed timestamp response, the library's output for the tender sample inputs (`tender-sample-classic.pdf`, `tender-sample-objstm.pdf`) and the canonical record vectors is frozen at `v0.1.0` and must not change afterwards (canonical bytes always; for PDFs, the **signed revision** up to the fields `pdfsign` randomises, listed in the test; the DSS revision is excluded, SL-D-6). Tender's legacy output is not the reference (SL-P5).
4. **Interoperability**: a B-LT PDF from the library opens in Adobe Acrobat as an LTV-enabled valid signature when the test root is trusted, and passes an independent ETSI validator (for example the EU DSS demonstration library) at the B-LT level. This pins the VRI key computation (§7.5.2).
3. The OpenBao request shape (§7.1) is checked against a recorded transcript of the Tender adapter's calls.

### 14.4 Fuzz tests

`FuzzOpenPDF` and `FuzzParseToken` must not panic or hang on arbitrary input. Findings go into the corpus.

### 14.5 Canonical tests (do not break)

| Test | Pins |
|---|---|
| `TestSeal_NoPartialOutput` | SL-INV-2: a timestamp failure after a signature returns no `Seal` |
| `TestSeal_OnlyDigestLeaves` | SL-INV-5: the fake transit server asserts the request holds 32 bytes only |
| `TestPDF_PinsKeyVersion` | SL-INV-4: rotation during a seal cannot mix versions |
| `TestTSA_RejectsWrongNonce`, `TestTSA_RejectsWrongImprint`, `TestTSA_RejectsUntrustedChain` | §7.3 rules 1 to 3 |
| `TestPDF_TimestampReverified` | §8.2 step 9 |
| `TestVerify_OutageIsNotTamper` | `key_unavailable` is distinct from `signature_invalid` |
| `TestLogs_NoSecrets` | §10.3: a log capture for every flow contains no signature, token or PDF byte |
| `TestStartup_EmptyBundleRefused` | SL-INV-3 |
| `TestVerifyPDF_ForeignCertRejected` | SL-INV-9: a PDF signed with a test-CA certificate not matching the tenant key fails, even with a genuine token |
| `TestVerifyPDF_IncrementalUpdateRejected` | SL-INV-11: a second incremental update, or one that is not DSS-only, fails |
| `TestPDF_TimestampImprintChecked` | SL-INV-10: a token over other data placed in the PDF fails at seal and at verify |
| `TestPDF_RotationWithoutChainUsesPrevious` | §7.2 sealable version |
| `TestPDF_ExpiredCertRefused` | §7.2 validity |
| `TestTrust_IntermediateIsNotAnchor` | §4.4: a chain ending at the intermediate alone fails |
| `TestCanonical_LargeIntegerRefused` | §4.1 canonical input rules |
| `TestPDF_PanicRecovered` | SL-OQ-12 |
| `TestPDF_IsBLT` | SL-INV-12: every sealed PDF has a DSS with evidence for every non-root certificate |
| `TestPDF_OCSPProducedBeforeTRefused` | §7.5.1 rule 1 freshness |
| `TestPDF_RevokedSignerRefused`, `TestPDF_RevokedTSARefused` | §7.5.1 rule 3 |
| `TestPDF_AugmenterOutageWritesNothing` | SL-INV-2 with `ErrRevocationUnavailable` |
| `TestPDF_AugmenterAlteredSignedRevisionRejected`, `TestPDF_AugmenterExtraObjectRejected`, `TestPDF_AugmenterMissingEvidenceRejected` | SL-INV-13, §7.5.4 |
| `TestVerifyPDF_LTOfflineAfterExpiry` | §7.5.3: verifies with no network after every certificate has expired |
| `TestVerifyPDF_DSSUpdateWithPageChangeRejected` | SL-INV-11: a DSS update that also changes a page fails |
| `TestVerifyPDF_BTRefusedUnlessAccepted` | §7.5.3 `AcceptBT` |

### 14.6 `pkg/sealtest` contract

The fakes implement the same wire as §7, so an adopter's test and the library's own tests exercise one code path.

---

## 15. Privacy and Data Handling

### 15.1 Data the library touches

| Data | Where it goes | Retention in the library |
|---|---|---|
| Record bytes or PDF bytes | In memory for one call; the B-T PDF is also sent to the augmentation service (SL-D-7), which keeps it in memory for one call only; the record's canonical bytes are returned in `Seal.Canonical`, which the adopter stores | None (released after the call) |
| Digest (32 bytes) | Sent to OpenBao | None |
| Signature, token | Returned to the caller | None |
| Tenant id | Used to name keys | In cache keys of the chain map (an id, not personal data) |
| `SignerName`, `Location`, `Reason`, `Attributes` | Written into the PDF permanently | None in the library |
| Certificates | Cached chains | Process life |

### 15.2 Rules

1. **PDF metadata is permanent.** A signature dictionary cannot be edited after signing, so anything written there outlives the data subject's erasure request. Adopters must pass **opaque identifiers** (UUIDs), never names, e-mail addresses or free text, in `SignerName`, `Location` and `Attributes` (Tender does this: approver id, department id, role level, authentication time and an image hash).
2. The library cannot enforce rule 1 on free text. It rejects values longer than a configured bound (`WithFieldLimit`, default 256 bytes per field) and values containing control characters.
3. The visible mark image is the adopter's responsibility (Tender: the approver's stored signature image). It is embedded permanently.
4. The library holds no personal data of its own and stores nothing.
5. **Sealed records are permanent too.** `Seal.Canonical` is the signed record: erasing any part of it breaks verification. Adopters seal records that hold **opaque identifiers and hashes only**, never names, e-mail addresses or free text; personal data stays in ordinary, erasable rows that the sealed record references by id. Whether any existing Tender record schema breaks this rule is SL-OQ-19.

---

## 16. Open Questions and Sign-off Register

Rev 1.0 gives a recommended answer for every item. An item marked **Resolved** is closed in this LLD and needs only the listed action. **Recommended** means the answer is proposed here and closes when the owner confirms. **Deferred** means not in v0, with the event that reopens it.

### 16.1 Open

| ID | Question | Owner | Recommended answer | Closes when |
|---|---|---|---|---|
| SL-OQ-2 | The OpenBao transit mount, per-tenant key name pattern, KV chain path pattern and layout, who writes the chain on onboarding and rotation, and the adopter policy (Tender open item B7) | Platform | **Recommended.** Mount: a dedicated `transit-sealing`, separate from the erasure mount (SL-D-2), so policies cannot overlap. Key: `tenant-{tenant_id}-sealing`, `type=ecdsa-p256`, `exportable=false`, `allow_plaintext_backup=false`, `deletion_allowed=false` until departure. KV: `kv/data/tenants/{tenant_id}/sealing-chain`, layout `{"<version>": "<PEM chain, leaf first>"}`, written with check-and-set. Writer: Platform's tenant onboarding job, which also runs rotation in the order rotate, issue the certificate from the Sealing Intermediate CA, write KV (§7.2, §20.4). Adopter policy: `update` on `transit-sealing/sign/tenant-*-sealing`, `read` on `transit-sealing/keys/tenant-*-sealing` and `kv/data/tenants/+/sealing-chain`, nothing else. Backup: OpenBao Raft snapshots, not per-key transit backup, which needs `allow_plaintext_backup` and conflicts with no-export. CSR for a transit-held key: OpenBao transit has **no CSR endpoint** (confirmed 2026-12-10; CSR generation exists only in the PKI engine, for keys PKI holds). Platform's onboarding job builds the CSR outside OpenBao with a `crypto.Signer` over transit `sign` (§10.5) and submits it to the Sealing Intermediate's PKI `sign` endpoint | Platform confirms the values and the policy is applied in dev |
| SL-OQ-5 | Governance ratification of the `platform_sealing_*` metrics and the SLO numbers of §11.1 | Observability governance | **Metrics ratified (delta #60, platform-gincommon v2.10.2); the §11.1 SLO numbers remain provisional.** Ratify the three metrics with the rev 1.0 label values (§11.2). Use the shared `platform_dependency_request_seconds` for per-call latency and add no library histograms for it. Keep the §11.1 SLO numbers as provisional until the §21.4 benchmark and 30 days of dev data exist, then re-baseline: in-cluster OpenBao and TSA should put record p95 well under 1 s | Governance approves; alerts move out of `*.proposed` |
| SL-OQ-8 | Build `cmd/sealverify` (offline verifier for a `Seal` JSON or a sealed PDF) for auditors and operators? | Platform, Tender | **Recommended: yes, in `v0.2`.** Inputs: a `Seal` JSON (§4.1), an `Anchor` JSON or a PDF; the bundle files; a public-key or certificate archive for the archive key source (§5.3). No network. Exit code 0 for valid, 1 for `ErrVerification` with its reason, 2 for bad input | The tool ships with a README |
| SL-OQ-10 | `digitorus/pkcs7` and `digitorus/timestamp` are pinned to pseudo-versions. Pin to released tags, or vendor-review each bump? | Platform | **Recommended.** Use a released tag where one exists. Otherwise keep the pseudo-version, serve it through the organisation's Go module proxy so it stays available, and review the source diff on every bump (Renovate PR, plus the `govulncheck` and `fuzz-smoke` gates). Written into `CONTRIBUTING.md` | The policy is in `CONTRIBUTING.md` |
| SL-OQ-16 | **New.** How do public keys and certificates stay available after Platform destroys a tenant key at departure, or raises `min_available_version`, so that existing seals stay verifiable? | Platform, Tender | **Recommended.** Before any key version becomes unreadable, the departure or trim job exports each version's public key (from `keys/<name>`) and its certificate chain to a write-once archive (S3 Object Lock, as Audit Log uses) under `<tenant_id>/<version>.pem`. Adopters verify old evidence with `transit.NewArchiveKeySource` (§5.3). Public keys are not secret, so the archive needs integrity, not confidentiality | The archive step is in Platform's departure runbook |
| SL-OQ-21 | **New.** Which licence covers the EU DSS release used by the augmenter (the proposal states Apache-2.0; `esig/dss` has been distributed under LGPL-2.1), and what notices and obligations follow? | Legal, Platform | **Agreed 2026-12-10.** Legal confirms from the pinned release's LICENSE file. If LGPL-2.1: use it unmodified inside the separate service, ship its licence and source offer with the image, and list it in the third-party notices. Either licence allows commercial use | Legal records the licence and the notice text |
| SL-OQ-22 | **New.** Ownership, LLD and wire contract of `platform-pades-augmenter`: owner, EU DSS release, the API (EU DSS's REST extension endpoint or a thin Platform API), mTLS, sizing, availability target, image patching | Platform | **Agreed 2026-12-10.** Platform owns it and writes a short LLD. A thin Platform API (`POST /v1/extend`, `application/pdf` in and out, structured error with `revoked`, `evidence_unavailable` or `bad_input`) in front of EU DSS, so the library does not depend on EU DSS's own REST shapes (§1.10). Availability target equal to the TSA's; at least two replicas; no persistence | Platform publishes the augmenter LLD and its dev endpoint |
| SL-OQ-18 | **New.** Lifetime and rotation of sealing certificates relative to key versions | Platform Security | **Recommended.** Sealing certificates are valid for 2 years. Platform rotates the key version at least 60 days before the certificate expires and never re-issues a certificate for an existing version. The `PlatformSealingCertProblem` alert (§11.4) catches a missed rotation | Platform Security confirms the lifetime and the rotation lead time |
| SL-OQ-19 | **New.** Do any Tender record schemas sealed through `Record` contain personal data, which §15.2 rule 5 forbids? | Tender, Legal | **Recommended.** Tender reviews the decision and Submission record schemas against rule 5 before adoption, and moves any personal field to an erasable row referenced by id | Tender confirms the schemas |

### 16.2 Resolved

| ID | Question | Resolution | Remaining action |
|---|---|---|---|
| SL-OQ-1 | RFC 3161 timestamp service | **Resolved by SL-D-1 (§1.4).** Sigstore `timestamp-authority` with its HashiVault KMS signer pointed at OpenBao transit (API-compatible). Endpoint `POST https://tsa.<env>.<platform-domain>/api/v1/timestamp` (the confirmed default path; `GET /api/v1/timestamp/certchain` returns the TSA chain, which Platform can use to check the published bundle). Bundle as `root.pem` and `intermediate.pem` in a ConfigMap mounted read-only, loaded as separate roots and intermediates (§4.4). One fixed policy OID per environment (§7.3 rule 4). The TSA certificate is requested with a CSR built outside OpenBao and signed through transit (§10.5), because transit has no CSR endpoint. See the disposition below | Platform supplies the DEV, UAT and PROD URLs, the policy OID and the bundle (Tender open item B8). Closes when the §19.1 step 8 end-to-end seal passes in dev |
| SL-OQ-3 | Verify the sealing certificate chain against a separate signing trust bundle? | **Resolved: yes, in v0.** Platform issues sealing certificates from a Sealing Intermediate CA under the Platform Root. The signing bundle is checked at seal time (§7.2) and in `VerifyPDF` (§8.6). Mandatory in `staging` and `prod`. Without it, a forged chain in KV, or a PDF signed with any certificate, would not be caught | Platform creates the Sealing Intermediate CA and publishes the signing bundle |
| SL-OQ-4 | Sealing key type | **Resolved by SL-D-5 (§1.8):** ECDSA P-256 with SHA-256 | Platform creates keys as `ecdsa-p256` at onboarding |
| SL-OQ-17 | `pdfsign`'s timestamp request: client, deadline, retry, nonce | **Resolved 2026-12-11** (spike `docs/spikes/sl-oq-17-pdfsign-timestamp.md`, SL-D-8, delta #25). Keep `pdfsign`'s own request through the fluent API: deadline honoured, nonce checked, no injected client and no retry. Transport and caller authorization come from the Istio sidecar. Library-side checks stay in §8.2 step 9 (§7.4) | Revisit only if the TSA leaves the mesh: then the PDF path moves to "sign, then attach the token from the library's own `tsa.Client`" as a new `Seal.Version` |
| SL-OQ-6 | PAdES level: is B-T enough for the retention period of sealed artifacts? | **Resolved by SL-D-6 (§1.9).** Legal accepted B-LT on 2026-12-10. Production PDF signatures are PAdES-B-LT, specified in §7.5. B-LTA is split out as SL-OQ-20 | Platform provides the OCSP responders, the Root CRL and the AIA and CDP extensions (§1.9 requirements) before the first production release |
| SL-OQ-7 | Do the Tender Service's verification paths move into the library? | **Resolved: yes.** `Verify`, `VerifyAnchor` and `VerifyPDF` replace them. Tender keeps thin wrappers behind its ports and deletes its own verification code once the §14.3 golden fixtures pass. One implementation only | Tender's removal PR |
| SL-OQ-9 | Erasure-key encryption | **Resolved by SL-D-2 (§1.5):** the separate `platform-encryption` library | That library's own LLD |
| SL-OQ-11 | `singleflight` around chain reads and token login? | **Resolved: yes**, for both. It prevents a login stampede on cold start and after a `403` (§6.3, §9.1). Adds `golang.org/x/sync` (§3.1) | None |
| SL-OQ-12 | Recover a `pdfsign` panic on a malformed PDF? | **Resolved: yes.** Recover at the `internal/adapter/pdf` boundary, return `ErrInvalidInput`, count it under `reason="invalid_input"`, log the stack without the PDF bytes. `FuzzOpenPDF` covers it (§14.4) | None |
| SL-OQ-13 | Library name, repository and ownership | **Resolved.** Name `platform-sealing`; repository `BCBP-SOLUTIONS-FZC-LLC/platform-sealing`; owner Platform. CODEOWNERS: Platform; Platform Security on `internal/core/verify`, `internal/adapter/*` and `pkg/trust`; an IAM reviewer until `v1.0.0` | Create the repository |

### 16.3 Deferred

| ID | Question | Decision for v0 | Reopens when |
|---|---|---|---|
| SL-OQ-14 | Per-plan publicly trusted or eIDAS-qualified TSA profiles: named profiles registered once, per-call selection, per-profile `TSAURL`, credentials and egress | Not built. The v0 API already takes `map[TSAProfile]TSATrust` in `VerifyOptions` (§5.4, §5.5), so adding a profile is a map entry (bundle and policy OIDs) and a new `TSAProfile` value, not a breaking change | The first customer contract requires public or qualified timestamps |
| SL-OQ-15 | Algorithm agility (SL-D-4) | Not built. Rule fixed now: a new algorithm means `Seal.Version = 2` plus an explicit `HashAlg` field (for example `"sha-384"`), never implied by the version alone. The first candidate is SHA-384 with ECDSA P-384, enabled only after the TSA and transit both support it | A regulatory or customer requirement for a stronger algorithm |
| SL-OQ-20 | **New.** Archive timestamps (PAdES-B-LTA) for PDFs, and long-term evidence for record seals and anchors (their TSA chain's revocation evidence stored next to the `Seal`) | Not built. B-LT (SL-D-6) keeps PDFs verifiable after certificate expiry while the TSA's algorithms stay sound. EU DSS supports B-LTA extension, so the augmenter can provide it (SL-D-7). The adopter-scheduled B-LTA job adds a document timestamp and refreshed DSS before the TSA or CA certificate expires; it is an incremental update, so it needs SL-INV-11 extended to allow it. Legal's retention period sets the schedule | Before the first TSA or Root certificate is within 2 years of expiry, or Legal requires it |

### 16.4 Accepted risks

| ID | Risk | Accepted | Mitigation and closure criterion | Owner |
|---|---|---|---|---|
| SL-R-1 | The exact indirect objects and dictionary entries that stock EU DSS (`esig/dss`) appends during PAdES-B-LT augmentation may include serialization artifacts beyond the catalog, `/DSS` and `/VRI` (for example `/Extensions`, `/Info` updates, or `/XRef` and `/ObjStm` streams). If so, the §7.5.4 allowlist would reject genuine augmenter output | 2026-12-10, at the sign-off decision gate | Run a standalone EU DSS spike once against a sample B-T PDF from `pkg/sealtest` during §19.1 step 3, with **the augmenter's exact settings**: EU DSS 6.5.1, the PDFBox factory set explicitly, `setIncludeVRIDictionary(true)`, `PAdES_BASELINE_LT` (augmenter LLD §6.1; shared with AUG-OQ-4); capture the appended incremental update object by object; align §7.5.2 and the §7.5.4 allowlist with the observed output **before** implementing the checker. Closes when the captured output is committed as a test fixture (`test/contract/testdata/eudss-augmented.pdf`) and §7.5.2 is updated. Alignment may add only objects without page, form, annotation or action content (§7.5.2) **Closed 2026-12-11:** observed for the `pdfsign` test input and for both tender samples, classic and object-stream; `eudss-augmented-classic.pdf` and `eudss-augmented-objstm.pdf` are committed and §7.5.2 and §7.5.4 are aligned (`docs/spikes/sl-r-1-eudss-output.md`). **Residual:** the samples are synthetic and `pdfsign` signed them, not the Tender renderer and `SealPDF`; repeat the run once Tender output exists (§19.1 step 3) | Library maintainers |

**SL-OQ-1 disposition.** Platform operates a centrally managed RFC 3161 TSA using Sigstore `timestamp-authority` on AWS EKS. TSA signing keys are protected by OpenBao Transit. Platform provides per-environment endpoints, the policy OID, and the root and intermediate certificates that form the verification trust bundle. The TSA certificate chain is issued from OpenBao PKI (Platform Root CA, TSA Intermediate, TSA certificate with a critical `id-kp-timeStamping` EKU) and distributed as `root.pem` and `intermediate.pem`, loaded into separate pools (§4.4). The library only needs a valid token, a trusted chain, the EKU and the policy OID, so the issuer can later change without a library change.

| Item | Value |
|---|---|
| TSA provider | Platform-managed Sigstore TSA |
| Signer | `timestamp-authority` HashiVault KMS signer → OpenBao Transit |
| Endpoint path | `POST /api/v1/timestamp` (confirmed); chain at `GET /api/v1/timestamp/certchain` |
| DEV endpoint | Platform supplied |
| UAT endpoint | Platform supplied |
| PROD endpoint | Platform supplied |
| Policy OID | Platform supplied, one per environment |
| Key protection | OpenBao Transit |
| Trust bundle | Platform Root (roots file) + TSA Intermediate (intermediates file) |
| Verification | Offline |

**Gating.** No open item blocks implementation. SL-R-1 is closed; the one residual is a repeat of the run on real Tender output. Before the first production integration, Platform must meet the SL-D-6 PKI requirements (OCSP responders, Root CRL, AIA and CDP extensions), the augmenter must be running (SL-OQ-22), and its licence confirmed (SL-OQ-21). No open item blocks a production release on its own.

**Sign-off.** None yet. The Tender Service, Platform and Platform Security review rev 1.0 first.

---

## 17. Appendix — Error Taxonomy

### 17.1 Error kinds (`pkg/sealerr`)

| Kind | When | Retryable by the caller | Tender mapping |
|---|---|---|---|
| `ErrSealingUnavailable` | OpenBao unreachable, refused, unversioned signature, wrong key type, no chain, sealing certificate expired or untrusted, no key version | Yes, as a whole operation | `503 SEALING_UNAVAILABLE` |
| `ErrTimestampUnavailable` | Timestamp service unreachable, not granted, imprint or nonce wrong, policy wrong, `genTime` outside skew, chain or EKU untrusted, PDF carries no trusted token | Yes, as a whole operation | `503 TIMESTAMP_UNAVAILABLE` |
| `ErrRevocationUnavailable` | The augmentation service is unreachable, or it could not obtain OCSP or CRL evidence (§7.5.4) | Yes, as a whole operation | No Tender code yet: Tender maps it to `503 SEALING_UNAVAILABLE` until its LLD adds a code (§18.1) |
| `ErrInvalidInput` | Bad or oversized PDF, recovered `pdfsign` panic, bad mark image, un-marshalable value, integer outside ±2^53, wrong digest length, over-long field, unknown seal version or TSA profile | No | Adopter's validation or render error |
| `ErrVerification` | `Verify`, `VerifyAnchor` or `VerifyPDF` found a mismatch. Always a `*sealerr.VerifyError` with `Reason` | No, except `key_unavailable` | Integrity alarm in the adopter, except `key_unavailable` (an outage, retry later) |
| `ErrConfig` | Constructor given bad configuration | No | Startup failure |

Errors wrap the underlying cause (`%w`) so adopters can log it, but the **text of a cause is never user-facing** and never contains a signature or token (§10.3). When the context ended the call, the error also wraps `ctx.Err()`.

```go
type VerifyError struct {
    Reason string // hash_mismatch, signature_invalid, imprint_mismatch, token_untrusted, cert_untrusted, cert_revoked, revocation_missing, key_unavailable
    Err    error  // underlying cause
}
func (e *VerifyError) Error() string
func (e *VerifyError) Unwrap() []error // ErrVerification and Err
```

### 17.2 Startup errors

Empty or unreadable trust bundle; a self-signed certificate in an intermediates file; no signing bundle in `staging` or `prod`; template without `{tenant_id}`; missing address, mount, URL, policy OID or augmenter URL; an empty `VerifyOptions.TSA`, an entry with a nil bundle or no policy OID, or an unparsable OID; an `http` augmenter URL outside local environments without `MeshMTLS`; a non-HTTPS OpenBao address or a missing `OPENBAO_CA_FILE` outside local environments; an `http` TSA URL outside local environments without `MeshMTLS`; `TokenFile` set in `staging` or `prod`; a nil signer, stamper, key source or bundle passed to a constructor.

---

## 18. Integration Details per Adopter

### 18.1 Tender Service (first adopter)

| Tender code today (Appendix A) | Becomes |
|---|---|
| `port.SigningKeys` + `adapter/outbound/transit` (sign, keys, chain) | `seal.Signer` + `seal.ChainSource` from `pkg/transit` |
| `port.Timestamps`, `port.Anchors` + `adapter/outbound/timestamp` | `seal.Stamper` from `pkg/tsa` |
| `adapter/outbound/pades` | `pkg/pades` |
| `domain/sealing.Canonical`, `service/sealing.Sealer.Record` | `seal.Canonical`, `seal.RecordSealer` |
| Erasure-key `encrypt`, `decrypt`, `datakey` in `adapter/outbound/transit/client.go` | **Stay in Tender** (§2.4) |
| Peer client shared by all outbound adapters | Stays in Tender. The library takes an `*http.Client` |
| (new) B-LT augmentation | `pkg/augment`, passed to `pades.New`. Tender maps `ErrRevocationUnavailable` to `503 SEALING_UNAVAILABLE` until the Tender LLD records its own code; that gap is the Tender LLD's to close |

Tender keeps its own `port.*` interfaces as thin wrappers (or aliases) so its services and mocks do not change, and maps `sealerr` kinds to its `errcode` values in one place.

### 18.2 Other likely adopters (not committed)

Any service that must produce signed evidence may adopt it; no second adopter has asked yet. Each needs its own key-naming agreement with Platform. None is planned in this revision.

### 18.3 Dependency table

| Needs from | What | Owner |
|---|---|---|
| Platform | Transit mount, per-tenant keys and chains, policies, Kubernetes auth roles | Platform |
| Platform | Timestamp service, policy OID, timestamp bundle, egress; TSA in the mesh with an `AuthorizationPolicy` (SL-D-8) | Platform |
| Platform | OpenBao server certificate from a CA outside OpenBao, distributed as `OPENBAO_CA_FILE`; OpenBao servers excluded from sidecar injection (SL-D-8) | Platform |
| Platform Security | Sealing Intermediate CA, sealing certificates, signing bundle (SL-OQ-3, SL-OQ-18) | Platform Security |
| Platform | Public-key archive before key destruction (SL-OQ-16) | Platform |
| Platform, Platform Security | OCSP responders for the Sealing and TSA Intermediates, Root CRL, AIA and CDP extensions, PKI URL prefixes per environment (SL-D-6) | Platform |
| Platform | `platform-pades-augmenter` on EKS, its endpoint per environment, network policy (SL-D-7, SL-OQ-22) | Platform |
| Observability governance | Ratification of the metrics | Governance |
| `platform-gincommon` | `MetricsRegisterer()` (adopter side) | Library |

---

## 19. Adoption and Migration Strategy

All IAM and Tender services are pre-production (IAM services are dev-only), so there is no staged rollout against live traffic. The constraint that remains is **evidence compatibility** (SL-P5).

### 19.1 Order

1. **Create the repository and the skeleton** (module, CI gates, `sealtest`).
2. **Add the golden fixtures** (§14.3, §19.3). Originally taken from the unmodified Tender code; since rev 1.10 the reference is the library's own output on the tender sample inputs, frozen at `v0.1.0` (delta #25, SL-P5).
3. **Extract** the Tender code (Appendix A) into the packages of §3, removing Tender types. Answer SL-OQ-17 while reading the `pdfsign` code. Run the EU DSS spike and close SL-R-1 (§16.4) in the same step.
4. **Add the rev 1.0 and 1.1 behaviour**: B-LT (§7.5: `pkg/augment`, output acceptance, revision checker, LT verification, `sealtest.NewAugmenter`), `VerifyPDF` with signer binding and coverage rules, the PDF imprint re-check, `trust.Bundle`, sealable version, certificate validity and signing chain, TSA rule 4; then `Verify`, `VerifyAnchor`, metrics and docs. Each change that alters behaviour lands with its §14.5 test.
5. **Release `v0.1.0`.**
6. **Tender adopts:** replace the adapters in §18.1 behind its existing ports; keep the erasure adapter; run Tender's own tests and the golden fixtures.
7. **Platform provisions dev** (SL-OQ-1 values, SL-OQ-2 mount, keys and policy, SL-OQ-3 signing bundle, SL-D-6 OCSP responders and Root CRL, SL-D-7 augmenter).
8. **Run an end-to-end seal** against the real OpenBao, timestamp service, PKI and augmenter in dev, including one key rotation, and run the §14.3 interoperability check on its output.

### 19.2 Compatibility rules

- Sealed records and PDFs already produced by Tender must verify with the library's `Verify` and `VerifyPDF`.
- Records sealed by the library must verify with Tender's pre-migration verification code until Tender removes it.
- No change to the canonical form, the `Seal` JSON form, the PAdES profile, the mark geometry or the `Contact` attribute encoding without a new `Seal.Version` (§13.1).
- The rev 1.0 checks (signer binding, signing chain, coverage, imprint, rule 4) are **verification-side**: they add refusals but do not change sealed bytes, so existing Tender evidence must still pass them. A golden fixture that fails one of them is a finding to report, not a test to relax.
- **Evidence made before rev 1.0 and SL-D-6.** Tender's existing PDFs are dev evidence produced by the deprecated legacy `pdfsign` API, without a Sealing Intermediate CA or a Platform policy OID. They are **discarded, not migrated** (§19), and are not byte-compat references (SL-P5, §19.3).

### 19.3 Golden tests

The golden fixtures are the library's own output for the tender sample inputs, generated once the fluent `pdfsign` API is wired (delta #25) and frozen at `v0.1.0`. Any later change to the signed revision for the same input is a failing test and needs a new `Seal.Version` (§13.1). Tender's legacy `sign.SignData` output is not a reference: the Tender Service is in development and adopts the library instead.

### 19.4 Rollback

Tender pins the library version. Rolling back means pinning the previous version, or the pre-migration Tender build, which still contains the adapters until the removal commit. Sealed outputs are the same either way, so there is nothing to migrate back.

---

## 20. Operational Considerations

### 20.1 Startup diagnostics

`sealing.Probe(ctx, ProbeTargets)` (§5.9) checks, without sealing anything: the OpenBao login, `keys/<probe key>` readable and a sealable version present (a dedicated probe tenant that Platform provisions with a key and chain like any tenant), and a timestamp request over a fixed digest, validated with all four §7.3 rules. It is for readiness checks and for operators. A sealing dependency should **not** be in a pod's liveness check.

### 20.2 Runtime signals worth alerting on

Section 11.4. Page Platform for `no_chain` and for `timestamp_untrusted`; these are provisioning problems, not application problems.

### 20.3 Degradation matrix

| Dependency down | Effect | Fail mode |
|---|---|---|
| OpenBao | No seal of any kind; reads of existing evidence work (verification needs the public key and fails with `key_unavailable`) | **Fail closed** (503, write nothing) |
| Timestamp service | No seal of any kind | **Fail closed** |
| Timestamp bundle stale after an authority rotation | Tokens refused (`timestamp_untrusted`) | Fail closed; update the bundle and restart |
| Augmentation service, or the Platform PKI behind it | No PDF seal (`augmenter_unavailable`, `revocation_unavailable`); record seals and anchors unaffected; verification of existing B-LT PDFs unaffected (offline) | **Fail closed** for PDFs |
| Signing bundle stale, or a sealing certificate expired | PDF seals refused (`cert_untrusted`, `cert_expired`); record seals unaffected | Fail closed for PDFs; Platform rotates or updates the bundle |

Sealing is intentionally **not fail-open**: a seal without a trusted time or a tenant key is worthless as evidence.

### 20.4 Key rotation and bundle rotation

- **Key rotation** is Platform's, in this order: rotate the transit key; issue the certificate for the new version from the Sealing Intermediate CA; write it to KV with check-and-set; take the OpenBao snapshot. Record seals use the new version at once. PDF seals keep using the previous version until the new chain is present and valid, then switch with no restart (§7.2). Rotate at least 60 days before the current certificate expires (SL-OQ-18).
- **Key trimming or destruction**: export every affected version's public key and chain to the archive first (SL-OQ-16).
- **TSA policy OID change:** set the new OID as `TSA_POLICY_OID` and move the old one to `TSA_PREVIOUS_POLICY_OIDS`; keep it there for the retention period, as with old roots.
- **Bundle rotation** (timestamp or signing): add the new root or intermediate to the matching file, restart the adopter, then remove the old one only once no evidence that must still be verified depends on it. Existing seals verify at the token's own time, so removing an old root makes them unverifiable: in practice old roots stay in the bundle for the retention period Legal sets (SL-OQ-20). B-LT PDFs carry their certificates in the DSS, but the root must still be in the bundle to anchor them.

---

## 21. Performance Considerations

### 21.1 Hot path

A record seal is two network calls in sequence (transit sign, then timestamp). A PDF seal adds one key-version read and, on a cold cache, one chain read (two during a rotation window), plus one call to the augmenter (which makes two OCSP calls and, on a cold cache, a CRL read), and PDF parsing, signing and output verification in process. The PDF crosses the network twice more (to the augmenter and back). Budget: about 3 s for the augmenter at the default timeout. **`SealTimeout` rises from 8 s to 12 s** so one retry on each step still fits; the §11.1 PDF latency SLO is re-baselined after the benchmark (SL-OQ-5). Tender's approval budget (sign 600 ms, timestamp 1.6 s) bounds the record seal at about 2.2 s before retries.

### 21.2 Caching

Chains are cached until their leaf's `NotAfter`; the key version is read on every seal (it can change on rotation). A short TTL cache of `latest_version` (a few seconds) is possible but would let a seal use a version that is about to be superseded; v0 does not cache it (SL-INV-4 favours correctness).

### 21.3 Memory

A PDF is held in memory several times during a seal (input, parsed document, signed output, DSS output, re-verification parse). The DSS adds a few kilobytes (typically five to six certificates and two to four OCSP responses, plus a CRL when an intermediate is evidenced by the Root CRL; §7.5.1 observed note). Adopters should bound PDF size at their edge (Tender renders its own PDFs, so sizes are known). The library enforces a configurable maximum input size (`WithMaxPDFSize`, default 64 MiB, `ErrInvalidInput`) on both `SealPDF` and `VerifyPDF`. **The augmenter's limit must not be lower than the library's:** a PDF the library accepted but the augmenter refuses as too large returns 413 with code `bad_input`, which §7.5.4 maps to `augment_invalid`, a defect rather than caller input. The augmenter's chart deploys 20 MiB (`AUGMENTER_MAX_PDF_BYTES`), so deployments set `SEALING_MAX_PDF_BYTES` to 20 MiB as well.

### 21.4 Throughput

Sealing is I/O-bound on OpenBao and the timestamp service. Tender's load plan (deployment notes) records the transit call rate; sealing adds two calls per seal and is far below the draft-autosave encrypt volume. No benchmark exists yet; one belongs in `test/` before `v1.0.0`.

---

## Appendix A — Extraction map from the Tender Service

Verified against `tender-service` on 2026-12-10.

| Tender source | Lines | Library target | Change |
|---|---|---|---|
| `internal/adapter/outbound/pades/sealer.go` | 179 | `internal/adapter/pdf`, `pkg/pades` | **Rewritten on the `pdfsign` fluent API** (Tender uses the deprecated `sign.SignData`, delta #25), keeping its behaviour: remove `port` and `errcode`; take `Attributes` map instead of three fixed fields; keep `PAdES_B_T`, mark geometry (as constants), `trustedTimestamp` and OID `1.2.840.113549.1.9.16.2.14`; add the imprint re-check, sealable version, certificate checks and panic recovery (rev 1.0), and the call to the augmenter with output acceptance (rev 1.2, new code) |
| `internal/adapter/outbound/timestamp/client.go` | 105 | `internal/adapter/tsa`, `pkg/tsa` | Replace the Tender `peer` client with an injected `*http.Client`; keep nonce, imprint and chain checks and the `Anchor` method |
| `internal/adapter/outbound/transit/sign.go` | 163 | `internal/adapter/transit`, `pkg/transit` | `Sign`, `LatestVersion`, `PublicKey`, `Chain` only; replace `peer`; keep the `vault:v<N>:<b64>` parse |
| `internal/adapter/outbound/transit/client.go` (auth, token) | 296 (part) | `internal/adapter/transit` | Move Kubernetes-auth login and renewal; **leave** `encrypt`, `decrypt`, `datakey` and `decryptReason` in Tender |
| `internal/core/domain/sealing/canonical.go` | 17 | `internal/core/canonical`, `seal.Canonical` | Unchanged output; adds the integer-range refusal (§4.1) |
| `internal/core/service/sealing/seal.go` | 50 | `pkg/seal` (`RecordSealer`) | Unchanged logic; no `sealing.Seal` Tender type (it becomes `seal.Seal`) |
| `internal/core/port/crypto.go` (`SigningKeys`, `Timestamps`, `PDFSealer`, `PDFSeal`, `PDFSealed`) | 77 (part) | `pkg/seal`, `pkg/pades` interfaces | Drop `Signatures` (User Profile image fetch stays in Tender); drop `Encrypter` and `KeyService` |
| `internal/core/port/integrity.go` (`Anchors`, `Anchor`) | 85 (part) | `seal.Stamper.Anchor`, `seal.Anchor` | Same shape |
| `sealer_test.go`, `client_test.go`, `sign_test.go` | ~1 000 | `test/unit`, `test/contract` | Port as the first tests and golden fixtures (§19.3) |

**Stays in the Tender Service:** the approver-signature-image fetch from User Profile, the decision and Submission record schemas, which fields go into `Attributes`, key destruction, erasure-key encryption, and every mapping to HTTP codes.


---

## Appendix B — Implementation delta report

Every place the code or a spike differs from, or adds to, this design, numbered in the order it was found (the entries are cited elsewhere as "delta #N"). **Once code and tests exist for a point, they win over the section it cites** (see the scope note); this appendix says where and why. Sections 1 to 21 above were written before the code and are corrected here rather than rewritten, except where an entry says a section was updated. Revisions 1.9 to 1.11 folded some entries into the body (see the revision history); the rest stay as listed. Before this appendix existed the report was kept in `docs/lld-delta.md`, which was merged here in rev 1.12.

New entries are appended with the next number, in the format below: **#**, the LLD section, the change, and its source (a phase, a spike or a decision).

| # | LLD § | Change | Source |
|---|---|---|---|
| 1 | §7.4, SL-OQ-17 | `pdfsign` v1.0.0 sends and verifies a 128-bit nonce, so §7.3 rule 2 holds on the PDF path. Replace "cannot be compared" | SL-OQ-17 spike |
| 2 | §7.4, SL-OQ-17 | Keep `pdfsign`'s request. LLD rev 1.8 (SL-D-8) already covers transport: the TSA is behind Istio mTLS, so the injected `HTTPClient` is not needed. §7.4 should record the answers (nonce checked by `pdfsign`, deadline via context, no retry) and mark SL-OQ-17 closed | SL-OQ-17 spike, SL-D-8 |
| 3 | §8.2, §11, §21 | `SignPDF` retries up to 5 times when the CMS exceeds the reserved size; each retry calls transit `Sign` and the TSA again. Count calls, not seals; reserve signature space up front | SL-OQ-17 spike |
| 4 | §10.3 | `pdfsign` writes one line to the standard `log` package in the retry path (no secret). Account for it in `TestLogs_NoSecrets` | SL-OQ-17 spike |
| 5 | §5.5, §8.2 | v1.0.0 has no `PAdES_B_T` constant: B-T is the ETSI CAdES detached subfilter plus a TSA URL (no signing-time attribute, `/M` set) | SL-OQ-17 spike |
| 6 | §7.5.2 | Stock EU DSS 6.5.1 adds `/DSS` to the same-numbered catalog and writes no `/Extensions /ESIC` on PDF 1.5. Drop the ESIC clause. Trailer gains a new `/ID` when the input has none. DSS dict has no `/Type`; streams have no `/Filter`. VRI key = uppercase hex SHA-1 of the full padded `/Contents` | SL-R-1 spike (provisional: pdfsign input) |
| 7 | §7.5.4 | Observed update uses a classic xref table with `/Prev` and no `/ObjStm`; signed revision byte-identical. Checker still parses xref streams and `/ObjStm`, which this run did not exercise. Re-run with Tender input | SL-R-1 spike |
| 8 | §7.5.1, §7.5.3 | "Evidence produced at or after the signature time" cannot hold for a Root CRL (its `thisUpdate` precedes the timestamp). DSS only logs a warning. Needs a CRL rule (valid at augmentation) and an OCSP `producedAt >= T` rule | SL-R-1 spike, open |
| 9 | §1.10, augmenter LLD | 6.5.1 needs explicit `dss-cms-*` and `dss-crl-parser-*` modules; `TSPSource` is mandatory even for LT (unused); missing revocation throws `AlertException` | SL-R-1 spike |
| 10 | §17.1 | `sealerr` adds, beyond the listed `VerifyError`: `Error` (kind + bounded reason + cause) with `New`, `ReasonOf` and `IsRetryable`, and exported `Reason*` constants for the §11.2 closed set. Needed so non-verification failures carry the `reason` that §9 and §11 require. `ErrConfig` errors carry no reason | Phase 3 |
| 11 | §3.2 | `internal/core` may not import `pkg/*`, yet adapters must return `sealerr` kinds and take `trust.Bundle`, both in `pkg/`. Resolution in code: `pkg/sealerr` and `pkg/trust` are stdlib-only leaf packages that adapters and `pkg/*` may import; `internal/core` keeps its own sentinels (`canonical.ErrInvalid`) and `pkg/seal` maps them to `sealerr` kinds | Phase 3 |
| 12 | §5.7 | `LoadBundle`/`ParseBundle` also refuse: any PEM block that is not `CERTIFICATE` (so a private key in a bundle file is a startup error), data after the last PEM block, an unparsable certificate, and a roots-file certificate that is not self-signed (issuer equal to subject and a verifying self-signature). Added `ParseBundle` refusals match `LoadBundle` | Phase 3 |
| 13 | §4.1 | Integer rule detail: it applies to integer literals in the marshalled JSON. A literal with a fraction or exponent is a float by the caller's choice and is left to JCS (a number overflowing a double, such as `1e999`, is refused by JCS as `ErrInvalidInput`). A `float64` of 2^60 marshals as an integral literal and is refused. ±2^53 itself is allowed | Phase 3 |
| 14 | §5.4, §8.4, §8.7 | **Resolved by LLD rev 1.9** (`seal.TSATrust{Bundle, PolicyOIDs}`, `VerifyOptions.TSA`). Originally open: §8.4 step 3 and §8.7 require checking the token's policy OID, but `seal.VerifyOptions` has only `TSABundles`, so the verifier has no OID to compare with (the `tsa.Config.PolicyOID` is the sealer's). Proposed fix: replace `TSABundles map[TSAProfile]*trust.Bundle` by a per-profile struct, or add `TSAPolicyOIDs map[TSAProfile]string`, required for each profile (`ErrConfig` if missing). Same question for `pades.VerifyOptions` (§5.5, §8.6 uses the policy too) | Phase 3, decided in rev 1.9 |
| 15 | §5.4 | `WithLogger` takes `gincommon.Logger`, the exported alias in `pkg/gincommon` (the underlying `port.Logger` is internal to gincommon). Implemented as specified; noted because the LLD does not name the type | Phase 3 |
| 16 | header, §3.1, §13.2 | Module Go version is **go 1.27.0, toolchain go1.27.5** (root, `test/`, `tools/`), not 1.26.0 / go1.26.11. `digitorus/pkcs7 v0.0.0-20260914070511-d678ea5ea03f` and `digitorus/pdfsign v1.0.0` both declare `go 1.27`, so every adopter needs Go 1.27 or newer. Decided with the user in Phase 3. Sibling libraries (`platform-audit`, `platform-gincommon`) are still on 1.26.0: adopters that use both must be on 1.27 | Phase 3, user decision |
| 17 | §3.1 | Pins used (Tender `go.mod` not available to compare): `digitorus/pkcs7 v0.0.0-20260914070511-d678ea5ea03f` and `digitorus/timestamp v0.0.0-20250524132541-c45532741eea`, the versions `pdfsign` v1.0.0 requires. Re-check against Tender when its source is available (SL-OQ-10) | Phase 3 |
| 18 | §8.4 step 3 | `digitorus/pkcs7` (`timestamp.Parse`) checks the token's signing-time attribute against the TSA certificate's validity, and `timestamp.Parse` checks the CMS signature **only when the token embeds certificates**. The verifier therefore refuses a token with no certificate (`token_untrusted`) and checks the chain itself at the token's genTime. Only the bundle's intermediates are used to build the chain; certificates embedded in the token never extend trust | Phase 3 |
| 19 | §8.4 | An unparsable token, an unsigned token, a chain, EKU or policy failure are all `token_untrusted`; only a wrong hash algorithm or imprint is `imprint_mismatch`. A key that is not ECDSA P-256 is `signature_invalid` (as written). `VerifyAnchor` takes no key source and ignores its context (no network) | Phase 3 |
| 20 | §7.3 rule 3, §8.7 | `digitorus/pkcs7` also checks the CMS **signing-time** attribute (the signer's own clock when it signed, about `genTime` for a real TSA) against the leaf's validity inside `timestamp.Parse`. Verification therefore still passes after the TSA certificate expires (tested in real time), but a token whose signing time lies outside the leaf's validity is refused even where `genTime` is inside. `digitorus/timestamp` does not expose the signing time, so `sealtest.NewTSA` cannot back-date a token | Phase 4 |
| 21 | §7.3 rule 4 | The ESSCertIDv2 match is a client-side rule for `internal/adapter/tsa`; `Verifier` (§8.4) does not check it and the LLD does not ask it to. `sealtest.TSAFaults.ESSMismatch` exists for the adapter's tests | Phase 4 |
| 22 | §5.8 | `sealtest.NewCA` starts a small HTTP endpoint **before** issuing any certificate so every intermediate and leaf carries AIA (OCSP, caIssuers) and CDP URLs; `NewRevocation(t, ca)` installs the handler on it. The endpoint answers 503 until then, so `NewCA` alone still works. §5.8 does not fix this ordering. CA certificates are backdated 30 days so tests can model earlier times | Phase 4 |
| 23 | §7.5.1 | `golang.org/x/crypto/ocsp.CreateResponse` fixes `producedAt` to the current **minute** (truncated), so a fresh response is earlier than a token made later in the same minute and would fail the rule `producedAt >= T`. The fake encodes `BasicOCSPResponse` itself (second precision, adjustable, SHA-1 and delegated-responder switches). **The augmenter must not use `CreateResponse`-style minute truncation to judge freshness, and the real EU DSS/OCSP responders' `producedAt` granularity should be checked in SL-R-1** | Phase 4 |
| 24 | §7.5.3 rule 5 | `x/crypto/ocsp.ParseResponse` accepts ECDSA-with-SHA1 signatures and only reports the algorithm; the LT verifier must reject SHA-1 itself | Phase 4 |
| 25 | §7.4, §16.2 (SL-OQ-17), delta #5 | **Corrects delta #5.** `pdfsign` v1.0.0 has two APIs. The legacy `sign.SignData` / `sign.Sign*` (what Tender's code uses) is **deprecated** and has no `PAdES_B_T` constant: B-T there is `SubFilterETSICAdESDetached` plus a TSA URL. The new fluent API (`pdfsign.Open`, `doc.Sign(...).Format(pdfsign.PAdES_B_T).Timestamp(url)`) **does** have `PAdES_B_T`, says its TSA response is "cryptographically checked and bound to the request" (a nonce check), and offers `PAdES_B_LT` as "not yet supported" (so SL-D-6/7 and the external augmenter stand). Which API the library wraps decides the signed bytes and so the SL-P5 golden fixtures: **decision needed** when Tender's fixtures exist (compare the two APIs' output with Tender's). `sealtest` tests use the new API; the augmenter fake extends both | Phase 4, open |
| 26 | §7.5.4, §1.10 | The LLD gives the augmenter's error `code` values but not their HTTP statuses. `sealtest.NewAugmenter` answers 422 `revoked`, 503 `evidence_unavailable`, 400 `bad_input`; the `pkg/augment` client should map by `code`, not status, except that a 5xx or network error is the retry case (§7.5.4). Confirm with the augmenter LLD | Phase 4 |
| 27 | §3.2, §7.5.3 | **Layering for LT verification.** `internal/core/verify` may not import `x/crypto` (arch-lint), and `pkg/pades` may depend only on `core/verify` and `ad/pdf`. OCSP and CRL evidence parsing for §7.5.3 therefore lives in `internal/adapter/pdf` (the "DSS reader" of §3), which may use `x/crypto`; `pkg/pades` calls it. `digitorus/pdf` v0.3.0 (the reader `pdfsign` uses) is added as a vendor for `ad-pdf` only | Phase 4 |
| 28 | §7.5.4 rule 2, §8.6 step 3 | **Closed 2026-12-11.** The revision checker (`pdf.CheckRevisions`) is a strict byte-level parser of the one update. It started classic-only; after the SL-R-1 re-run on the two tender samples it also reads signed revisions with cross-reference streams and object streams (own bounded reader in `xrefstream.go`: FlateDecode, PNG predictors, `/Prev` chain, catalog inside an `/ObjStm`) and accepts an update only in the signed revision's cross-reference form. New findings from the run: `/ID` keeps its first element and EU DSS replaces the second; `/Info` is compared with the value in force across `/Prev` (pdfsign's update trailer omits it, EU DSS restores it). The LLD said the catalog is resolved through `digitorus/pdf`; the checker uses its own reader instead so that the strict parser and the resolver share one object model (`digitorus/pdf` is still used by `ReadSignature`). §7.5.2 and §7.5.4 rule 2 updated | Phase 4, closed |
| 29 | §8.6 step 3 | `pdf.ReadSignature` requires the `/ByteRange` hole to be exactly the `/Contents` hex string as it lies in the file and returns the covered bytes; the update check is separate. The signed revision must end at a `%%EOF` marker. The dictionary key for `Contact` in the PDF is `/ContactInfo` | Phase 4 |
| 30 | §8.6 | **Choices where §8.6 and §7.5.3 are silent** (code and tests win; confirm for the LLD): (a) step 7 runs before step 6 because the chain is checked at the token's `genTime`; the reasons are unchanged. (b) A signed digest that no longer matches the covered bytes is `hash_mismatch` (document altered), any other CMS failure `signature_invalid`. (c) With several TSA profiles configured, the token is tried against each in name order and the first to accept it wins; if none does, the first profile's error is returned (v0 has one). (d) `WithFieldLimit` is applied to Name, Location and Reason, not to Contact; a Contact that is not a JSON object of strings, or a field over the limit, is `ErrInvalidInput`. (e) Without a signing bundle the signer chain and its revocation evidence are not checked; the TSA chain always is. (f) OCSP `unknown`, or evidence that is stale, SHA-1/MD2/MD5 signed, from a responder without `id-kp-OCSPSigning`, or outside the certificate's validity, counts as no evidence: `revocation_missing`. (g) A certificate revoked **after** T for a reason other than keyCompromise or cACompromise is valid at T and the evidence is accepted. (h) A CRL is accepted for intermediates only, with `thisUpdate <= T < nextUpdate` or `thisUpdate >= T`. (i) A truncated PDF that the reader recovers has no signature and is `signature_invalid`, not `invalid_input`. (j) A malformed `/Contents`, unsupported digest or second token is `signature_invalid` | Phase 4 |
| 31 | §7.5.1 vs §7.5.3 | (OCSP part resolved by #33.) The verifier needs the OCSP `producedAt >= T` rule and a Root CRL cannot satisfy it (SL-R-1 finding D, still open): the checker's CRL rule above is what the augmenter fake and the tests use. The decision from the LLD owners and Platform is still needed | Phase 4, open |
| 32 | §7.5.2, SL-R-1 | **SL-R-1 closed.** `SealPDF` does not exist yet, so the samples were signed with `pdfsign`'s fluent API (`PAdES_B_T`) by the harness (`gen ... fluent`), not by `SealPDF`; §8.2 step 9 was not exercised. Repeat once `SealPDF` and, later, Tender output exist | Phase 4 |
| 33 | §7.5.1 rule 1, §7.5.3 rule 5 | `ocspSlack = 60 s` implemented (`producedAt ≥ T − 60 s`), as rev 1.10 already says; the code had `≥ T`, which rejected EU DSS's own OCSP for the classic sample. #31's open question is thus answered for OCSP; the CRL rule is unchanged | Phase 4 |
| 34 | §5.6a, §7.5.4 | `pkg/augment` choices where §5.6a is silent: (a) the HTTP code is in `internal/adapter/augment` (only adapters may open connections), `pkg/augment` validates `Config`; (b) an `http://` URL needs `MeshMTLS` unless its host is loopback (the LLD says "outside local environments" but the library has no environment setting); (c) `Retries` 0 means the default 1, negative means none; (d) a 503 `evidence_unavailable` is retried like any 5xx, then mapped by code to `ErrRevocationUnavailable` (`revocation_unavailable`); a 4xx is never retried; (e) redirects are never followed; (f) a refusal's `revoked` with no or an unknown `chain`, an empty 200, a non-200 2xx or an unparsable 4xx is `ErrSealingUnavailable`/`augment_invalid`; (g) the caller's context ends the call as `ErrRevocationUnavailable` with reason `canceled` or `timeout`; (h) error text never includes a response body, only the `code`. The §7.5.4 output checks (rules 1 to 4) are `SealPDF`'s and are not in the client | Phase 4 |
| 35 | §11.2, §11.3 | **Resolved by platform-gincommon v2.10.0 (module bumped).** The central registry now carries `platform_sealing_operations_total`, `platform_sealing_duration_seconds` and `platform_sealing_chain_cache_entries` (status `proposed`, owner platform-sealing) and `platform-sealing` as a `library` value. Because they are registry metrics, gincommon builds them with `NewShared*Vec` from the registry entry (help, labels and buckets come from there), so `metrics.Default` uses those constructors; `InitMetrics` returns no warning once the service has called `gincommon.ObservabilityMiddlewares` (before that, one warning per metric, and the library still works, §11.2). `outcome` is `success`\|`error` (delta #55). The library-local `internal/obsregistry` stays as the source of the generated `docs/observability/metric-registry.md` and `make metrics-lint`; it must match the central entries. The `reason=\"\"` registry gap was fixed in v2.10.1 (a `label_values` list may document an empty value) and the tests allow no finding. Governance still has to move the entries from `proposed` to ratified | Phase 5, resolved except the `reason=""` gap |
| 36 | §10.3, §14.5 | `TestLogs_NoSecrets` exists and covers every flow that exists (record, verify, anchor, VerifyPDF, augment, successes and failures). The library logs nothing yet, so the test guards a future change; wiring log lines is left until the transit and TSA adapters exist | Phase 5 |
| 37 | §11.5 | **Resolved by platform-gincommon v2.10.0.** Spans `sealing.<op>` and the dependency child spans start with `gincommon.StartSpan` as client spans, failures use `RecordSpanError`, and `gincommon.SetSpanAttribute` sets `outcome` (`success`\|`error`, at the end of every call) and `key_version` (once known: record seal, PDF seal, both verifies). No tenant id, no digest. Not covered by a test: reading span attributes needs OpenTelemetry, which the import rules keep out of this repository | Phase 5, resolved |
| 38 | §5.9, §12, §20.1 | **Built after the adapters.** `sealing.Probe` checks each configured target and joins the failures (`probe openbao: ...`, `probe tsa: ...`). With a zero `ProbeTenant` the OpenBao check is skipped, because a login needs a request; if nothing is left to check the result is `ErrConfig`. `config.FromEnv` has no signature in the LLD: it is `FromEnv() (*Settings, error)` and `FromLookup(lookup)`, with `Settings{Transit, TSA, Augment, Pades, PadesOptions, Verify, TSATrust, Warnings}`. The library does not log, so the `TSA_TRUST_BUNDLE_FILE` deprecation warning (§12 says "logs") comes back in `Settings.Warnings` for the caller to log. `AUGMENTER_URL` and the TSA roots file are required by `FromEnv`; everything else is validated by the constructors | Phase 5 |
| 39 | §6.2, §6.3, §17.2 | **"Local environment" is a loopback host.** `platform-gincommon` v2.8.0 has no environment accessor, so the library treats a loopback host (`localhost`, `127.0.0.0/8`, `::1`) of the OpenBao address, the TSA URL as local. Outside it: OpenBao needs `https` and `CAFile`, a TSA over `http` needs `MeshMTLS`. (A missing signing bundle is no longer tied to a loopback host: see #57.) `TokenFile` is accepted only with a loopback address | Phase 3 |
| 40 | §7.4, §8.2 step 8 | `pdfsign` v1.0.0's fluent API has no `SignatureMaxLength` setting; it sizes the reservation itself and may re-sign. A re-sign would show as a second transit sign call and TSA request, so `TestPDF_SealAndVerify` asserts exactly one of each | Phase 4 |
| 41 | §4.2, §8.2 | Empty `Attributes` write no `/Contact` (the LLD example always wrote one); a non-empty map is its RFC 8785 form. The mark is also capped at 16 megapixels (decompression bomb), read from the image header | Phase 4 |
| 42 | §8.2 steps 2 to 5 | Inputs (size, mark, field limits and control characters) are checked and the PDF is opened **before** any call to OpenBao, so an invalid input costs no dependency call (§15.2) | Phase 4 |
| 43 | §7.2 | `SealableVersion` walks down from the latest version over `no_chain`, `cert_expired` and `cert_untrusted` and stops on an outage; if none qualifies the error is the highest version's. The chain cache is re-validated on every use (leaf validity and the signing bundle), not only when filled | Phase 3 |
| 44 | §8.2 step 8 | A `pdfsign` failure before the signature exists carries no reason (`unknown`); after it, the failure is `ErrTimestampUnavailable` / `timestamp_unreachable`. A panic inside `pdfsign` is recovered as `ErrInvalidInput` (SL-OQ-12). 70 000 random mutations of two PDFs found no input that panics, so the test uses a panicking signer | Phase 4 |
| 45 | §7.3 rule 4, §8.2 step 9 | A token with the wrong policy OID is `timestamp_refused` (the TSA's reply is refused), not `timestamp_untrusted`; an untrusted chain, missing certificate or a bad EKU is `timestamp_untrusted`. `verify.ErrPolicy` marks the former | Phase 4 |
| 46 | §7.5.4, §17.1 | When the post-augmentation verification fails, the cause is kept as text so `errors.Is(err, ErrVerification)` stays false: the augmenter misbehaving is `ErrSealingUnavailable` / `augment_invalid` (or `cert_revoked`), not an integrity alarm. The "output begins with the input" check is redundant with the signed-revision check (a mutation test showed no test depends on it) and is kept as a cheap early refusal | Phase 4 |
| 47 | §5.3 | `transit.NewArchiveKeySource(fs.FS)` is built as proposed: `<tenant_id>/<version>.pem`, a PEM public key or certificate, ECDSA P-256 only, 64 KiB per file, lower-case canonical tenant id; any failure is an error the verifiers report as `key_unavailable`. `cmd/sealverify` stays out of scope. `go get` raised `golang.org/x/net` to v0.64.0 (and `x/crypto` to v0.60.0) for GO-2026-7051, which `govulncheck` reported as affecting the library's own code | Phase 3 |
| 48 | §14.2 | **OpenBao integration suite** (`test/integration`, `-tags=integration`) drives a real `openbao/openbao` dev container through the `docker` CLI (no `testcontainers-go`, which is not in §3.1), image `openbao/openbao:2.7.3` or `SEALING_OPENBAO_IMAGE`. It runs record and PDF seal and verify, rotation mid-life and before the new chain, an expired certificate, and an outage with archive-key verification. The augmenter is the `sealtest` fake (the real one is delta #52). **Not covered:** Kubernetes-auth login, renewal and `403` re-login (dev mode has no Kubernetes auth; the fake OpenBao covers them in the unit suite), chain-cache behaviour | Phase 5 |
| 49 | §1, §3.1, §13 | **Go baseline is forced to 1.27 and was approved on 2026-12-11.** The LLD header said `go 1.26.0` / `go1.26.11`. `github.com/digitorus/pdfsign` v1.0.0 and `digitorus/pkcs7` declare `go 1.27`, so the module cannot go lower (`go.mod` is `go 1.27.0`, `toolchain go1.27.5`). The other Platform modules (`platform-audit`, `-events`, `-gincommon`, `-pgcommon`) are on `go 1.26.0` / `go1.26.11`, so **an adopter on 1.26 must move to 1.27 to import this library**. **Resolved:** the 1.27 baseline is approved; adopters (the Tender Service first) move to 1.27. The LLD header states it | Resolved |
| 50 | §14.3, SL-R-1, SL-P5 | **Extraction validation is a pre-adoption activity, not a design gate.** The golden fixtures (Tender output at the time of extraction verifying under `Verify`/`VerifyPDF`, equivalent outputs) and the SL-R-1 repeat on real Tender/`SealPDF` output are run before the Tender Service adopts `platform-sealing`. They are not a release prerequisite for the library's design. Until then the fixtures are `docs/test-matrix.md`'s only gated rows | Phase 1 |
| 51 | §7.5.1, §11.2, §11.5 (open items #31, #35, #37) | **Recommendations, for the owners (they are not decisions of this library).** #31: keep the checker's CRL rule (CRLs for intermediates only; leaf evidence is OCSP) because the OCSP half is settled by #33 and EU DSS 6.5.1 matches it (SL-R-1). #35: ratify the three `platform_sealing_*` metrics as listed in `docs/observability/metric-registry.md`; until then `InitMetrics` returns warnings and the library keeps sealing. #37: add a span-attribute helper to `gincommon` (`key_version`, `outcome`) rather than exempting `otel/attribute` from depguard | Open |
| 52 | §14.2 | **End-to-end suite** (`test/e2e`, `-tags=e2e`, `make test-e2e`) runs a docker compose stack: real OpenBao 2.7.3 (transit, KV), the real `platform-pades-augmenter` image (EU DSS 6.5.1) the Sigstore timestamp-authority v1.2.8 (the TSA Tender uses) as a file signer, and `pkisrv`, which serves the `sealtest` CA with its OCSP and CRL endpoints and issues the TSA's key and chain, because Platform's PKI is not a service yet (delta #53). The `-tags=augmenter` tag is dropped. Covered with the real augmenter: PDF seal to B-LT and offline `VerifyPDF`, record and anchor seal and verify, rotation (also before the new chain), expired and revoked sealing certificate (the augmenter finds the revocation through OCSP), `Probe`, outages of the augmenter, TSA and OpenBao (services are paused, so OpenBao's in-memory data survives) with recovery, and offline verification of PDF and record from the archive key source with every service paused. The suite skips, saying why, when Docker or the image `platform-pades-augmenter:dev` is missing; it is not part of `test-ci`. `sealtest` gained `NewCAAt`, `CA.Handler`, `NewTSAUnserved` and `TSA.Handler` so a separate process can serve the fakes. **Still gated:** an OpenBao PKI instead of `sealtest` (needs a critical-EKU TSA certificate, which OpenBao PKI may not issue), Kubernetes auth, and Platform's own TSA service | Phase 5 |
| 53 | §7.3, §7.5.1, §14.2 | **Findings from running the Sigstore TSA.** (a) It answers `201 Created` to a granted request; the TSA client now accepts 200 and 201 (any other non-5xx is `timestamp_refused`). (b) It ignores the requested policy and always returns `1.3.6.1.4.1.57264.2`, so `TSA_POLICY_OID` must be that value against it; rule 4 correctly refuses anything else. Platform's TSA must either honour the request or be configured with the OID it returns. (c) It requires every CA above its leaf to carry the `timeStamping` EKU, so a TSA intermediate used with it needs that extension; the `sealtest` TSA intermediate now has it (non-critical). Platform's TSA CA profile must satisfy this if Sigstore's server is used in production. (d) Its default `memory` signer has no OCSP address in its certificates and cannot reach B-LT; the file signer with a Platform-issued chain does | Phase 5 |
| 54 | §14.3 item 2, SL-P5 | **Byte-compat fixtures are built** (`test/contract`, `testdata/*.golden`, `canonical-vectors.json`, `seal-v1.json`, `anchor-v1.json`): canonical vectors with their SHA-256, the exact `Seal` and `Anchor` JSON, and the signed revision of `SealPDF` over `tender-sample-classic.pdf` and `tender-sample-objstm.pdf` with a fixed mark. `UPDATE_GOLDEN=1` refreshes them after a reviewed format change. **"Fixed key, fixed clock, fixed timestamp response" cannot be literal for PDFs:** `pdfsign` v1.0.0 takes the signing time from `time.Now()` in the local zone (`execute.go`), sizes the `/Contents` reservation from the actual signature, and ECDSA signatures are randomised, so the test masks exactly `/Contents`, `/ByteRange`, `/M`, the appended cross-reference offsets (or cross-reference stream data) and `startxref`, and fails if two seals of the same input differ anywhere else. The DSS revision is excluded (SL-D-6). The test-only augmenter writes no DSS over an input with object streams, so for that sample the seal stops at the augmenter and only the signed revision, which `SealPDF` has already checked, is frozen. These are the library's own output, not Tender's (SL-P5): the Tender golden fixtures remain delta #50 | Phase 4 |
| 55 | §11.2, Enterprise Platform Observability Standard | **`outcome` is `success` or `error`, not `ok` or `error`.** The registry's `outcome` enum is `success`, `failure`, `error`, and `platform_dependency_request_seconds` accepts only values from it; the first end-to-end check of the library's scrape against gincommon's validator (`TestMetricsStandard_ScrapeValidates`) found `ok` rejected. Both `platform_sealing_operations_total` and the dependency metric now emit `success`; `failure` is not used (a verification that fails is an `error` with its `reason`). The test fails on any finding except the three `platform_sealing_*` entries and the `platform-sealing` library value, which waited for the gincommon release that carries them (v2.10.0 and v2.10.1 do: see #35) | Phase 5 |
| 56 | §6.2, §7.1–§7.5, §8.2, §12, §15 | **Hardening after the production-readiness review** (code and tests win, §SL rule): (1) a sealing leaf must not be a CA and, if it has a key-usage extension, it must allow `digitalSignature` or `contentCommitment` (`verify.CheckSealingLeaf`; reason `cert_untrusted`), checked when a chain is read, before sealing, and when a seal or PDF is verified; a certificate with no key-usage extension is accepted (RFC 5280). (2) `SealPDF` runs at most `WithMaxConcurrentSeals` calls at once, **default 8**, a call over the limit waits for a slot until its `SealTimeout` or context and fails `ErrSealingUnavailable`/`timeout`; below 1 removes the bound; new env `SEALING_MAX_CONCURRENT_SEALS`. (3) The augment client carries the augmenter's size limit (`augment.Config.MaxBytes`, new env `AUGMENTER_MAX_PDF_BYTES`, the augmenter's own name) and `SealPDF` refuses, as `ErrInvalidInput`, a PDF that would exceed it once signed (input + mark + 128 KiB headroom) before any key-service or TSA call; unset, the limit stays 65 MiB. (4) HTTP 429 is retried like a 5xx by the OpenBao, TSA and augmenter clients. (5) The transit chain cache is bounded (4096 entries; expired leaves first, then least recently used). (6) `platform_library_info` reports the module version from the service's build info (`0.1.0-dev` when the build does not say). Not changed: the `pdfsign`/`pkcs7` dependency risk and the Go 1.27 baseline (#16, #49), and the e2e suite is not part of CI (it needs the augmenter image from its own repository) but has a manual-trigger workflow, `.github/workflows/e2e.yml`, that builds the image from `platform-pades-augmenter` and runs it | Phase 5 |
| 57 | §4.4, §6.2, §8.6 step 6, §12, §17.2 | **The signing bundle is required unless the caller opts out explicitly.** Review finding: a nil `SigningBundle` made `VerifyPDF` skip the signer chain and its revocation, `transit.New` accepted no bundle, and `pades.New` inferred "local" from a loopback TSA host, so a missing or misspelt `SEALING_TRUST_BUNDLE_ROOTS_FILE` in production silently accepted a PDF signed with the tenant key under an untrusted, expired or revoked certificate. Now `pades.New` (`Config.AllowNoSigningBundle`), `pades.NewVerifier` (`VerifyOptions.AllowNoSigningBundle`) and `transit.New` (`WithoutSigningBundle()`) return `ErrConfig` without a bundle unless that option is set, and `config.FromLookup` fails on a missing `SEALING_TRUST_BUNDLE_ROOTS_FILE` unless `SEALING_ALLOW_NO_SIGNING_BUNDLE=true` (a warning is returned). Nothing infers it from an address. Breaking for an adopter that ran without a bundle; sealed formats are unchanged | Production-readiness review 2 |
| 58 | §5.1, §5.9, §7.3, §8.1, §10.3, §11.5 | **Second review: hardening and accepted limits.** *Done:* (a) `RecordSealer` verifies the key service's signature under its public key before stamping it (a faulty or hostile OpenBao can no longer yield a seal that never verifies); the `Seal` JSON golden's fixture signature is now a real one, the field layout is unchanged. (b) `seal.WithChainSource(ChainSource)` makes `Record` sign only with `SealableVersion` and refuse an answer for another version (SL-INV-4, SL-INV-9); without it the current version is used. (c) A span records the error's kind and bounded reason, not its text (`TestMetrics_SpansHoldNoErrorText`). (d) `Probe` reuses the TSA result for `ProbeTargets.TSACacheTTL` (default 5 s; negative disables; concurrent calls share one request). (e) `CheckSealingLeaf` refuses a leaf whose extended key usage is only serverAuth, codeSigning, timeStamping or OCSPSigning; any other or unknown purpose passes, so no stored evidence is newly refused unless it was issued for such a purpose. (f) A URL with credentials is refused for the TSA, the augmenter and `pades.New`, as it already was for OpenBao. *Accepted, not changed:* (g) **Record seals carry no certificate**: `Verify` checks the key service's public key for the stored version, so the signer certificate (validity, usage, chain) is not re-checked at verify; evidence of the key's identity is the key service or an archive (`NewArchiveKeySource`). (h) **No revocation evidence for the TSA certificate of a record seal or an anchor**: a record has no evidence slot, and adding one changes the frozen `Seal` format; a TSA key compromised later could forge back-dated tokens that verify (mitigations: the TSA bundle's rotation and the TSA's own controls). Needs a `Seal.Version` 2 design if it is wanted. (i) **The `Contact` text is not capped separately** at verify: each Attributes key and value is capped at seal time, the count is not, so a cap at verify could refuse a valid seal; it is bounded by `WithMaxPDFSize`. (j) `Record` and `ParseSeal` take what the caller passes; the caller bounds the size of `v` and of a stored seal. (k) `pdfsign` makes its own timestamp request (SL-OQ-17): redirects and its response cap are pdfsign's, and the token is re-verified afterwards. (l) A cached chain is not re-validated against a revocation or rotation until its leaf expires; a revoked signer is caught by the augmenter's revocation evidence after signing | Production-readiness review 2 |
| 59 | §13.2, §14.2 | **The coverage gate is 98 %, and `pkg/sealtest` is outside it.** The gate was 95 % in `pkg/` and `internal/core/` (96.0 % and 97.0 %). It is now 98 % in `internal/core/` (98.2 %, with tests for the token-trust shapes) and in `pkg/` without `pkg/sealtest` (98.6 %, with tests for the key lookups of `SealPDF`, the leaf that is not fit to sign, an https TSA URL, the opt-out warning, `FromEnv`, the transit and probe defaults and a non-standard default transport). `pkg/sealtest` is test support; its 49 uncovered statements are failures of `crypto/rand`, ASN.1 marshalling, certificate and key generation and similar calls that cannot be provoked without injecting faults into the fakes; it is measured and printed (94.4 %) but not gated. Statements that stay uncovered on purpose in the gated code: `canonical.checkIntegers` (the JSON decoder cannot fail on output of `json.Marshal`), the `NewTokenTrust` error in `pades.New` and `tsa.New` (its inputs are validated just before), the `Canonical` error for `Attributes`, a parser panic in `verifyPDF` and two `pdfsign`/CMS read-back errors | Coverage pass |
| 60 | §11.2, §11.3, SL-OQ-5 | **The three `platform_sealing_*` metrics are `approved`** (observability governance, relayed by the maintainer on 2026-12-12; the central registry flipped them in platform-gincommon v2.10.2, which this library now requires). The library-local entries in `internal/obsregistry` are `approved`, the generated inventory is regenerated, and `TestMetricsLint_Entries` now compares each entry's status with the central registry's (`obsregistry.Default().Lookup`), so the two cannot drift. Names, labels and values are unchanged. §11.3 "until ratified they are Proposed" and SL-OQ-5 are closed for these three; the §11.1 SLO numbers stay provisional | platform-gincommon v2.10.2, PR #80 |
