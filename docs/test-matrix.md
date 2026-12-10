# Test matrix: invariants and canonical tests

Audit of LLD §9 (SL-INV-1 to 13) and §14.5 against the tests in `test/`. "Gated" means the test needs a component that is not built yet, because it waits on the Tender Service (golden fixtures, SL-P5): the `transit` and `tsa` clients, the `pdfsign` wrapper and `pades.PDFSealer`.

## Invariants

| Invariant | Pinned by | State |
|---|---|---|
| SL-INV-1 hash and imprint equalities of a `Seal` | `TestRecord_Success`, `TestVerify_RoundTrip`, `TestVerify_Refusals` | Covered |
| SL-INV-2 no partial output | `TestSeal_NoPartialOutput` (record) | Record covered. PDF half gated: `PDFSealer` |
| SL-INV-3 misconfiguration is a startup error | `TestStartup_EmptyBundleRefused`, `TestNewVerifier_ConfigRefusals`, `TestPades_NewVerifier_ConfigRefusals`, `TestAugment_New_Config`, `TestTrust_LoadBundle` | Bundles, TSA trust, augmenter URL covered. Template without `{tenant_id}` and missing OpenBao address gated: `transit` |
| SL-INV-4 one key version per operation | `TestVerify_UsesRecordedKeyVersion`, `TestRecord_Success` (version that signed is returned) | Record covered. PDF rotation test gated: `PDFSealer` |
| SL-INV-5 only digests leave | `TestSeal_OnlyDigestLeaves`, `TestRecord_Success` | Signer and stamper side covered. Wire-level assertion against the fake transit gated: `transit` |
| SL-INV-6 no private key in process memory | `TestInvariant_NoPrivateKeyInLibrary` (static: no `PrivateKey` or `crypto.Signer` outside `pkg/sealtest`) | Covered |
| SL-INV-7 mark placement | none | Gated: `PDFSealer` and Tender fixtures |
| SL-INV-8 recorded TSA profile is the one used | `TestPades_VerifyPDF_Good` (profile reported) | Verification covered. Seal side gated |
| SL-INV-9 PDF signer is the tenant's key | `TestVerifyPDF_ForeignCertRejected`, `TestPades_VerifyPDF_Key` | Verification covered. Seal side gated |
| SL-INV-10 every timestamp covers what it claims | `TestVerify_ImprintIsSHA256OfSignature`, `TestVerify_TokenRules`, `TestVerifyAnchor`, `TestPDF_TimestampImprintChecked` (seal time, in `pdfsign`) | Covered. A PDF-level verify test with a wrong-imprint token is not possible without building a CMS by hand; the check is the same `CheckToken` call |
| SL-INV-11 nothing after the signature except its DSS | `TestVerifyPDF_IncrementalUpdateRejected`, `TestVerifyPDF_DSSUpdateWithPageChangeRejected`, `TestPDF_CheckRevisions_*`, `TestPDF_EUDSSOutput`, `FuzzOpenPDF` | Covered |
| SL-INV-12 production PDFs are B-LT | `TestPDF_IsBLT`, `TestPDF_LongTerm_*`, `TestPDF_EUDSSOutput` | Verification covered. Seal side gated |
| SL-INV-13 the augmenter is not trusted | `TestPades_VerifyPDF_Refusals` (altered signed revision, foreign object, missing evidence), `TestAugment_Client_*` | Verification and client covered. The `SealPDF` acceptance checks of §7.5.4 are gated |

## §14.5 canonical tests

| Test | State |
|---|---|
| `TestSeal_NoPartialOutput`, `TestSeal_OnlyDigestLeaves` | Exist |
| `TestVerify_OutageIsNotTamper` | Exists |
| `TestLogs_NoSecrets` | Exists (every flow that exists; the library logs nothing yet, delta #36) |
| `TestStartup_EmptyBundleRefused`, `TestTrust_IntermediateIsNotAnchor`, `TestCanonical_LargeIntegerRefused` | Exist |
| `TestVerifyPDF_ForeignCertRejected`, `TestVerifyPDF_IncrementalUpdateRejected`, `TestVerifyPDF_DSSUpdateWithPageChangeRejected` | Exist |
| `TestVerifyPDF_LTOfflineAfterExpiry`, `TestVerifyPDF_BTRefusedUnlessAccepted` | Exist |
| `TestPDF_TimestampImprintChecked`, `TestPDF_OCSPProducedBeforeTRefused`, `TestPDF_RevokedSignerRefused`, `TestPDF_RevokedTSARefused`, `TestPDF_IsBLT` | Exist, at the verification level (`CheckLongTerm`, `VerifyPDF`); the seal-time half is gated |
| `TestPDF_PinsKeyVersion`, `TestPDF_RotationWithoutChainUsesPrevious`, `TestPDF_ExpiredCertRefused`, `TestPDF_PanicRecovered`, `TestPDF_TimestampReverified` | **Gated:** `PDFSealer`, `transit` |
| `TestTSA_RejectsWrongNonce`, `TestTSA_RejectsWrongImprint`, `TestTSA_RejectsUntrustedChain` | **Gated:** `tsa` client. The fake TSA's faults exist (`TestSealtest_TSA_Faults`) |
| `TestPDF_AugmenterOutageWritesNothing`, `TestPDF_AugmenterAlteredSignedRevisionRejected`, `TestPDF_AugmenterExtraObjectRejected`, `TestPDF_AugmenterMissingEvidenceRejected` | **Gated:** `PDFSealer`. The client mapping is `TestAugment_Client_FakeAugmenter`; the same faults are refused by `VerifyPDF` in `TestPades_VerifyPDF_Refusals` |

Two canonical names differ from the LLD list by being split or merged: `TestVerify_ImprintIsSHA256OfSignature` is an extra, and `TestVerifyPDF_BTRefusedUnlessAccepted` is the former `TestPades_VerifyPDF_AcceptBT`, renamed.
