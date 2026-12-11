# Test matrix: invariants and canonical tests

Audit of LLD §9 (SL-INV-1 to 13) and §14.5 against the tests in `test/`. "Gated" means the test needs a component that is not built yet, because it waits on the Tender Service (golden fixtures, SL-P5): now only the golden fixtures and the real-output SL-R-1 repeat, which run before Tender adopts the library (delta #50). The `transit` and `tsa` clients, the `pdfsign` wrapper and `pades.PDFSealer` are built.

## Invariants

| Invariant | Pinned by | State |
|---|---|---|
| SL-INV-1 hash and imprint equalities of a `Seal` | `TestRecord_Success`, `TestVerify_RoundTrip`, `TestVerify_Refusals` | Covered |
| SL-INV-2 no partial output | `TestSeal_NoPartialOutput` (record) | Covered: record, PDF (`TestPDF_AugmenterOutageWritesNothing`, `TestPDF_TimestampFailuresWriteNothing`) |
| SL-INV-3 misconfiguration is a startup error | `TestStartup_EmptyBundleRefused`, `TestNewVerifier_ConfigRefusals`, `TestPades_NewVerifier_ConfigRefusals`, `TestAugment_New_Config`, `TestTrust_LoadBundle` | Bundles, TSA trust, augmenter URL covered. Template without `{tenant_id}` and missing OpenBao address covered: `TestTransit_Config_Refused`, `TestStartup_TransitHTTPClientAndLoopback` |
| SL-INV-4 one key version per operation | `TestVerify_UsesRecordedKeyVersion`, `TestRecord_Success` (version that signed is returned) | Covered: `TestPDF_PinsKeyVersion`, `TestPDF_RotationWithoutChainUsesPrevious` |
| SL-INV-5 only digests leave | `TestSeal_OnlyDigestLeaves`, `TestRecord_Success` | Covered, including the wire: the fake transit sees one 32-byte prehashed input per seal (`TestPDF_SealAndVerify`) |
| SL-INV-6 no private key in process memory | `TestInvariant_NoPrivateKeyInLibrary` (static: no `PrivateKey` or `crypto.Signer` outside `pkg/sealtest`) | Covered |
| SL-INV-7 mark placement | `TestPDF_MarkPlacement` | Covered: `TestPDF_MarkPlacement`, and the frozen signed revision (`TestByteCompat_SignedRevision`, delta #54). Equality with Tender's own output gated: golden fixtures |
| SL-INV-8 recorded TSA profile is the one used | `TestPades_VerifyPDF_Good` (profile reported) | Covered: `TestPDF_TimestampReverified` |
| SL-INV-9 PDF signer is the tenant's key | `TestVerifyPDF_ForeignCertRejected`, `TestPades_VerifyPDF_Key` | Covered: `TestPDF_ChainSourceIsNotTrusted` |
| SL-INV-10 every timestamp covers what it claims | `TestVerify_ImprintIsSHA256OfSignature`, `TestVerify_TokenRules`, `TestVerifyAnchor`, `TestPDF_TimestampImprintChecked` (seal time, in `pdfsign`) | Covered. A PDF-level verify test with a wrong-imprint token is not possible without building a CMS by hand; the check is the same `CheckToken` call |
| SL-INV-11 nothing after the signature except its DSS | `TestVerifyPDF_IncrementalUpdateRejected`, `TestVerifyPDF_DSSUpdateWithPageChangeRejected`, `TestPDF_CheckRevisions_*`, `TestPDF_EUDSSOutput`, `FuzzOpenPDF` | Covered |
| SL-INV-12 production PDFs are B-LT | `TestPDF_IsBLT`, `TestPDF_LongTerm_*`, `TestPDF_EUDSSOutput` | Covered: `TestPDF_SealAndVerify` (level B-LT) |
| SL-INV-13 the augmenter is not trusted | `TestPades_VerifyPDF_Refusals` (altered signed revision, foreign object, missing evidence), `TestAugment_Client_*` | Covered: `TestPDF_AugmenterAlteredSignedRevisionRejected`, `TestPDF_AugmenterExtraObjectRejected`, `TestPDF_AugmenterMissingEvidenceRejected`, `TestPDF_AugmenterOutputChecked` |

## §14.5 canonical tests

| Test | State |
|---|---|
| `TestSeal_NoPartialOutput`, `TestSeal_OnlyDigestLeaves` | Exist |
| `TestVerify_OutageIsNotTamper` | Exists |
| `TestLogs_NoSecrets` | Exists (every flow that exists; the library logs nothing yet, delta #36) |
| `TestStartup_EmptyBundleRefused`, `TestTrust_IntermediateIsNotAnchor`, `TestCanonical_LargeIntegerRefused` | Exist |
| `TestVerifyPDF_ForeignCertRejected`, `TestVerifyPDF_IncrementalUpdateRejected`, `TestVerifyPDF_DSSUpdateWithPageChangeRejected` | Exist |
| `TestVerifyPDF_LTOfflineAfterExpiry`, `TestVerifyPDF_BTRefusedUnlessAccepted` | Exist |
| `TestPDF_TimestampImprintChecked`, `TestPDF_OCSPProducedBeforeTRefused`, `TestPDF_RevokedSignerRefused`, `TestPDF_RevokedTSARefused`, `TestPDF_IsBLT` | Covered at verification level and at seal time (`TestPDF_SealAndVerify`, `TestPDF_AugmenterOutageWritesNothing`, `TestPDF_TimestampReverified`) |
| `TestPDF_PinsKeyVersion`, `TestPDF_RotationWithoutChainUsesPrevious`, `TestPDF_ExpiredCertRefused`, `TestPDF_PanicRecovered`, `TestPDF_TimestampReverified` | Covered (`test/unit/seal_pdf_test.go`) |
| `TestTSA_RejectsWrongNonce`, `TestTSA_RejectsWrongImprint`, `TestTSA_RejectsUntrustedChain` | Covered (`test/unit/tsa_client_test.go`) |
| `TestPDF_AugmenterOutageWritesNothing`, `TestPDF_AugmenterAlteredSignedRevisionRejected`, `TestPDF_AugmenterExtraObjectRejected`, `TestPDF_AugmenterMissingEvidenceRejected` | Covered (`test/unit/seal_pdf_augment_test.go`). The client mapping is `TestAugment_Client_FakeAugmenter`; the same faults are refused by `VerifyPDF` in `TestPades_VerifyPDF_Refusals` |

Two canonical names differ from the LLD list by being split or merged: `TestVerify_ImprintIsSHA256OfSignature` is an extra, and `TestVerifyPDF_BTRefusedUnlessAccepted` is the former `TestPades_VerifyPDF_AcceptBT`, renamed.

## End-to-end

`make test-e2e` (`test/e2e`, delta #52) runs `TestE2E_SealPDFThroughRealAugmenter`, `TestE2E_RecordSealAndVerify`, `TestE2E_Rotation`, `TestE2E_CertificateStates`, `TestE2E_Probe`, `TestE2E_Outages`, `TestE2E_OfflineVerification`, `TestE2E_AugmenterReportsRevocationAsFailure`, `TestE2E_ConcurrentSeals`, `TestE2E_AugmenterKeepsDocumentContentOut` and `TestE2E_AugmenterSizeLimit` against real OpenBao and the real augmenter. Not part of `test-ci`.

## Byte-compat (`test/contract`, delta #54)

`TestByteCompat_CanonicalVectors`, `TestByteCompat_SealJSON` and `TestByteCompat_SignedRevision` freeze the library's output at v0.1.0. They are part of `make test-ci`.
