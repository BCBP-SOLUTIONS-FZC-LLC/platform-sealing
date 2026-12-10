# Spike SL-R-1: what stock EU DSS appends for B-LT

Closes the observation part of SL-R-1 (LLD §16.4) for the **checker allowlist of §7.5.2 / §7.5.4**. Status: **provisional**, because the B-T input came from `pdfsign` v1.0.0 and a throwaway test CA, not from the Tender Service. Re-run with Tender output (Phase 2, step 2 of the prompt) before the checker is treated as final.

## Setup

- EU DSS **6.5.1** (Maven Central), Java 21, `PAdESService.extendDocument`, `PAdES_BASELINE_LT`, `PdfBoxNativeObjectFactory` (PDFBox 3.0.8), `setIncludeVRIDictionary(true)`, `OnlineOCSPSource`, `OnlineCRLSource`, `DefaultAIASource`, trusted source = test Root only.
- Input: `pdfsign` B-T PDF (ETSI CAdES detached, SHA-256, RFC 3161 token, classic xref, no `/ID` in the trailer), 42,194 bytes. Test CA: Root, Sealing Intermediate, TSA Intermediate, sealing leaf (AIA OCSP), TSA leaf (AIA OCSP, **critical** timestamping EKU); intermediates carry a CDP for the Root CRL.
- Fixtures: `test/contract/testdata/eudss-input-bt.pdf`, `eudss-augmented.pdf` (VRI on), `eudss-augmented-novri.pdf` (VRI off, for comparison), with `*-objects.txt` listings. Harness: `test/contract/spike/sl-r-1/`.

## Observed output (VRI on)

| Aspect | Observed |
|---|---|
| Signed revision | Output starts with the input, **byte for byte** (§7.5.4 rule 1 is achievable). Update = 4,705 bytes |
| Update structure | One incremental update, **classic xref table** with `/Prev`; **no `/ObjStm`, no xref stream**. The input also used a classic table, so this says nothing yet about inputs with xref streams |
| Catalog | Object 19 rewritten (same number): previous entries unchanged plus `/DSS 20 0 R`. **No `/Extensions` / ESIC** on a PDF 1.5 file |
| Trailer | `/Size` 29→30 (new objects 20..29), `/Root`, `/Info 15 0 R` (Info object **not** rewritten), `/Prev`, and a **new `/ID`** (the input trailer had none) |
| DSS dictionary (obj 20) | `/VRI`, `/Certs` (5), `/CRLs` (1), `/OCSPs` (2). No `/Type` entry |
| VRI (obj 21) | One entry, key = **uppercase hex SHA-1 of the whole `/Contents` value including the zero padding** (not of the DER CMS), with `/Cert`, `/CRL`, `/OCSP`. No `/TU`, no `/TS` |
| Streams | One raw DER object per stream, **no `/Filter`**, `/Length` only |
| Evidence | Certs: sealing leaf, Sealing Intermediate, Root, TSA Intermediate, TSA leaf. One Root CRL. Two OCSP responses, one per leaf, each signed by the leaf's issuing intermediate (`ecdsa-with-SHA256`), `producedAt` after the signature time |
| Other objects | None: no page, form, annotation, font or info changes |

Without `setIncludeVRIDictionary(true)` the same run writes the DSS with `/Certs`, `/CRLs`, `/OCSPs` and **no `/VRI`** (4,527-byte update), confirming the 1.6 note that the default is `false`.

## Allowlist changes required

§7.5.2 and §7.5.4 rule 2 (provisional until the Tender re-run):

1. **Catalog:** allow the same-numbered catalog object with exactly one added key, `/DSS`. Remove the "also `/Extensions /ESIC` if EU DSS writes it" clause for PDF < 2.0: it was not written. Keep refusing any other change to the catalog (including `/AcroForm`, `/OpenAction`, `/Names`, `/AA`).
2. **Trailer:** allow `/Size`, `/Root`, `/Info`, `/Prev`, and **an added `/ID`** (two equal 16-to-32-byte strings) when the input trailer has none. If the input has `/ID`, require it unchanged until a Tender input shows otherwise. Refuse a changed `/Info` object (not rewritten here).
3. **New objects:** exactly one DSS dictionary, at most one VRI dictionary with one entry (key = 40 uppercase hex characters), and streams that are only DER certificates, OCSP responses or CRLs (no `/Filter`, no other keys than `/Length`). Reject any new object of another shape.
4. **Cross-reference:** accept a classic table with `/Prev`; keep the requirement to parse xref streams and `/ObjStm` for inputs that use them (not exercised by this run).
5. **VRI key:** if the checker validates it, compute SHA-1 over the full hex-decoded `/Contents` including padding. The verifier need not depend on VRI (unchanged).

## Findings for the augmenter (Platform) and the LLD

- **A. DSS wiring in 6.5.1:** the build needs `dss-cms-object` (or `-stream`) and `dss-crl-parser-x509crl` (or `-stream`) explicitly, or it fails at first use ("No implementation found for ICMSUtils / ICRLUtils").
- **B. `TSPSource` is mandatory** even for B-LT (`PAdESLevelBaselineT` constructor). Pointing it at an unreachable URL still produced output, so extension did not call it. Set it to a deliberately failing source.
- **C. Fail-closed on missing revocation:** with an untrusted chain DSS throws `AlertException: Revocation data is missing…`. That maps to `ErrRevocationUnavailable`.
- **D. Freshness warnings (open design point).** DSS logged "no revocation data found after the best signature time" for the intermediates (Root CRL) and, in this run, for the leaves, and still wrote the output (the alert is a log, not an exception). My test OCSP `thisUpdate` was one minute before the signature time, which explains the leaf warnings. A Root CRL cannot be issued after each signature: its `thisUpdate` will normally precede the timestamp. §7.5.1's "produced at or after the signature time" cannot hold for CRLs. Recommend: OCSP `producedAt >= T`; CRL `thisUpdate <= now` and `nextUpdate > now` at augmentation, and the verifier checks validity at the library's seal time. Needs a decision by the LLD owners and Platform.
- **E. Critical EKU:** DSS warns when the TSA certificate's EKU is not critical, consistent with §1.4. The test CA now sets it critical.
- **F.** The B-T input must be the §8.2 step 9 output. The `/ID` that EU DSS adds is not in the signed byte range (trailer), so rule 1 still holds.

## Not covered

- Tender-produced input (visible mark, `Contact` attributes, any `/ID`, object streams), PDF 2.0, inputs with xref streams.
- Multiple signatures, the `revoked` and `evidence_unavailable` refusal codes of the augmenter's own API (that is the augmenter's wrapper, not stock DSS).
- OCSP over GET, delegated responder certificates, SHA-1 responses.
