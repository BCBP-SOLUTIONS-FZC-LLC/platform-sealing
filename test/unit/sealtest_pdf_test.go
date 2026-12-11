package unit

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // the VRI key is SHA-1 (ISO 32000-2 §12.8.4.4)
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/digitorus/pdf"
	"github.com/digitorus/pdfsign"
	"golang.org/x/crypto/ocsp"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealtest"
)

// bt is a B-T PDF made by pdfsign with the test PKI, with the services that
// can extend it.
type bt struct {
	ca   *sealtest.CA
	rev  *sealtest.Revocation
	tsa  *sealtest.TSA
	aug  *sealtest.Augmenter
	leaf *sealtest.Cert // the certificate pdfsign signed with
	key  *ecdsa.PrivateKey
	pdf  []byte
}

// newKeyLeaf returns a fresh P-256 key and a sealing certificate for it.
func newKeyLeaf(t testing.TB, ca *sealtest.CA) (*ecdsa.PrivateKey, *sealtest.Cert) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key, ca.IssueSealingLeaf(t, &key.PublicKey, sealtest.LeafOptions{})
}

func newBT(t testing.TB) *bt { t.Helper(); return newSigned(t, pdfsign.PAdES_B_T) }

// newSigned signs with the given format; B-T carries a signature timestamp.
func newSigned(t testing.TB, format pdfsign.Format) *bt {
	t.Helper()
	return newSignedWith(t, format, sealtest.TSAFaults{})
}

// newSignedWith is newSigned with the fake TSA misbehaving from the first call.
func newSignedWith(t testing.TB, format pdfsign.Format, tsaFaults sealtest.TSAFaults) *bt {
	t.Helper()
	ca := sealtest.NewCA(t)
	f := &bt{ca: ca, rev: sealtest.NewRevocation(t, ca), tsa: sealtest.NewTSA(t, ca), aug: sealtest.NewAugmenter(t, ca)}
	f.tsa.SetFaults(tsaFaults)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := ca.IssueSealingLeaf(t, &key.PublicKey, sealtest.LeafOptions{})
	f.leaf, f.key = leaf, key
	doc, err := pdfsign.Open(bytes.NewReader(sealtest.NewPDF(t)), int64(len(sealtest.NewPDF(t))))
	if err != nil {
		t.Fatal(err)
	}
	sb := doc.Sign(key, leaf.Cert, ca.SealingIntermediate.Cert).Format(format).Reason("approved").Location("dept").SignerName("tenant").Contact(`{"deliverable":"7","role":"2"}`)
	if format == pdfsign.PAdES_B_T {
		sb.Timestamp(f.tsa.URL)
	}
	var buf bytes.Buffer
	if _, err := doc.Write(&buf); err != nil {
		t.Fatalf("pdfsign: %v", err)
	}
	f.pdf = buf.Bytes()
	return f
}

// extend posts pdf to the augmenter and returns status, body and content type.
func extend(t testing.TB, url string, pdf []byte) (int, []byte, string) {
	t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, url, bytes.NewReader(pdf))
	req.Header.Set("Content-Type", "application/pdf")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b, resp.Header.Get("Content-Type")
}

func refusalOf(t testing.TB, body []byte) (code, chain string) {
	t.Helper()
	var e struct{ Code, Chain, Message string }
	if err := json.Unmarshal(body, &e); err != nil {
		t.Fatalf("not a structured error: %q", body)
	}
	return e.Code, e.Chain
}

// pdfDSS opens a PDF with an independent parser and returns its DSS.
func pdfDSS(t *testing.T, b []byte) pdf.Value {
	t.Helper()
	r, err := pdf.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatalf("output is not a readable PDF: %v", err)
	}
	return r.Trailer().Key("Root").Key("DSS")
}

func streamBytes(t *testing.T, v pdf.Value) []byte {
	t.Helper()
	b, err := io.ReadAll(v.Reader())
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSealtest_PDF_Minimal(t *testing.T) {
	t.Parallel()
	a, b := sealtest.NewPDF(t), sealtest.NewPDF(t)
	if !bytes.Equal(a, b) {
		t.Fatal("NewPDF is not deterministic")
	}
	r, err := pdf.NewReader(bytes.NewReader(a), int64(len(a)))
	if err != nil {
		t.Fatalf("not a valid PDF: %v", err)
	}
	if r.NumPage() != 1 {
		t.Fatalf("pages: %d", r.NumPage())
	}
	if !bytes.HasPrefix(a, []byte("%PDF-1.4")) || !bytes.HasSuffix(a, []byte("%%EOF\n")) {
		t.Fatal("header or end marker")
	}
}

// §7.5.2 as observed from EU DSS in SL-R-1: the input untouched, one classic
// update with /Prev, the catalog rewritten with only /DSS added, a DSS with the
// two chains and their evidence, and a VRI keyed by SHA-1 of the /Contents.
func TestSealtest_Augmenter_ExtendsBTtoLT(t *testing.T) {
	t.Parallel()
	f := newBT(t)
	status, out, ctype := extend(t, f.aug.URL, f.pdf)
	if status != 200 || ctype != "application/pdf" {
		t.Fatalf("status %d type %q: %.200s", status, ctype, out)
	}
	if !bytes.HasPrefix(out, f.pdf) {
		t.Fatal("§7.5.4 rule 1: the signed revision is not a byte-identical prefix")
	}
	update := string(out[len(f.pdf):])

	// One classic update with /Prev pointing at the previous xref.
	prev := regexp.MustCompile(`startxref\s+(\d+)`).FindAllStringSubmatch(string(f.pdf), -1)
	wantPrev := prev[len(prev)-1][1]
	if strings.Count(update, "\nxref\n")+strings.Count(update, "xref\n0 ") != 1 && strings.Count(update, "xref\n") < 1 {
		t.Fatal("no xref table in the update")
	}
	if !strings.Contains(update, "/Prev "+wantPrev) || strings.Contains(update, "/ObjStm") {
		t.Fatalf("trailer /Prev %s missing or object streams used", wantPrev)
	}
	if n := strings.Count(update, "%%EOF"); n != 1 {
		t.Fatalf("%d EOF markers", n)
	}
	// Every xref entry of the update points at its object.
	xrefAt := len(f.pdf) + strings.Index(update, "xref\n")
	sec := regexp.MustCompile(`(\d+) (\d+)\n((?:\d{10} \d{5} n \n)+)`).FindAllStringSubmatch(string(out[xrefAt:]), -1)
	if len(sec) != 2 {
		t.Fatalf("%d xref subsections, want catalog + new objects", len(sec))
	}
	for _, s := range sec {
		first, _ := strconv.Atoi(s[1])
		for i, line := range strings.Split(strings.TrimSuffix(s[3], "\n"), "\n") {
			off, _ := strconv.Atoi(line[:10])
			if want := strconv.Itoa(first+i) + " 0 obj"; !strings.HasPrefix(string(out[off:]), want) {
				t.Errorf("xref entry %d points at %q", first+i, out[off:off+12])
			}
		}
	}
	// startxref points at the xref keyword.
	m := regexp.MustCompile(`startxref\s+(\d+)\s+%%EOF\s*$`).FindStringSubmatch(string(out))
	if off, _ := strconv.Atoi(m[1]); off != xrefAt {
		t.Errorf("startxref %d, xref at %d", off, xrefAt)
	}

	// Read it back with an independent parser.
	dss := pdfDSS(t, out)
	if dss.Kind() != pdf.Dict {
		t.Fatal("no /DSS in the catalog")
	}
	if n := dss.Key("Certs").Len(); n != 5 {
		t.Errorf("certs: %d, want signer leaf, sealing intermediate, root, TSA intermediate, TSA leaf", n)
	}
	if dss.Key("OCSPs").Len() != 2 || dss.Key("CRLs").Len() != 1 {
		t.Errorf("OCSPs %d CRLs %d", dss.Key("OCSPs").Len(), dss.Key("CRLs").Len())
	}
	for i := 0; i < dss.Key("Certs").Len(); i++ {
		if _, err := x509.ParseCertificate(streamBytes(t, dss.Key("Certs").Index(i))); err != nil {
			t.Errorf("cert %d: %v", i, err)
		}
	}
	for i := 0; i < dss.Key("OCSPs").Len(); i++ {
		raw := streamBytes(t, dss.Key("OCSPs").Index(i))
		var r *ocsp.Response
		var err error
		for _, c := range []*sealtest.Cert{f.ca.SealingIntermediate, f.ca.TSAIntermediate} {
			if r, err = ocsp.ParseResponse(raw, c.Cert); err == nil {
				break
			}
		}
		if err != nil || r.Status != ocsp.Good {
			t.Errorf("OCSP %d: %v", i, err)
		}
	}
	crl, err := x509.ParseRevocationList(streamBytes(t, dss.Key("CRLs").Index(0)))
	if err != nil || crl.CheckSignatureFrom(f.ca.Root.Cert) != nil {
		t.Errorf("CRL: %v", err)
	}

	// VRI: one entry, key = uppercase hex SHA-1 of the whole /Contents.
	hexContents := regexp.MustCompile(`/Contents\s*<([0-9A-Fa-f]+)>`).FindAllStringSubmatch(string(f.pdf), -1)
	raw, _ := hex.DecodeString(hexContents[len(hexContents)-1][1])
	sum := sha1.Sum(raw) //nolint:gosec // VRI key
	vri := dss.Key("VRI")
	if keys := vri.Keys(); len(keys) != 1 || keys[0] != strings.ToUpper(hex.EncodeToString(sum[:])) {
		t.Fatalf("VRI keys %v", vri.Keys())
	}
	entry := vri.Key(vri.Keys()[0])
	if entry.Key("Cert").Len() != 5 || entry.Key("OCSP").Len() != 2 || entry.Key("CRL").Len() != 1 {
		t.Error("VRI entry does not reference the evidence")
	}

	// The catalog is the previous one plus /DSS and nothing else.
	was, now := pdfCatalogKeys(t, f.pdf), pdfCatalogKeys(t, out)
	if strings.Join(now, ",") != strings.Join(sorted(append(was, "DSS")), ",") {
		t.Errorf("catalog keys %v, was %v", now, was)
	}
	if f.aug.Requests() != 1 {
		t.Errorf("requests %d", f.aug.Requests())
	}
}

func sorted(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

func pdfCatalogKeys(t *testing.T, b []byte) []string {
	t.Helper()
	r, err := pdf.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	return sorted(r.Trailer().Key("Root").Keys())
}

// Each switch makes exactly the deviation §7.5.4 and §7.5.3 must catch.
func TestSealtest_Augmenter_Faults(t *testing.T) {
	t.Parallel()
	f := newBT(t)
	ok := func(t *testing.T, faults sealtest.AugmenterFaults) []byte {
		t.Helper()
		f.aug.SetFaults(faults)
		status, out, _ := extend(t, f.aug.URL, f.pdf)
		if status != 200 {
			t.Fatalf("status %d: %.200s", status, out)
		}
		return out
	}

	t.Run("signed revision altered", func(t *testing.T) {
		if out := ok(t, sealtest.AugmenterFaults{AlterSignedRevision: true}); bytes.HasPrefix(out, f.pdf) {
			t.Fatal("prefix unchanged")
		}
	})
	t.Run("foreign object", func(t *testing.T) {
		out := ok(t, sealtest.AugmenterFaults{AddForeignObject: true})
		if !bytes.Contains(out[len(f.pdf):], []byte("/Type /Annot")) || !bytes.HasPrefix(out, f.pdf) {
			t.Fatal("annotation not added to the update")
		}
		_ = pdfDSS(t, out)
	})
	t.Run("no evidence", func(t *testing.T) {
		dss := pdfDSS(t, ok(t, sealtest.AugmenterFaults{OmitEvidence: true}))
		if dss.Key("OCSPs").Kind() != pdf.Null || dss.Key("CRLs").Kind() != pdf.Null || dss.Key("Certs").Len() != 5 {
			t.Fatal("evidence present or certificates missing")
		}
	})
	t.Run("no VRI", func(t *testing.T) {
		if dss := pdfDSS(t, ok(t, sealtest.AugmenterFaults{OmitVRI: true})); dss.Key("VRI").Kind() != pdf.Null || dss.Key("OCSPs").Len() != 2 {
			t.Fatal("VRI present or evidence missing")
		}
	})
	t.Run("no DSS", func(t *testing.T) {
		if out := ok(t, sealtest.AugmenterFaults{NoDSS: true}); !bytes.Equal(out, f.pdf) {
			t.Fatal("output differs from input")
		}
	})
	t.Run("oversize", func(t *testing.T) {
		if out := ok(t, sealtest.AugmenterFaults{PadBytes: 2 << 20}); len(out)-len(f.pdf) < 2<<20 {
			t.Fatalf("update is %d bytes", len(out)-len(f.pdf))
		}
	})
	t.Run("refusals", func(t *testing.T) {
		for _, tc := range []struct {
			r           sealtest.Refusal
			status      int
			code, chain string
		}{
			{sealtest.RefuseRevokedSigner, 422, "revoked", "signer"},
			{sealtest.RefuseRevokedTSA, 422, "revoked", "tsa"},
			{sealtest.RefuseEvidenceUnavailable, 503, "evidence_unavailable", ""},
			{sealtest.RefuseBadInput, 400, "bad_input", ""},
		} {
			f.aug.SetFaults(sealtest.AugmenterFaults{Refuse: tc.r})
			status, body, _ := extend(t, f.aug.URL, f.pdf)
			code, chain := refusalOf(t, body)
			if status != tc.status || code != tc.code || chain != tc.chain {
				t.Errorf("%s: %d %s/%s", tc.r, status, code, chain)
			}
		}
	})
	t.Run("outage", func(t *testing.T) {
		f.aug.SetFaults(sealtest.AugmenterFaults{HTTPStatus: 503})
		if status, body, _ := extend(t, f.aug.URL, f.pdf); status != 503 || len(body) != 0 {
			t.Fatalf("status %d", status)
		}
	})
}

// The fake follows §7.5.1: it refuses what the evidence rules refuse, and says
// which chain.
func TestSealtest_Augmenter_EvidenceRules(t *testing.T) {
	t.Parallel()
	run := func(t *testing.T, setup func(f *bt)) (int, string, string) {
		f := newBT(t)
		setup(f)
		status, body, _ := extend(t, f.aug.URL, f.pdf)
		if status == 200 {
			return status, "", ""
		}
		code, chain := refusalOf(t, body)
		return status, code, chain
	}
	t.Run("OCSP outage", func(t *testing.T) {
		status, code, _ := run(t, func(f *bt) { f.rev.SetFaults(sealtest.RevocationFaults{OCSPStatus: 503}) })
		if status != 503 || code != "evidence_unavailable" {
			t.Fatalf("%d %s", status, code)
		}
	})
	t.Run("CRL outage", func(t *testing.T) {
		status, code, _ := run(t, func(f *bt) { f.rev.SetFaults(sealtest.RevocationFaults{CRLStatus: 500}) })
		if status != 503 || code != "evidence_unavailable" {
			t.Fatalf("%d %s", status, code)
		}
	})
	t.Run("garbage evidence", func(t *testing.T) {
		for name, fl := range map[string]sealtest.RevocationFaults{"OCSP": {GarbageOCSP: true}, "CRL": {GarbageCRL: true}} {
			status, code, _ := run(t, func(f *bt) { f.rev.SetFaults(fl) })
			if status != 503 || code != "evidence_unavailable" {
				t.Errorf("%s: %d %s", name, status, code)
			}
		}
	})
	t.Run("OCSP unknown", func(t *testing.T) {
		status, code, _ := run(t, func(f *bt) { f.rev.SetFaults(sealtest.RevocationFaults{UnknownAll: true}) })
		if status != 422 || code != "revoked" {
			t.Fatalf("%d %s", status, code)
		}
	})
	t.Run("intermediate on the Root CRL", func(t *testing.T) {
		status, code, chain := run(t, func(f *bt) {
			f.rev.Revoke(f.ca.TSAIntermediate, time.Now().Add(-time.Hour), ocsp.KeyCompromise)
		})
		if status != 422 || code != "revoked" || chain != "tsa" {
			t.Fatalf("%d %s %s", status, code, chain)
		}
	})
	t.Run("signer leaf revoked", func(t *testing.T) {
		status, code, chain := run(t, func(f *bt) { f.rev.Revoke(f.leaf, time.Now().Add(-time.Hour), ocsp.KeyCompromise) })
		if status != 422 || code != "revoked" || chain != "signer" {
			t.Fatalf("%d %s %s", status, code, chain)
		}
	})
	t.Run("not B-T", func(t *testing.T) {
		f := newBT(t)
		for name, in := range map[string][]byte{"unsigned PDF": sealtest.NewPDF(t), "garbage": []byte("nope")} {
			status, body, _ := extend(t, f.aug.URL, in)
			if code, _ := refusalOf(t, body); status != 400 || code != "bad_input" {
				t.Errorf("%s: %d %s", name, status, code)
			}
		}
		// A certificate from another CA is not this CA's to extend.
		other := newBT(t)
		if status, _, _ := extend(t, f.aug.URL, other.pdf); status != 400 {
			t.Errorf("foreign PDF: %d", status)
		}
	})
	t.Run("wrong method and path", func(t *testing.T) {
		f := newBT(t)
		resp, err := http.Get(f.aug.URL) //nolint:noctx,gosec // local httptest URL
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != 404 {
			t.Errorf("GET: %d", resp.StatusCode)
		}
	})
}

// Malformed inputs are bad_input, never a panic or a partial output.
func TestSealtest_Augmenter_MalformedInput(t *testing.T) {
	t.Parallel()
	f := newBT(t)
	base := string(f.pdf)
	cases := map[string]string{
		"no startxref":          strings.ReplaceAll(base, "startxref", "startxrex"),
		"no classic trailer":    strings.ReplaceAll(base, "trailer", "trailex"),
		"trailer without Root":  strings.ReplaceAll(base, "/Root", "/Roof"),
		"trailer without Size":  strings.ReplaceAll(base, "/Size", "/Sizx"),
		"root object missing":   regexp.MustCompile(`/Root (\d+) 0 R`).ReplaceAllString(base, "/Root 9999 0 R"),
		"no signature":          strings.ReplaceAll(base, "/Contents", "/Contentz"),
		"signature not hex DER": regexp.MustCompile(`/Contents\s*<[0-9A-Fa-f]+>`).ReplaceAllString(base, "/Contents <"+strings.Repeat("00", 40)+">"),
	}
	cases["B-B: signed, no timestamp"] = string(newSigned(t, pdfsign.PAdES_B).pdf)
	for name, in := range cases {
		status, body, _ := extend(t, f.aug.URL, []byte(in))
		if code, _ := refusalOf(t, body); status != 400 || code != "bad_input" {
			t.Errorf("%s: %d %s", name, status, code)
		}
	}
}
