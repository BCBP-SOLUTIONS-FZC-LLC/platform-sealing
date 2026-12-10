package sealtest

import (
	"bytes"
	"context"
	"crypto/sha1" // #nosec G505 -- the VRI key is SHA-1 by ISO 32000-2 §12.8.4.4
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/digitorus/pkcs7"
	"golang.org/x/crypto/ocsp"
)

// Refusal is an augmenter error code (LLD §1.10, §7.5.4).
type Refusal string

// Refusals the fake can answer with, instead of extending.
const (
	RefuseNone                 Refusal = ""
	RefuseRevokedSigner        Refusal = "revoked:signer"
	RefuseRevokedTSA           Refusal = "revoked:tsa"
	RefuseEvidenceUnavailable  Refusal = "evidence_unavailable"
	RefuseBadInput             Refusal = "bad_input"
	maxAugmenterBody                   = 64 << 20
	oidTimestampTokenAttribute         = "1.2.840.113549.1.9.16.2.14"
)

// AugmenterFaults alter what the fake returns. The zero value extends B-T to
// B-LT with one DSS-only incremental update, as §7.5.2 describes.
type AugmenterFaults struct {
	AlterSignedRevision bool    // change one byte inside the signed revision (§7.5.4 rule 1)
	AddForeignObject    bool    // add an annotation object to the update (rule 2)
	OmitEvidence        bool    // write no OCSP responses and no CRLs (rule 3)
	OmitVRI             bool    // no /VRI dictionary
	NoDSS               bool    // return the input unchanged
	PadBytes            int     // add a stream this large to /Certs (rule 4)
	Refuse              Refusal // answer with a structured refusal
	HTTPStatus          int     // answer with this status and no body (outage, 5xx)
}

// Augmenter is a **test-only** Go stand-in for platform-pades-augmenter (LLD
// §5.8, §7.5): it extends a B-T PDF to B-LT by appending one incremental update
// with a DSS and VRI, fetching OCSP and CRL evidence from the AIA and CDP URLs
// of the certificates, so NewRevocation must be installed for the same CA. It
// is not a conformance implementation of EU DSS and handles only the PDFs
// pdfsign writes (classic cross-reference table).
type Augmenter struct {
	// URL is the endpoint, ending in /v1/extend.
	URL string

	ca     *CA
	mu     sync.Mutex
	faults AugmenterFaults
	calls  int
}

// NewAugmenter starts the fake on an httptest server closed with the test.
func NewAugmenter(t testing.TB, ca *CA) *Augmenter {
	t.Helper()
	a := &Augmenter{ca: ca}
	srv := httptest.NewServer(http.HandlerFunc(a.serve))
	t.Cleanup(srv.Close)
	a.URL = srv.URL + "/v1/extend"
	return a
}

// SetFaults replaces the fault switches.
func (a *Augmenter) SetFaults(f AugmenterFaults) { a.mu.Lock(); a.faults = f; a.mu.Unlock() }

// Requests is how many extend calls arrived.
func (a *Augmenter) Requests() int { a.mu.Lock(); defer a.mu.Unlock(); return a.calls }

func (a *Augmenter) serve(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	a.calls++
	f := a.faults
	a.mu.Unlock()
	if r.Method != http.MethodPost || r.URL.Path != "/v1/extend" {
		http.NotFound(w, r)
		return
	}
	if f.HTTPStatus != 0 {
		w.WriteHeader(f.HTTPStatus)
		return
	}
	in, err := io.ReadAll(io.LimitReader(r.Body, maxAugmenterBody))
	if err != nil {
		refuse(w, http.StatusBadRequest, "bad_input", "", err.Error())
		return
	}
	switch f.Refuse {
	case RefuseNone:
	case RefuseRevokedSigner:
		refuse(w, http.StatusUnprocessableEntity, "revoked", "signer", "signer chain revoked")
		return
	case RefuseRevokedTSA:
		refuse(w, http.StatusUnprocessableEntity, "revoked", "tsa", "tsa chain revoked")
		return
	case RefuseEvidenceUnavailable:
		refuse(w, http.StatusServiceUnavailable, "evidence_unavailable", "", "no revocation evidence")
		return
	case RefuseBadInput:
		refuse(w, http.StatusBadRequest, "bad_input", "", "not a B-T PDF")
		return
	}
	out, status, code, chain, err := a.extend(r.Context(), in, f)
	if err != nil {
		refuse(w, status, code, chain, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/pdf")
	_, _ = w.Write(out)
}

func refuse(w http.ResponseWriter, status int, code, chain, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"code": code, "chain": chain, "message": msg})
}

var (
	reStartXref = regexp.MustCompile(`startxref\s+(\d+)\s+%%EOF`)
	reContents  = regexp.MustCompile(`/Contents\s*<([0-9A-Fa-f]{64,})>`)
	reRoot      = regexp.MustCompile(`/Root\s+(\d+)\s+(\d+)\s+R`)
	reSize      = regexp.MustCompile(`/Size\s+(\d+)`)
	reInfo      = regexp.MustCompile(`/Info\s+\d+\s+\d+\s+R`)
	reID        = regexp.MustCompile(`/ID\s*\[[^\]]*\]`)
)

// extend returns the B-LT output or an error with its HTTP status, code and
// chain.
func (a *Augmenter) extend(ctx context.Context, in []byte, f AugmenterFaults) (out []byte, status int, code, chain string, err error) {
	bad := func(format string, args ...any) ([]byte, int, string, string, error) {
		return nil, http.StatusBadRequest, "bad_input", "", fmt.Errorf(format, args...)
	}
	if f.NoDSS {
		return in, 0, "", "", nil
	}

	// Previous revision: trailer, catalog, signature.
	sx := reStartXref.FindAllSubmatchIndex(in, -1)
	if len(sx) == 0 {
		return bad("no startxref")
	}
	prevXref := string(in[sx[len(sx)-1][2]:sx[len(sx)-1][3]])
	tr := bytes.LastIndex(in[:sx[len(sx)-1][0]], []byte("trailer"))
	if tr < 0 {
		return bad("no classic trailer (xref streams are not supported by the fake)")
	}
	trailer := in[tr:sx[len(sx)-1][0]]
	rootM, sizeM := reRoot.FindSubmatch(trailer), reSize.FindSubmatch(trailer)
	if rootM == nil || sizeM == nil {
		return bad("trailer lacks /Root or /Size")
	}
	rootNum, _ := strconv.Atoi(string(rootM[1]))
	size, _ := strconv.Atoi(string(sizeM[1]))
	catalog, err := lastObject(in, rootNum)
	if err != nil {
		return bad("%v", err)
	}
	cm := reContents.FindAllSubmatch(in, -1)
	if len(cm) == 0 {
		return bad("no signature /Contents")
	}
	contentsHex := string(cm[len(cm)-1][1])
	contents, err := hex.DecodeString(contentsHex)
	if err != nil {
		return bad("signature /Contents: %v", err)
	}

	// Signer leaf and TSA leaf from the CMS and the token inside it.
	var cms asn1.RawValue
	if _, err := asn1.Unmarshal(contents, &cms); err != nil {
		return bad("CMS: %v", err)
	}
	p7, err := pkcs7.Parse(cms.FullBytes)
	if err != nil {
		return bad("CMS: %v", err)
	}
	signer := p7.GetOnlySigner()
	if signer == nil || len(p7.Signers) != 1 {
		return bad("CMS has no single signer certificate")
	}
	var tsaLeaf *x509.Certificate
	for _, at := range p7.Signers[0].UnauthenticatedAttributes {
		if at.Type.String() != oidTimestampTokenAttribute {
			continue
		}
		tok, err := pkcs7.Parse(at.Value.Bytes)
		if err != nil {
			return bad("timestamp token: %v", err)
		}
		tsaLeaf = tok.GetOnlySigner()
	}
	if tsaLeaf == nil {
		return bad("no signature timestamp: the input is not B-T")
	}

	type chainOf struct {
		name         string
		leaf, issuer *x509.Certificate
	}
	var chains []chainOf
	for _, c := range []struct {
		name string
		leaf *x509.Certificate
	}{{"signer", signer}, {"tsa", tsaLeaf}} {
		var iss *x509.Certificate
		for _, cand := range []*Cert{a.ca.SealingIntermediate, a.ca.TSAIntermediate} {
			if c.leaf.CheckSignatureFrom(cand.Cert) == nil {
				iss = cand.Cert
			}
		}
		if iss == nil {
			return bad("the %s certificate is not issued by this CA", c.name)
		}
		chains = append(chains, chainOf{c.name, c.leaf, iss})
	}

	// Evidence: OCSP for both leaves, the Root CRL for the intermediates.
	var ocsps, crls, certs [][]byte
	seen := map[string]bool{}
	addCert := func(c *x509.Certificate) {
		if !seen[string(c.Raw)] {
			seen[string(c.Raw)] = true
			certs = append(certs, c.Raw)
		}
	}
	for _, c := range chains {
		addCert(c.leaf)
		addCert(c.issuer)
	}
	addCert(a.ca.Root.Cert)
	if !f.OmitEvidence {
		client := &http.Client{Timeout: 5 * time.Second}
		for _, c := range chains {
			raw, resp, err := fetchOCSP(ctx, client, c.leaf, c.issuer)
			if err != nil {
				return nil, http.StatusServiceUnavailable, "evidence_unavailable", "", err
			}
			if resp.Status != ocsp.Good {
				return nil, http.StatusUnprocessableEntity, "revoked", c.name, fmt.Errorf("OCSP status %d for the %s leaf", resp.Status, c.name)
			}
			ocsps = append(ocsps, raw)
		}
		cdp := chains[0].issuer.CRLDistributionPoints
		if len(cdp) == 0 {
			return nil, http.StatusServiceUnavailable, "evidence_unavailable", "", fmt.Errorf("intermediate has no CDP")
		}
		der, err := httpGet(ctx, client, cdp[0])
		if err != nil {
			return nil, http.StatusServiceUnavailable, "evidence_unavailable", "", err
		}
		crl, err := x509.ParseRevocationList(der)
		if err != nil {
			return nil, http.StatusServiceUnavailable, "evidence_unavailable", "", err
		}
		for _, c := range chains {
			for _, e := range crl.RevokedCertificateEntries {
				if e.SerialNumber.Cmp(c.issuer.SerialNumber) == 0 {
					return nil, http.StatusUnprocessableEntity, "revoked", c.name, fmt.Errorf("the %s intermediate is on the Root CRL", c.name)
				}
			}
		}
		crls = append(crls, der)
	}

	// The update.
	var b bytes.Buffer
	b.Write(in)
	if !bytes.HasSuffix(in, []byte("\n")) {
		b.WriteByte('\n')
	}
	next := size
	offsets := map[int]int{}
	stream := func(der []byte) int {
		n := next
		next++
		offsets[n] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n<< /Length %d >>\nstream\n", n, len(der))
		b.Write(der)
		b.WriteString("\nendstream\nendobj\n")
		return n
	}
	refs := func(nums []int) string {
		var s []string
		for _, n := range nums {
			s = append(s, fmt.Sprintf("%d 0 R", n))
		}
		return "[" + strings.Join(s, " ") + "]"
	}
	var certN, ocspN, crlN []int
	for _, c := range certs {
		certN = append(certN, stream(c))
	}
	if f.PadBytes > 0 {
		certN = append(certN, stream(make([]byte, f.PadBytes)))
	}
	for _, o := range ocsps {
		ocspN = append(ocspN, stream(o))
	}
	for _, c := range crls {
		crlN = append(crlN, stream(c))
	}
	dssNum := next
	next++
	vriNum := 0
	if !f.OmitVRI {
		vriNum = next
		next++
	}
	var dss strings.Builder
	dss.WriteString("<<")
	if vriNum != 0 {
		fmt.Fprintf(&dss, " /VRI %d 0 R", vriNum)
	}
	dss.WriteString(" /Certs " + refs(certN))
	if len(crlN) > 0 {
		dss.WriteString(" /CRLs " + refs(crlN))
	}
	if len(ocspN) > 0 {
		dss.WriteString(" /OCSPs " + refs(ocspN))
	}
	dss.WriteString(" >>")
	offsets[dssNum] = b.Len()
	fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", dssNum, dss.String())
	if vriNum != 0 {
		key := sha1.Sum(contents) // #nosec G401 -- VRI key, ISO 32000-2 §12.8.4.4
		var vri strings.Builder
		fmt.Fprintf(&vri, "<< /%s << /Cert %s", strings.ToUpper(hex.EncodeToString(key[:])), refs(certN))
		if len(crlN) > 0 {
			vri.WriteString(" /CRL " + refs(crlN))
		}
		if len(ocspN) > 0 {
			vri.WriteString(" /OCSP " + refs(ocspN))
		}
		vri.WriteString(" >> >>")
		offsets[vriNum] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", vriNum, vri.String())
	}
	if f.AddForeignObject {
		n := next
		next++
		offsets[n] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n<< /Type /Annot /Subtype /Text /Rect [10 10 40 40] /Contents (injected) >>\nendobj\n", n)
	}
	// The catalog, same object number, plus /DSS.
	i := strings.LastIndex(catalog, ">>")
	if i < 0 {
		return bad("catalog dictionary")
	}
	offsets[rootNum] = b.Len()
	fmt.Fprintf(&b, "%d 0 obj\n%s /DSS %d 0 R %s\nendobj\n", rootNum, catalog[:i], dssNum, catalog[i:])

	xref := b.Len()
	b.WriteString("xref\n")
	fmt.Fprintf(&b, "%d 1\n%010d 00000 n \n", rootNum, offsets[rootNum])
	fmt.Fprintf(&b, "%d %d\n", size, next-size)
	for n := size; n < next; n++ {
		fmt.Fprintf(&b, "%010d 00000 n \n", offsets[n])
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root %d 0 R", next, rootNum)
	if m := reInfo.Find(trailer); m != nil {
		b.WriteString(" " + string(m))
	}
	fmt.Fprintf(&b, " /Prev %s", prevXref)
	if m := reID.Find(trailer); m != nil {
		b.WriteString(" " + string(m))
	}
	fmt.Fprintf(&b, " >>\nstartxref\n%d\n%%%%EOF\n", xref)

	out = b.Bytes()
	if f.AlterSignedRevision {
		out[7] ^= 0x01 // the minor version digit of %PDF-1.x
	}
	return out, 0, "", "", nil
}

// lastObject returns the dictionary text of the latest definition of an
// object, from "N G obj" to "endobj".
func lastObject(pdf []byte, num int) (string, error) {
	re := regexp.MustCompile(`(?m)^` + strconv.Itoa(num) + `\s+\d+\s+obj\b`)
	locs := re.FindAllIndex(pdf, -1)
	if len(locs) == 0 {
		return "", fmt.Errorf("object %d not found", num)
	}
	start := locs[len(locs)-1][1]
	end := bytes.Index(pdf[start:], []byte("endobj"))
	if end < 0 {
		return "", fmt.Errorf("object %d has no endobj", num)
	}
	return strings.TrimSpace(string(pdf[start : start+end])), nil
}

func fetchOCSP(ctx context.Context, c *http.Client, leaf, issuer *x509.Certificate) ([]byte, *ocsp.Response, error) {
	if len(leaf.OCSPServer) == 0 {
		return nil, nil, fmt.Errorf("certificate %q has no OCSP URL", leaf.Subject.CommonName)
	}
	body, err := ocsp.CreateRequest(leaf, issuer, nil)
	if err != nil {
		return nil, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, leaf.OCSPServer[0], bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/ocsp-request")
	resp, err := c.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("OCSP responder answered %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, nil, err
	}
	parsed, err := ocsp.ParseResponse(raw, issuer)
	if err != nil {
		return nil, nil, err
	}
	return raw, parsed, nil
}

func httpGet(ctx context.Context, c *http.Client, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %d", url, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}
