package unit

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	pdflib "github.com/digitorus/pdf"
	"github.com/google/uuid"

	pdfadapter "github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/adapter/pdf"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/augment"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/pades"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/seal"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealtest"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/transit"
)

// sealEnv is the whole pipeline of a PDF seal against the fakes: OpenBao
// (transit and KV), the TSA, the revocation endpoints and the augmenter.
type sealEnv struct {
	ca     *sealtest.CA
	bao    *sealtest.Transit
	tsa    *sealtest.TSA
	rev    *sealtest.Revocation
	aug    *sealtest.Augmenter
	keys   *transit.Client
	sealer *pades.PDFSealer
	verify *pades.Verifier
}

type sealEnvOpts struct {
	tsaURL  string // overrides the TSA the sealer asks (a proxy)
	cfg     func(*pades.Config)
	augment pades.Augmenter // overrides the augmenter client
	chains  seal.ChainSource
	options []pades.Option
	keyOpts []transit.Option
	noChain bool
}

func newSealEnv(t testing.TB, o sealEnvOpts) *sealEnv {
	t.Helper()
	e := &sealEnv{ca: sealtest.NewCA(t)}
	e.bao = sealtest.NewTransit(t, e.ca)
	e.tsa = sealtest.NewTSA(t, e.ca)
	e.rev = sealtest.NewRevocation(t, e.ca)
	e.aug = sealtest.NewAugmenter(t, e.ca)
	if !o.noChain {
		e.bao.WriteChain(tenantT, 1, sealtest.ChainOptions{})
	}
	e.keys = newTransit(t, e.bao, e.ca, o.keyOpts...)

	aug := o.augment
	if aug == nil {
		ac, err := augment.New(augment.Config{URL: e.aug.URL})
		if err != nil {
			t.Fatal(err)
		}
		aug = ac
	}
	var chains seal.ChainSource = e.keys
	if o.chains != nil {
		chains = o.chains
	}
	cfg := pades.Config{TSAURL: e.tsa.URL, TSAPolicyOID: e.tsa.Policy, TSABundle: e.ca.TSABundle, SigningBundle: e.ca.SigningBundle}
	if o.tsaURL != "" {
		cfg.TSAURL = o.tsaURL
	}
	if o.cfg != nil {
		o.cfg(&cfg)
	}
	var err error
	if e.sealer, err = pades.New(e.keys, chains, aug, cfg, o.options...); err != nil {
		t.Fatal(err)
	}
	if e.verify, err = pades.NewVerifier(e.keys, pades.VerifyOptions{
		TSA:           map[seal.TSAProfile]seal.TSATrust{seal.TSAPlatform: {Bundle: e.ca.TSABundle, PolicyOIDs: []string{e.tsa.Policy}}},
		SigningBundle: e.ca.SigningBundle,
	}); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *sealEnv) seal(in pades.PDFSeal) (pades.PDFSealed, error) {
	return e.sealer.SealPDF(context.Background(), tenantT, in)
}

func approval(t testing.TB) pades.PDFSeal {
	t.Helper()
	return pades.PDFSeal{
		PDF: sealtest.NewPDF(t), SignerName: "approver-uuid", Location: "department-uuid",
		Attributes: map[string]string{"role_level": "2", "auth_time": "2026-12-11T09:30:00Z", "signature_image_hash": "ab12"},
	}
}

func wantNoOutput(t testing.TB, got pades.PDFSealed, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected a failure")
	}
	if got.PDF != nil || got.KeyVersion != 0 || got.Level != "" {
		t.Fatalf("a failed seal returned output: %+v (SL-INV-2)", got)
	}
}

// markPNG is a small valid PNG.
func markPNG(t testing.TB, w, h int) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for x := 0; x < w; x++ {
		for y := 0; y < h; y++ {
			img.Set(x, y, color.NRGBA{R: 20, G: 60, B: 160, A: 255})
		}
	}
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// twoPagePDF is sealtest.NewPDF with a second page, to see which page the mark lands on.
func twoPagePDF(t testing.TB) []byte {
	t.Helper()
	objs := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] >>",
	}
	var b bytes.Buffer
	b.WriteString("%PDF-1.4\n")
	offsets := make([]int, len(objs))
	for i, o := range objs {
		offsets[i] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(objs)+1)
	for _, off := range offsets {
		fmt.Fprintf(&b, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, xref)
	return b.Bytes()
}

// LLD §8.2, SL-INV-12: a PDF that comes out is B-LT, verifies, and carries what
// went in.
func TestPDF_SealAndVerify(t *testing.T) {
	t.Parallel()
	e := newSealEnv(t, sealEnvOpts{})
	in := approval(t)
	in.Reason = ""
	got, err := e.seal(in)
	if err != nil {
		t.Fatal(err)
	}
	if got.KeyVersion != 1 || got.Level != pades.LevelBLT || got.TSAProfile != seal.TSAPlatform || got.SealedAt.IsZero() || got.SealedAt.Location() != time.UTC {
		t.Fatalf("result: %+v", got)
	}
	res, err := e.verify.VerifyPDF(context.Background(), tenantT, got.KeyVersion, got.PDF)
	if err != nil {
		t.Fatal(err)
	}
	if res.Level != pades.LevelBLT || res.SignerName != in.SignerName || res.Location != in.Location || res.Reason != "approved" ||
		res.TSAProfile != seal.TSAPlatform || len(res.Attributes) != 3 || res.Attributes["role_level"] != "2" {
		t.Fatalf("verify: %+v", res)
	}
	if d := time.Since(res.TimestampAt); d < 0 || d > time.Minute {
		t.Fatalf("token time %v", res.TimestampAt)
	}

	// Contact is the RFC 8785 form of the attributes: sorted keys, no spaces.
	sig, err := pdfadapter.ReadSignature(got.PDF)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"auth_time":"2026-12-11T09:30:00Z","role_level":"2","signature_image_hash":"ab12"}`; sig.Contact != want {
		t.Fatalf("Contact = %q", sig.Contact)
	}
	// One signature per transit sign call, with the pinned version and only a digest.
	reqs := e.bao.SignRequests()
	if len(reqs) != 1 || reqs[0].Version != 1 || len(reqs[0].Input) != 32 || !reqs[0].Prehashed || reqs[0].HashAlgorithm != "sha2-256" {
		t.Fatalf("sign requests: %+v", reqs)
	}
	if e.tsa.Requests() != 1 || e.aug.Requests() != 1 {
		t.Fatalf("tsa=%d augmenter=%d: pdfsign must not re-sign", e.tsa.Requests(), e.aug.Requests())
	}
}

// LLD §4.2: no attributes write no Contact, and an explicit reason is kept.
func TestPDF_NoAttributesNoContact(t *testing.T) {
	t.Parallel()
	e := newSealEnv(t, sealEnvOpts{})
	in := approval(t)
	in.Attributes, in.Reason = nil, "countersigned"
	got, err := e.seal(in)
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := pdfadapter.ReadSignature(got.PDF)
	res, err := e.verify.VerifyPDF(context.Background(), tenantT, 1, got.PDF)
	if err != nil || sig.Contact != "" || len(res.Attributes) != 0 || res.Reason != "countersigned" {
		t.Fatalf("contact=%q res=%+v err=%v", sig.Contact, res, err)
	}
}

// pageRects returns the /Rect of every annotation of every page, by page number.
func pageRects(t testing.TB, b []byte) map[int][][4]float64 {
	t.Helper()
	r, err := pdflib.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	out := map[int][][4]float64{}
	for n := 1; n <= r.NumPage(); n++ {
		annots := r.Page(n).V.Key("Annots")
		for i := 0; i < annots.Len(); i++ {
			rect := annots.Index(i).Key("Rect")
			if rect.Len() != 4 {
				continue
			}
			out[n] = append(out[n], [4]float64{rect.Index(0).Float64(), rect.Index(1).Float64(), rect.Index(2).Float64(), rect.Index(3).Float64()})
		}
	}
	return out
}

// LLD §7.4, SL-INV-7: the mark is 200 x 70 points at (360, 36) on the last page.
func TestPDF_MarkPlacement(t *testing.T) {
	t.Parallel()
	e := newSealEnv(t, sealEnvOpts{})
	in := approval(t)
	in.PDF, in.Mark = twoPagePDF(t), markPNG(t, 120, 40)
	got, err := e.seal(in)
	if err != nil {
		t.Fatal(err)
	}
	if pades.MarkX != 360 || pades.MarkY != 36 || pades.MarkWidth != 200 || pades.MarkHeight != 70 {
		t.Fatal("the mark constants changed: that breaks the sealed format")
	}
	rects := pageRects(t, got.PDF)
	if len(rects[1]) != 0 || len(rects[2]) != 1 || rects[2][0] != [4]float64{360, 36, 560, 106} {
		t.Fatalf("annotation rectangles by page: %v", rects)
	}
	if _, err := e.verify.VerifyPDF(context.Background(), tenantT, 1, got.PDF); err != nil {
		t.Fatal(err)
	}
	// A JPEG is accepted too, and no mark means no visible annotation rectangle with an appearance.
	in.Mark = nil
	if got, err = e.seal(in); err != nil {
		t.Fatal(err)
	}
	for _, r := range pageRects(t, got.PDF)[2] {
		if r[2]-r[0] > 0 && r[3]-r[1] > 0 {
			t.Fatalf("a visible rectangle without a mark: %v", r)
		}
	}
}

// LLD §8.2 step 5, §15.2: inputs are checked before any call to OpenBao or the TSA.
func TestPDF_InputsRefused(t *testing.T) {
	t.Parallel()
	e := newSealEnv(t, sealEnvOpts{options: []pades.Option{pades.WithMaxPDFSize(1 << 20), pades.WithMaxMarkSize(4 << 10), pades.WithFieldLimit(32)}})
	long := strings.Repeat("x", 33)
	bigMark := markPNG(t, 64, 64)
	noisy := image.NewNRGBA(image.Rect(0, 0, 90, 90))
	_, _ = rand.New(rand.NewSource(1)).Read(noisy.Pix) //nolint:gosec // reproducible noise for a size test
	var noise bytes.Buffer
	_ = png.Encode(&noise, noisy)
	for name, mod := range map[string]func(*pades.PDFSeal){
		"empty PDF":                 func(s *pades.PDFSeal) { s.PDF = nil },
		"not a PDF":                 func(s *pades.PDFSeal) { s.PDF = []byte("hello world") },
		"truncated PDF":             func(s *pades.PDFSeal) { s.PDF = s.PDF[:len(s.PDF)/2] },
		"oversized PDF":             func(s *pades.PDFSeal) { s.PDF = append(append([]byte(nil), s.PDF...), make([]byte, 2<<20)...) },
		"mark that is not an image": func(s *pades.PDFSeal) { s.Mark = []byte("GIF89a not really") },
		"mark over the limit":       func(s *pades.PDFSeal) { s.Mark = noise.Bytes() },
		"signer name too long":      func(s *pades.PDFSeal) { s.SignerName = long },
		"location too long":         func(s *pades.PDFSeal) { s.Location = long },
		"reason too long":           func(s *pades.PDFSeal) { s.Reason = long },
		"attribute key too long":    func(s *pades.PDFSeal) { s.Attributes = map[string]string{long: "v"} },
		"attribute value too long":  func(s *pades.PDFSeal) { s.Attributes = map[string]string{"k": long} },
		"control character name":    func(s *pades.PDFSeal) { s.SignerName = "a\x00b" },
		"newline in location":       func(s *pades.PDFSeal) { s.Location = "a\nb" },
		"control in attribute":      func(s *pades.PDFSeal) { s.Attributes = map[string]string{"k": "v\x07"} },
		"invalid UTF-8":             func(s *pades.PDFSeal) { s.SignerName = "a\xffb" },
	} {
		in := approval(t)
		in.Mark = bigMark
		mod(&in)
		got, err := e.seal(in)
		if err == nil {
			t.Errorf("%s: sealed", name)
			continue
		}
		wantNoOutput(t, got, err)
		if !errors.Is(err, sealerr.ErrInvalidInput) || sealerr.ReasonOf(err) != sealerr.ReasonInvalidInput {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(e.bao.SignRequests()) != 0 || e.tsa.Requests() != 0 || e.aug.Requests() != 0 {
		t.Fatal("an invalid input reached a dependency")
	}
	// The same call with valid input works.
	in := approval(t)
	in.Mark = bigMark
	if _, err := e.seal(in); err != nil {
		t.Fatal(err)
	}
}

// LLD §8.2 step 5: a decompression bomb in the mark is refused by its header.
func TestPDF_MarkBombRefused(t *testing.T) {
	t.Parallel()
	e := newSealEnv(t, sealEnvOpts{})
	// 6000 x 6000 pixels of one grey compresses to a few tens of KiB.
	var b bytes.Buffer
	if err := png.Encode(&b, image.NewGray(image.Rect(0, 0, 6000, 6000))); err != nil {
		t.Fatal(err)
	}
	if b.Len() > 512<<10 {
		t.Fatalf("the test image is %d bytes: not a bomb under the default limit", b.Len())
	}
	in := approval(t)
	in.Mark = b.Bytes()
	got, err := e.seal(in)
	wantNoOutput(t, got, err)
	if !errors.Is(err, sealerr.ErrInvalidInput) {
		t.Fatalf("%v", err)
	}
}

// LLD §4.4, §7.2: the sealable version, rotation, certificate validity.
func TestPDF_RotationWithoutChainUsesPrevious(t *testing.T) {
	t.Parallel()
	e := newSealEnv(t, sealEnvOpts{})
	e.bao.Rotate(tenantT) // transit rotate: version 2 is current, no certificate yet
	got, err := e.seal(approval(t))
	if err != nil || got.KeyVersion != 1 {
		t.Fatalf("during rotation: %+v %v", got.KeyVersion, err)
	}
	e.bao.WriteChain(tenantT, 2, sealtest.ChainOptions{})
	got2, err := e.seal(approval(t))
	if err != nil || got2.KeyVersion != 2 {
		t.Fatalf("after the chain appears: %v %v", got2.KeyVersion, err)
	}
	// Each verifies against the version it recorded: the old seal still verifies.
	for _, g := range []pades.PDFSealed{got, got2} {
		if _, err := e.verify.VerifyPDF(context.Background(), tenantT, g.KeyVersion, g.PDF); err != nil {
			t.Fatalf("version %d: %v", g.KeyVersion, err)
		}
	}
	if _, err := e.verify.VerifyPDF(context.Background(), tenantT, 2, got.PDF); sealerr.ReasonOf(err) != sealerr.ReasonSignatureInvalid {
		t.Fatalf("a PDF signed with version 1 must not verify as version 2: %v", err)
	}
}

// LLD §8.2 step 2, SL-INV-4: one version for the whole seal, even if the key
// rotates while the seal is in flight.
func TestPDF_PinsKeyVersion(t *testing.T) {
	t.Parallel()
	ca := sealtest.NewCA(t)
	bao := sealtest.NewTransit(t, ca)
	tsa := sealtest.NewTSA(t, ca)
	bao.WriteChain(tenantT, 1, sealtest.ChainOptions{})
	var once sync.Once
	// Rotate, and publish the new chain, when the TSA request arrives: after
	// the signature was made and before the seal is done.
	rotating := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		once.Do(func() {
			bao.Rotate(tenantT)
			bao.WriteChain(tenantT, 2, sealtest.ChainOptions{})
		})
		body, _ := io.ReadAll(r.Body)
		resp, err := http.Post(tsa.URL, r.Header.Get("Content-Type"), bytes.NewReader(body)) //nolint:noctx,gosec // local test server
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
		_, _ = io.Copy(w, resp.Body)
	}))
	t.Cleanup(rotating.Close)

	sealtest.NewRevocation(t, ca)
	aug := sealtest.NewAugmenter(t, ca)
	keys := newTransit(t, bao, ca)
	ac, err := augment.New(augment.Config{URL: aug.URL})
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := pades.New(keys, keys, ac, pades.Config{TSAURL: rotating.URL, TSAPolicyOID: tsa.Policy, TSABundle: ca.TSABundle, SigningBundle: ca.SigningBundle})
	if err != nil {
		t.Fatal(err)
	}
	got, err := sealer.SealPDF(context.Background(), tenantT, approval(t))
	if err != nil {
		t.Fatal(err)
	}
	if got.KeyVersion != 1 {
		t.Fatalf("recorded version %d, signed with 1", got.KeyVersion)
	}
	for _, r := range bao.SignRequests() {
		if r.Version != 1 {
			t.Fatalf("a sign call used version %d: %+v", r.Version, r)
		}
	}
	if bao.Latest(tenantT) != 2 {
		t.Fatal("the rotation did not happen during the seal")
	}
	v, err := pades.NewVerifier(keys, pades.VerifyOptions{
		TSA:           map[seal.TSAProfile]seal.TSATrust{seal.TSAPlatform: {Bundle: ca.TSABundle, PolicyOIDs: []string{tsa.Policy}}},
		SigningBundle: ca.SigningBundle,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.VerifyPDF(context.Background(), tenantT, 1, got.PDF); err != nil {
		t.Fatal(err)
	}
}

// LLD §7.2, §8.2 step 3: an unusable certificate is refused before anything is signed.
func TestPDF_ExpiredCertRefused(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		opts   sealtest.ChainOptions
		reason string
	}{
		{"expired", sealtest.ChainOptions{Expired: true}, sealerr.ReasonCertExpired},
		{"untrusted", sealtest.ChainOptions{Untrusted: true}, sealerr.ReasonCertUntrusted},
		{"another key", sealtest.ChainOptions{WrongKey: true}, sealerr.ReasonNoChain},
		{"garbage", sealtest.ChainOptions{Garbage: true}, sealerr.ReasonNoChain},
		{"a CA certificate as the leaf", sealtest.ChainOptions{Leaf: sealtest.LeafOptions{AsCA: true}}, sealerr.ReasonCertUntrusted},
		{"a key usage without signatures", sealtest.ChainOptions{Leaf: sealtest.LeafOptions{KeyUsage: x509.KeyUsageKeyEncipherment}}, sealerr.ReasonCertUntrusted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newSealEnv(t, sealEnvOpts{noChain: true})
			e.bao.WriteChain(tenantT, 1, tc.opts)
			got, err := e.seal(approval(t))
			wantNoOutput(t, got, err)
			wantReason(t, err, sealerr.ErrSealingUnavailable, tc.reason)
			if len(e.bao.SignRequests()) != 0 || e.tsa.Requests() != 0 {
				t.Fatal("something was signed or stamped")
			}
		})
	}
	t.Run("no chain at all", func(t *testing.T) {
		e := newSealEnv(t, sealEnvOpts{noChain: true})
		got, err := e.seal(approval(t))
		wantNoOutput(t, got, err)
		wantReason(t, err, sealerr.ErrSealingUnavailable, sealerr.ReasonNoChain)
	})
}

// chainOverride answers Chain with its own chain, as a faulty ChainSource would.
type chainOverride struct {
	seal.ChainSource
	chain []*x509.Certificate
}

func (c chainOverride) Chain(context.Context, uuid.UUID, int) ([]*x509.Certificate, error) {
	return c.chain, nil
}

// SL-INV-9: the sealer does not take a ChainSource's word that the certificate
// is the tenant's: a foreign leaf, an untrusted chain and an expired one are refused.
func TestPDF_ChainSourceIsNotTrusted(t *testing.T) {
	t.Parallel()
	base := newSealEnv(t, sealEnvOpts{})
	foreign := sealtest.NewCA(t)
	pub := base.bao.PublicKey(tenantT, 1)
	wrongKey := foreign.IssueSealingLeaf(t, base.bao.PublicKey(uuid.New(), 1), sealtest.LeafOptions{}) // a key of another tenant
	untrusted := foreign.IssueSealingLeaf(t, pub, sealtest.LeafOptions{})
	expired := base.ca.IssueSealingLeaf(t, pub, sealtest.LeafOptions{NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-24 * time.Hour)})
	for name, tc := range map[string]struct {
		chain  []*x509.Certificate
		reason string
	}{
		"a leaf for another key":   {[]*x509.Certificate{wrongKey.Cert, base.ca.SealingIntermediate.Cert}, sealerr.ReasonNoChain},
		"a chain that is not ours": {[]*x509.Certificate{untrusted.Cert, foreign.SealingIntermediate.Cert}, sealerr.ReasonCertUntrusted},
		"an expired leaf":          {[]*x509.Certificate{expired.Cert, base.ca.SealingIntermediate.Cert}, sealerr.ReasonCertExpired},
		"an empty chain":           {nil, sealerr.ReasonNoChain},
	} {
		got, err := base.sealerWith(t, chainOverride{base.keys, tc.chain}).SealPDF(context.Background(), tenantT, approval(t))
		wantNoOutput(t, got, err)
		if sealerr.ReasonOf(err) != tc.reason || !errors.Is(err, sealerr.ErrSealingUnavailable) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(base.bao.SignRequests()) != 0 {
		t.Fatal("something was signed")
	}
}

// augClient is the default augmenter client for the fake augmenter.
func (e *sealEnv) augClient(t testing.TB) pades.Augmenter {
	t.Helper()
	ac, err := augment.New(augment.Config{URL: e.aug.URL})
	if err != nil {
		t.Fatal(err)
	}
	return ac
}

// sealerWith is a second sealer over the same fakes with another ChainSource.
func (e *sealEnv) sealerWith(t testing.TB, chains seal.ChainSource) *pades.PDFSealer {
	t.Helper()
	s, err := pades.New(e.keys, chains, e.augClient(t), pades.Config{
		TSAURL: e.tsa.URL, TSAPolicyOID: e.tsa.Policy, TSABundle: e.ca.TSABundle, SigningBundle: e.ca.SigningBundle,
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// LLD §8.2 step 9: the sealer checks the timestamp pdfsign obtained, because
// pdfsign checks only the status, imprint and nonce.
func TestPDF_TimestampReverified(t *testing.T) {
	t.Parallel()
	ca := sealtest.NewCA(t)
	for _, tc := range []struct {
		name   string
		faults sealtest.TSAFaults
		reason string
	}{
		{"untrusted chain", sealtest.TSAFaults{UntrustedChain: true}, sealerr.ReasonTimestampUntrusted},
		{"no certificate in the token", sealtest.TSAFaults{NoCertificate: true}, sealerr.ReasonTimestampUntrusted},
		{"EKU not critical", sealtest.TSAFaults{Leaf: ca.IssueTSALeaf(t, sealtest.LeafOptions{EKU: sealtest.EKUNonCritical})}, sealerr.ReasonTimestampUntrusted},
		{"wrong policy", sealtest.TSAFaults{WrongPolicy: "1.3.6.1.4.1.99999.2"}, sealerr.ReasonTimestampRefused},
		{"ESSCertIDv2 names another certificate", sealtest.TSAFaults{ESSMismatch: true}, sealerr.ReasonTimestampRefused},
		{"genTime far ahead", sealtest.TSAFaults{Skew: 10 * time.Minute}, sealerr.ReasonTimestampRefused},
		{"genTime far behind", sealtest.TSAFaults{Skew: -10 * time.Minute}, sealerr.ReasonTimestampRefused},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newSealEnv(t, sealEnvOpts{})
			e.tsa.CA = ca
			e.tsa.SetFaults(tc.faults)
			got, err := e.seal(approval(t))
			wantNoOutput(t, got, err)
			if !errors.Is(err, sealerr.ErrTimestampUnavailable) {
				t.Fatalf("%v", err)
			}
			if e.aug.Requests() != 0 {
				t.Fatal("an unverified B-T PDF went to the augmenter")
			}
		})
	}
}
