package contract

import (
	"bytes"
	"context"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/augment"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/pades"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealtest"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/transit"
)

// The signed revision of a sealed PDF (LLD §14.3 item 2, SL-P5, §7.4): what the
// library appends to the input to make the B-T PDF, frozen at v0.1.0. The DSS
// revision the augmenter adds is excluded (SL-D-6).
//
// pdfsign v1.0.0 decides some bytes itself, so they cannot be frozen and the
// test masks them. This is the complete list; anything else that differs
// between two runs fails the determinism check below:
//
//   - /Contents: the hex of the CMS signature and timestamp token (keys, nonce,
//     times and DER lengths vary per run);
//   - /ByteRange: the offsets after /Contents, which follow its length (pdfsign
//     sizes the reservation from the actual signature);
//   - /M: the signing time, taken from time.Now() inside pdfsign (execute.go) in
//     the local zone, so it is neither injectable nor in UTC;
//   - the cross-reference offsets and startxref of the appended section (the
//     classic table's entries, or the data of the cross-reference stream when the
//     input uses one), for the same length reason.
//
// Everything else is frozen: object numbers and order, the signature
// dictionary (/Filter, /SubFilter, /Prop_Build, /TransformMethod,
// /DigestMethod, /Name, /Location, /Reason, /ContactInfo), the signature
// field, the catalog update, the mark's appearance and rectangle (360, 36,
// 200 x 70, last page), /Info, /ID and /Prev.

var masks = []struct {
	re   *regexp.Regexp
	with string
}{
	{regexp.MustCompile(`/ByteRange \[[0-9 ]+\]\s*`), "/ByteRange [MASKED] "},
	{regexp.MustCompile(`/Contents\s*<[0-9a-fA-F]+>`), "/Contents <MASKED>"},
	{regexp.MustCompile(`/M \(D:[^)]*\)`), "/M (D:MASKED)"},
	{regexp.MustCompile(`\d{10} (\d{5} [nf])`), "MASKED $1"},
	{regexp.MustCompile(`startxref\s+\d+`), "startxref\nMASKED"},
	{regexp.MustCompile(`(?s)(/Type /XRef.*?stream\n).*?(\nendstream)`), "${1}MASKED${2}"},
}

func normalise(b []byte) []byte {
	for _, m := range masks {
		b = m.re.ReplaceAll(b, []byte(m.with))
	}
	return b
}

// capture is an augmenter that keeps the B-T PDF it was given and then
// delegates, so the test sees the signed revision exactly as SealPDF made it.
type capture struct {
	inner pades.Augmenter
	bt    []byte
}

func (c *capture) Extend(ctx context.Context, pdf []byte) ([]byte, error) {
	c.bt = append([]byte(nil), pdf...)
	return c.inner.Extend(ctx, pdf)
}

// mark is a fixed PNG: png.Encode is deterministic.
func mark(t *testing.T) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, 120, 40))
	for x := 0; x < 120; x++ {
		for y := 0; y < 40; y++ {
			img.Set(x, y, color.NRGBA{R: uint8(x * 2), G: uint8(y * 6), B: 160, A: 255})
		}
	}
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// signedRevision seals in with a fresh set of fakes and returns the B-T PDF.
func signedRevision(t *testing.T, in []byte) []byte {
	t.Helper()
	ca := sealtest.NewCA(t)
	bao := sealtest.NewTransit(t, ca)
	tsa := sealtest.NewTSA(t, ca)
	sealtest.NewRevocation(t, ca)
	aug := sealtest.NewAugmenter(t, ca)
	tenant := uuid.MustParse("6f1c2a9e-3b7d-4e21-9a55-0c4d8e7f1a23")
	bao.WriteChain(tenant, 1, sealtest.ChainOptions{})
	tok := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte(sealtest.StaticToken), 0o600); err != nil {
		t.Fatal(err)
	}
	keys, err := transit.New(transit.Config{
		Addr: bao.URL, Mount: bao.Mount, SealingKeyTemplate: bao.SealingKeyTemplate, ChainPathTemplate: bao.ChainPathTemplate,
		TokenFile: tok, CAFile: bao.CAFile, Timeout: 5 * time.Second,
	}, transit.WithSigningBundle(ca.SigningBundle))
	if err != nil {
		t.Fatal(err)
	}
	ac, err := augment.New(augment.Config{URL: aug.URL})
	if err != nil {
		t.Fatal(err)
	}
	cap := &capture{inner: ac}
	sealer, err := pades.New(keys, keys, cap, pades.Config{TSAURL: tsa.URL, TSAPolicyOID: tsa.Policy, TSABundle: ca.TSABundle, SigningBundle: ca.SigningBundle})
	if err != nil {
		t.Fatal(err)
	}
	_, err = sealer.SealPDF(context.Background(), tenant, pades.PDFSeal{
		PDF: in, SignerName: "9e2d4c6b-1a3f-4b7e-8c5d-0f9a2e1b3c7d", Location: "d41c8e2b-9f7a-4e3c-b1d6-7a5e9c0f2b48",
		Mark: mark(t), Attributes: map[string]string{"role_level": "3", "auth_time": "2026-12-11T09:30:00Z"},
	})
	// The signed revision is complete, and already checked by SealPDF (step 9),
	// when the augmenter is called. The test-only augmenter writes no DSS over an
	// input with object streams (the real one does: eudss-augmented-objstm.pdf),
	// so for that sample the seal ends there and only the revision is used.
	if cap.bt == nil {
		t.Fatalf("the augmenter was never called: %v", err)
	}
	if err != nil && sealerr.ReasonOf(err) != sealerr.ReasonAugmentInvalid {
		t.Fatal(err)
	}
	return cap.bt
}

func TestByteCompat_SignedRevision(t *testing.T) {
	for _, tc := range []struct{ input, golden string }{
		{"tender-sample-classic.pdf", "tender-sample-classic.signed-revision.golden"},
		{"tender-sample-objstm.pdf", "tender-sample-objstm.signed-revision.golden"},
	} {
		t.Run(tc.input, func(t *testing.T) {
			in, err := os.ReadFile(filepath.Join("testdata", tc.input)) //nolint:gosec // fixture
			if err != nil {
				t.Fatal(err)
			}
			a, b := signedRevision(t, in), signedRevision(t, in)
			// The signed revision starts with the input byte for byte: an
			// incremental update, never a rewrite.
			if !bytes.HasPrefix(a, in) || !bytes.HasPrefix(b, in) {
				t.Fatal("the signed revision does not begin with the input")
			}
			na, nb := normalise(a[len(in):]), normalise(b[len(in):])
			if !bytes.Equal(na, nb) {
				t.Fatalf("two seals of the same input differ outside the documented masks:\n%s\n----\n%s", na, nb)
			}
			golden(t, tc.golden, na)
		})
	}
}
