package unit

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/digitorus/pdfsign"
	"github.com/google/uuid"
	"golang.org/x/crypto/ocsp"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/adapter/pdf"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/core/verify"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/pades"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealtest"
)

// The canonical tests of LLD §14.5 that pin the verification side. The ones
// that need SealPDF, the transit client or the TSA client are listed in
// docs/test-matrix.md as gated.

func vReason(t *testing.T, err error, want string) {
	t.Helper()
	ve, ok := errors.AsType[*sealerr.VerifyError](err)
	if !ok || ve.Reason != want {
		t.Fatalf("want reason %q, got %v", want, err)
	}
}

// SL-INV-9: a PDF signed with a certificate that does not match the tenant key
// fails, even with a genuine token and a chain that is trusted.
func TestVerifyPDF_ForeignCertRejected(t *testing.T) {
	t.Parallel()
	s := newSealed(t, sealtest.AugmenterFaults{})
	other, _ := newKeyLeaf(t, s.ca) // a different tenant key from the same CA
	v := s.verifier(t, nil, staticKey{&other.PublicKey})
	_, err := s.verify(t, v, s.lt)
	vReason(t, err, sealerr.ReasonSignatureInvalid)
	if _, err := s.verify(t, s.verifier(t, nil, nil), s.lt); err != nil {
		t.Fatalf("with the right key it verifies: %v", err)
	}
}

// SL-INV-11: a second incremental update, or an update that is not DSS-only,
// fails.
func TestVerifyPDF_IncrementalUpdateRejected(t *testing.T) {
	t.Parallel()
	raw := fixture(t, "eudss-augmented-classic.pdf")
	v := eudssVerifier(t, "classic")
	if _, err := v.VerifyPDF(context.Background(), uuid.Nil, 1, raw); err != nil {
		t.Fatal(err)
	}
	// A well-formed second update: one more object, its own table and trailer.
	prev := regexp.MustCompile(`startxref\s+(\d+)\s+%%EOF\s*$`).FindSubmatch(raw)[1]
	obj := "99 0 obj\n<< /Type /Foo >>\nendobj\n"
	second := append(append([]byte(nil), raw...), '\n')
	objOff := len(second)
	second = append(second, obj...)
	xref := len(second)
	second = append(second, fmt.Sprintf("xref\n99 1\n%010d 00000 n \ntrailer\n<< /Size 100 /Root 21 0 R /Info 11 0 R /Prev %s >>\nstartxref\n%d\n%%%%EOF\n", objOff, prev, xref)...)
	_, err := v.VerifyPDF(context.Background(), uuid.Nil, 1, second)
	vReason(t, err, sealerr.ReasonSignatureInvalid)
	// Anything appended after the final %%EOF is refused too.
	// The reader cannot even open it: refused as invalid input, never verified.
	if res, err := v.VerifyPDF(context.Background(), uuid.Nil, 1, append(append([]byte(nil), raw...), "x"...)); err == nil {
		t.Fatalf("verified: %+v", res)
	}
}

// SL-INV-11: a DSS update that also changes a page fails.
func TestVerifyPDF_DSSUpdateWithPageChangeRejected(t *testing.T) {
	t.Parallel()
	base := fixture(t, "tender-sample-objstm.pdf")
	// Object 9 is a page of the sample. An update that rewrites it as well as
	// adding the DSS is refused; so is a rewritten catalog that moves /Pages.
	for name, u := range map[string]upd{
		"page object rewritten":     {extraObj: "9 0 obj\n<< /Type /Page /Parent 13 0 R /Contents 14 0 R /MediaBox [0 0 1 1] >>\nendobj\n", extraNum: 9},
		"catalog /Pages redirected": {pagesRef: "9 0 R"},
	} {
		all, end := u.build(t, base)
		if _, err := pdf.CheckRevisions(all, end, 1<<20); !errors.Is(err, pdf.ErrRevision) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// §7.5.3: a B-LT PDF verifies with no network after every certificate has
// expired, because chains and evidence are judged at the token's time.
func TestVerifyPDF_LTOfflineAfterExpiry(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"classic", "objstm"} {
		raw := fixture(t, "eudss-augmented-"+kind+".pdf")
		far := fixedClock{t: time.Now().AddDate(30, 0, 0)} // past every certificate's NotAfter
		v := eudssVerifier(t, kind, pades.WithClock(far))
		res, err := v.VerifyPDF(context.Background(), uuid.Nil, 1, raw)
		if err != nil || res.Level != pades.LevelBLT {
			t.Fatalf("%s: %v %+v", kind, err, res)
		}
	}
}

// SL-INV-10, seal time: a token over other data is refused while the PDF is
// signed (pdfsign checks the message imprint of the reply). The verification
// half is TestVerify_ImprintIsSHA256OfSignature and, for PDFs, the imprint
// check in VerifyPDF (SHA-256 of the CMS signature value).
func TestPDF_TimestampImprintChecked(t *testing.T) {
	t.Parallel()
	var msg string
	failed := func() (failed bool) {
		defer func() {
			if r := recover(); r != nil {
				if _, ok := r.(fatalSentinel); !ok {
					panic(r)
				}
				failed = true
			}
		}()
		newSignedWith(msgTB{TB: t, msg: &msg}, pdfsign.PAdES_B_T, sealtest.TSAFaults{WrongImprint: true})
		return false
	}()
	if !failed || !strings.Contains(msg, "imprint") {
		t.Fatalf("pdfsign accepted a token over other data (failed=%v, %q)", failed, msg)
	}
}

// msgTB is a testing.TB whose Fatal records its message and unwinds, so a test
// can assert that a helper refused something.
type msgTB struct {
	testing.TB
	msg *string
}

func (msgTB) Helper() {}
func (m msgTB) Fatalf(f string, a ...any) {
	*m.msg = fmt.Sprintf(f, a...)
	panic(fatalSentinel{})
}
func (m msgTB) Fatal(a ...any) { *m.msg = fmt.Sprint(a...); panic(fatalSentinel{}) }

// §7.5.1 rule 1: OCSP produced before the signature time is refused.
func TestPDF_OCSPProducedBeforeTRefused(t *testing.T) {
	t.Parallel()
	x := newLT(t, sealtest.AugmenterFaults{}, &sealtest.RevocationFaults{ProducedAtOffset: -time.Hour})
	reasonIs(t, pdf.CheckLongTerm(x.in), sealerr.ReasonRevocationMissing)
}

// §7.5.1 rule 3: a revoked signer or TSA certificate is refused.
func TestPDF_RevokedSignerRefused(t *testing.T) {
	t.Parallel()
	x := newLT(t, sealtest.AugmenterFaults{}, nil)
	x.f.rev.Revoke(x.f.leaf, x.in.T.Add(-time.Hour), ocsp.KeyCompromise)
	x.in.DSS = withOCSP(t, x, x.in.Signer, issuerOf(x.f.ca, x.in.Signer))
	reasonIs(t, pdf.CheckLongTerm(x.in), sealerr.ReasonCertRevoked)
}

func TestPDF_RevokedTSARefused(t *testing.T) {
	t.Parallel()
	x := newLT(t, sealtest.AugmenterFaults{}, nil)
	x.f.rev.Revoke(x.f.tsa.Leaf, x.in.T.Add(-time.Hour), ocsp.KeyCompromise)
	x.in.DSS = withOCSP(t, x, x.in.TSA, issuerOf(x.f.ca, x.in.TSA))
	reasonIs(t, pdf.CheckLongTerm(x.in), sealerr.ReasonCertRevoked)
}

// SL-INV-12 (verification side): a PDF without its DSS is not B-LT and is
// refused; one with the evidence for every non-root certificate is accepted.
func TestPDF_IsBLT(t *testing.T) {
	t.Parallel()
	s := newSealed(t, sealtest.AugmenterFaults{})
	res, err := s.verify(t, s.verifier(t, nil, nil), s.lt)
	if err != nil || res.Level != pades.LevelBLT {
		t.Fatalf("%v %+v", err, res)
	}
	_, err = s.verify(t, s.verifier(t, nil, nil), s.pdf)
	vReason(t, err, sealerr.ReasonSignatureInvalid)
	// Evidence for one leaf only is not enough.
	x := newLT(t, sealtest.AugmenterFaults{}, nil)
	d := *x.in.DSS
	d.OCSPs = d.OCSPs[:1]
	x.in.DSS = &d
	reasonIs(t, pdf.CheckLongTerm(x.in), sealerr.ReasonRevocationMissing)
}

// SL-INV-10: the imprint a record token must carry is SHA-256 of the
// signature; a token over anything else is refused by the core verifier.
func TestVerify_ImprintIsSHA256OfSignature(t *testing.T) {
	t.Parallel()
	f := newTSAFixture(t)
	other := sha256.Sum256([]byte("something else"))
	tok, _, _ := f.stamp(t, other[:], tokenSpec{})
	tt, err := verify.NewTokenTrust(f.bundle.Roots, f.bundle.Intermediates, []string{policyNow})
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256([]byte("the signature"))
	if _, err := verify.CheckToken(tok, want[:], tt); !errors.Is(err, verify.ErrImprint) {
		t.Fatalf("got %v", err)
	}
}

// SL-INV-6: the library holds no private key. No non-test file outside
// pkg/sealtest names a PrivateKey type or a crypto.Signer.
func TestInvariant_NoPrivateKeyInLibrary(t *testing.T) {
	t.Parallel()
	fset := token.NewFileSet()
	for _, root := range []string{"../../pkg", "../../internal"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") ||
				strings.Contains(filepath.ToSlash(path), "pkg/sealtest/") {
				return err
			}
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			ast.Inspect(f, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok {
					name := sel.Sel.Name
					// A crypto.Signer that asks the key service to sign holds no key:
					// the transit packages offer one (CryptoSigner, §5.3, §10.5).
					keyless := strings.Contains(filepath.ToSlash(path), "adapter/transit/") || strings.Contains(filepath.ToSlash(path), "pkg/transit/")
					if name == "PrivateKey" || (name == "Signer" && isIdent(sel.X, "crypto") && !keyless) {
						t.Errorf("%s: %s names %s.%s", fset.Position(sel.Pos()), path, exprName(sel.X), name)
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func isIdent(e ast.Expr, name string) bool { id, ok := e.(*ast.Ident); return ok && id.Name == name }

func exprName(e ast.Expr) string {
	if id, ok := e.(*ast.Ident); ok {
		return id.Name
	}
	return "?"
}
