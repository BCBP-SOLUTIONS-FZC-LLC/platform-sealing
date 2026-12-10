package unit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/digitorus/pdfsign"
	"golang.org/x/crypto/ocsp"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/adapter/pdf"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/core/verify"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealtest"
)

// lt is a verified B-LT PDF broken down for the LT rules.
type lt struct {
	f   *bt
	out []byte
	cms *pdf.CMS
	in  pdf.LongTerm
}

func newLT(t *testing.T, faults sealtest.AugmenterFaults, rev *sealtest.RevocationFaults) *lt {
	t.Helper()
	f := newBT(t)
	if rev != nil {
		f.rev.SetFaults(*rev)
	}
	f.aug.SetFaults(faults)
	status, out, _ := extend(t, f.aug.URL, f.pdf)
	if status != 200 {
		t.Fatalf("augmenter: %d %.200s", status, out)
	}
	sig, err := pdf.ReadSignature(out)
	if err != nil {
		t.Fatal(err)
	}
	cms, err := pdf.VerifyCMS(sig.Contents, sig.Covered)
	if err != nil {
		t.Fatal(err)
	}
	imprint := sha256.Sum256(cms.SignatureValue)
	oid, _ := verify.ParseOID(sealtest.DefaultTSAPolicy)
	tok, err := verify.CheckToken(cms.Token, imprint[:], verify.TokenTrust{
		Roots: f.ca.TSABundle.Roots, Intermediates: f.ca.TSABundle.Intermediates, PolicyOIDs: []asn1.ObjectIdentifier{oid},
	})
	if err != nil {
		t.Fatal(err)
	}
	dss, err := pdf.CheckRevisions(out, sig.SignedEnd, 1<<20)
	if err != nil || dss == nil {
		t.Fatalf("revisions: %v", err)
	}
	return &lt{f: f, out: out, cms: cms, in: pdf.LongTerm{
		T: tok.Time, Signer: cms.Signer, TSA: tok.Signer,
		SignerTrust: &pdf.Trust{Roots: f.ca.SigningBundle.Roots, Intermediates: f.ca.SigningBundle.Intermediates},
		TSATrust:    pdf.Trust{Roots: f.ca.TSABundle.Roots, Intermediates: f.ca.TSABundle.Intermediates},
		Embedded:    append(append([]*x509.Certificate(nil), cms.Certs...), tok.Certs...), DSS: dss,
	}}
}

func reasonIs(t *testing.T, err error, want string) {
	t.Helper()
	if want == "" {
		if err != nil {
			t.Fatalf("want ok, got %v", err)
		}
		return
	}
	ve, ok := errors.AsType[*sealerr.VerifyError](err)
	if !ok || ve.Reason != want {
		t.Fatalf("want reason %q, got %v", want, err)
	}
}

func TestPDF_VerifyCMS(t *testing.T) {
	t.Parallel()
	f := newBT(t)
	sig, err := pdf.ReadSignature(f.pdf)
	if err != nil {
		t.Fatal(err)
	}
	cms, err := pdf.VerifyCMS(sig.Contents, sig.Covered)
	if err != nil {
		t.Fatal(err)
	}
	if cms.Signer == nil || len(cms.Certs) < 2 || len(cms.SignatureValue) == 0 || len(cms.Token) == 0 {
		t.Fatalf("%+v", cms)
	}
	if cms.Signer.Subject.CommonName != "Test Sealing Key" {
		t.Errorf("signer %q", cms.Signer.Subject.CommonName)
	}

	t.Run("document altered after signing", func(t *testing.T) {
		cov := append([]byte(nil), sig.Covered...)
		cov[len(cov)/2] ^= 0x01
		if _, err := pdf.VerifyCMS(sig.Contents, cov); !errors.Is(err, pdf.ErrDigest) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("signature value altered", func(t *testing.T) {
		c := append([]byte(nil), sig.Contents...)
		i := bytes.Index(c, cms.SignatureValue)
		if i < 0 {
			t.Fatal("signature value not found")
		}
		c[i+len(cms.SignatureValue)/2] ^= 0x01
		if _, err := pdf.VerifyCMS(c, sig.Covered); !errors.Is(err, pdf.ErrCMS) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("not a CMS", func(t *testing.T) {
		for _, in := range [][]byte{nil, []byte("junk"), bytes.Repeat([]byte{0}, 64), half(sig.Contents)} {
			if _, err := pdf.VerifyCMS(in, sig.Covered); !errors.Is(err, pdf.ErrCMS) {
				t.Errorf("%d bytes: %v", len(in), err)
			}
		}
	})
	t.Run("signature without a timestamp", func(t *testing.T) {
		bb := newSigned(t, pdfsign.PAdES_B)
		s, _ := pdf.ReadSignature(bb.pdf)
		if _, err := pdf.VerifyCMS(s.Contents, s.Covered); !errors.Is(err, pdf.ErrCMS) {
			t.Fatalf("B-B accepted as having a token: %v", err)
		}
	})
}

// half cuts the DER inside the zero padding of a /Contents value in two.
func half(contents []byte) []byte {
	der := bytes.TrimRight(contents, "\x00")
	return der[:len(der)/2]
}

func TestPDF_LongTerm_Good(t *testing.T) {
	t.Parallel()
	reasonIs(t, pdf.CheckLongTerm(newLT(t, sealtest.AugmenterFaults{}, nil).in), "")
}

func TestPDF_LongTerm_Evidence(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		faults sealtest.AugmenterFaults
		rev    *sealtest.RevocationFaults
		reason string
	}{
		{"delegated OCSP responder", sealtest.AugmenterFaults{}, &sealtest.RevocationFaults{Delegated: true}, ""},
		{"no evidence in the DSS", sealtest.AugmenterFaults{OmitEvidence: true}, nil, sealerr.ReasonRevocationMissing},
		{"OCSP produced 30 s before T (inside the 60 s slack)", sealtest.AugmenterFaults{}, &sealtest.RevocationFaults{ProducedAtOffset: -30 * time.Second}, ""},
		{"OCSP produced 90 s before T", sealtest.AugmenterFaults{}, &sealtest.RevocationFaults{ProducedAtOffset: -90 * time.Second}, sealerr.ReasonRevocationMissing},
		{"OCSP produced before T", sealtest.AugmenterFaults{}, &sealtest.RevocationFaults{ProducedAtOffset: -time.Hour}, sealerr.ReasonRevocationMissing},
		{"OCSP signed with SHA-1", sealtest.AugmenterFaults{}, &sealtest.RevocationFaults{SHA1Signed: true}, sealerr.ReasonRevocationMissing},
		{"Root CRL no longer current", sealtest.AugmenterFaults{}, &sealtest.RevocationFaults{CRLStale: true}, sealerr.ReasonRevocationMissing},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			reasonIs(t, pdf.CheckLongTerm(newLT(t, tc.faults, tc.rev).in), tc.reason)
		})
	}

	t.Run("OCSP unknown", func(t *testing.T) {
		t.Parallel()
		x := newLT(t, sealtest.AugmenterFaults{}, nil)
		x.f.rev.SetFaults(sealtest.RevocationFaults{UnknownAll: true})
		x.in.DSS = withOCSP(t, x, x.in.Signer, issuerOf(x.f.ca, x.in.Signer))
		reasonIs(t, pdf.CheckLongTerm(x.in), sealerr.ReasonRevocationMissing)
	})
	t.Run("only one leaf has evidence", func(t *testing.T) {
		t.Parallel()
		x := newLT(t, sealtest.AugmenterFaults{}, nil)
		d := *x.in.DSS
		d.OCSPs = d.OCSPs[:1]
		x.in.DSS = &d
		reasonIs(t, pdf.CheckLongTerm(x.in), sealerr.ReasonRevocationMissing)
	})
	t.Run("a CRL cannot stand in for a leaf's OCSP", func(t *testing.T) {
		t.Parallel()
		x := newLT(t, sealtest.AugmenterFaults{}, nil)
		d := *x.in.DSS
		d.OCSPs = nil
		x.in.DSS = &d
		reasonIs(t, pdf.CheckLongTerm(x.in), sealerr.ReasonRevocationMissing)
	})
	t.Run("unparsable DSS certificate", func(t *testing.T) {
		t.Parallel()
		x := newLT(t, sealtest.AugmenterFaults{}, nil)
		d := *x.in.DSS
		d.Certs = append([][]byte{[]byte("junk")}, d.Certs...)
		x.in.DSS = &d
		reasonIs(t, pdf.CheckLongTerm(x.in), sealerr.ReasonSignatureInvalid)
	})
}

// §7.5.3 rule 4: revoked at or before T, or for a compromise at any time, is
// cert_revoked; revoked only after T for another reason leaves T valid.
func TestPDF_LongTerm_Revoked(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		after  time.Duration // revocation time relative to T
		reason int
		want   string
	}{
		{"before T", -time.Hour, ocsp.CessationOfOperation, sealerr.ReasonCertRevoked},
		{"after T, no compromise", time.Hour, ocsp.CessationOfOperation, ""},
		{"after T, keyCompromise", time.Hour, ocsp.KeyCompromise, sealerr.ReasonCertRevoked},
		{"after T, cACompromise", time.Hour, ocsp.CACompromise, sealerr.ReasonCertRevoked},
	} {
		t.Run("signer leaf revoked "+tc.name, func(t *testing.T) {
			t.Parallel()
			x := newLT(t, sealtest.AugmenterFaults{}, nil)
			x.f.rev.Revoke(x.f.leaf, x.in.T.Add(tc.after), tc.reason)
			x.in.DSS = withOCSP(t, x, x.in.Signer, issuerOf(x.f.ca, x.in.Signer))
			reasonIs(t, pdf.CheckLongTerm(x.in), tc.want)
		})
		t.Run("intermediate on the CRL "+tc.name, func(t *testing.T) {
			t.Parallel()
			x := newLT(t, sealtest.AugmenterFaults{}, nil)
			x.f.rev.Revoke(x.f.ca.SealingIntermediate, x.in.T.Add(tc.after), tc.reason)
			d := *x.in.DSS
			d.CRLs = [][]byte{fetch(t, x.f.ca.SealingIntermediate.Cert.CRLDistributionPoints[0])}
			x.in.DSS = &d
			reasonIs(t, pdf.CheckLongTerm(x.in), tc.want)
		})
	}
	t.Run("TSA leaf revoked", func(t *testing.T) {
		t.Parallel()
		x := newLT(t, sealtest.AugmenterFaults{}, nil)
		x.f.rev.Revoke(x.f.tsa.Leaf, x.in.T.Add(-time.Hour), ocsp.KeyCompromise)
		x.in.DSS = withOCSP(t, x, x.in.TSA, issuerOf(x.f.ca, x.in.TSA))
		reasonIs(t, pdf.CheckLongTerm(x.in), sealerr.ReasonCertRevoked)
	})
}

// §7.5.3 rules 2 and 3: chains are built at T from the bundle, and DSS
// certificates never become anchors.
func TestPDF_LongTerm_Chains(t *testing.T) {
	t.Parallel()
	t.Run("signer chain to a foreign root", func(t *testing.T) {
		t.Parallel()
		x := newLT(t, sealtest.AugmenterFaults{}, nil)
		other := sealtest.NewCA(t)
		x.in.SignerTrust = &pdf.Trust{Roots: other.SigningBundle.Roots, Intermediates: other.SigningBundle.Intermediates}
		reasonIs(t, pdf.CheckLongTerm(x.in), sealerr.ReasonCertUntrusted)
	})
	t.Run("TSA chain to a foreign root", func(t *testing.T) {
		t.Parallel()
		x := newLT(t, sealtest.AugmenterFaults{}, nil)
		other := sealtest.NewCA(t)
		x.in.TSATrust = pdf.Trust{Roots: other.TSABundle.Roots, Intermediates: other.TSABundle.Intermediates}
		reasonIs(t, pdf.CheckLongTerm(x.in), sealerr.ReasonTokenUntrusted)
	})
	t.Run("an intermediate is not an anchor", func(t *testing.T) {
		t.Parallel()
		x := newLT(t, sealtest.AugmenterFaults{}, nil)
		// The bundle's only root is unrelated; the real Root and the
		// intermediate are in the DSS, which must not help.
		other := sealtest.NewCA(t)
		x.in.SignerTrust = &pdf.Trust{Roots: other.SigningBundle.Roots, Intermediates: x.f.ca.SigningBundle.Intermediates}
		reasonIs(t, pdf.CheckLongTerm(x.in), sealerr.ReasonCertUntrusted)
	})
	t.Run("no signing bundle: signer chain not checked", func(t *testing.T) {
		t.Parallel()
		x := newLT(t, sealtest.AugmenterFaults{}, nil)
		x.in.SignerTrust = nil
		reasonIs(t, pdf.CheckLongTerm(x.in), "")
	})
	t.Run("T before the certificates existed", func(t *testing.T) {
		t.Parallel()
		x := newLT(t, sealtest.AugmenterFaults{}, nil)
		x.in.T = x.in.T.Add(-72 * time.Hour)
		reasonIs(t, pdf.CheckLongTerm(x.in), sealerr.ReasonCertUntrusted)
	})
	t.Run("T after the evidence was produced", func(t *testing.T) {
		t.Parallel()
		x := newLT(t, sealtest.AugmenterFaults{}, nil)
		x.in.T = x.in.T.Add(2 * time.Hour) // still inside the leaves' validity
		reasonIs(t, pdf.CheckLongTerm(x.in), sealerr.ReasonRevocationMissing)
	})
}

// withOCSP returns the DSS with the OCSP response for cert replaced by a
// fresh one from the revocation fake, as it answers now.
func withOCSP(t *testing.T, x *lt, cert, issuer *x509.Certificate) *pdf.DSS {
	t.Helper()
	req, err := ocsp.CreateRequest(cert, issuer, nil)
	if err != nil {
		t.Fatal(err)
	}
	hr, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, cert.OCSPServer[0], bytes.NewReader(req))
	resp, err := http.DefaultClient.Do(hr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	fresh, _ := io.ReadAll(resp.Body)

	d := *x.in.DSS
	d.OCSPs = nil
	for _, raw := range x.in.DSS.OCSPs {
		if _, err := ocsp.ParseResponseForCert(raw, cert, issuer); err == nil {
			raw = fresh
		}
		d.OCSPs = append(d.OCSPs, raw)
	}
	return &d
}

func issuerOf(ca *sealtest.CA, leaf *x509.Certificate) *x509.Certificate {
	for _, c := range []*sealtest.Cert{ca.SealingIntermediate, ca.TSAIntermediate} {
		if leaf.CheckSignatureFrom(c.Cert) == nil {
			return c.Cert
		}
	}
	return nil
}

func fetch(t *testing.T, url string) []byte {
	t.Helper()
	_, b := get(t, url)
	return b
}
