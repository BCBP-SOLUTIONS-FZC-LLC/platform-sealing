package unit

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/uuid"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/adapter/pdf"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/pades"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/seal"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/trust"
)

// SL-R-1 (LLD §7.5.2, §7.5.4 rule 2): what stock EU DSS 6.5.1 appends to a
// signed Tender-shaped sample, for a classic cross-reference table and for
// xref and object streams. The fixtures are in test/contract/testdata; the
// harness that made them is test/contract/spike/sl-r-1.
// fixture reads a file of test/contract/testdata.
func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "contract", "testdata", name)) //nolint:gosec // fixed fixture directory, names are literals
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPDF_EUDSSOutput(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"classic", "objstm"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			raw := fixture(t, "eudss-augmented-"+kind+".pdf")
			sig, err := pdf.ReadSignature(raw)
			if err != nil {
				t.Fatal(err)
			}
			dss, err := pdf.CheckRevisions(raw, sig.SignedEnd, 1<<20)
			if err != nil || dss == nil {
				t.Fatalf("§7.5.4 refused EU DSS output: %v", err)
			}
			if len(dss.Certs) != 5 || len(dss.OCSPs) != 2 || len(dss.CRLs) != 1 || dss.VRIKey == "" {
				t.Errorf("DSS: %d certs, %d OCSP, %d CRL, VRI %q", len(dss.Certs), len(dss.OCSPs), len(dss.CRLs), dss.VRIKey)
			}

			v := eudssVerifier(t, kind)
			res, err := v.VerifyPDF(context.Background(), uuid.Nil, 1, raw)
			if err != nil {
				t.Fatalf("VerifyPDF on EU DSS output: %v", err)
			}
			if res.Level != pades.LevelBLT || res.SignerName != "tenant-opaque-id" {
				t.Errorf("%+v", res)
			}
		})
	}
}

// eudssVerifier verifies the committed EU DSS output of kind ("classic" or
// "objstm") against the harness PKI saved with it: no network.
func eudssVerifier(t *testing.T, kind string, opts ...pades.Option) *pades.Verifier {
	t.Helper()
	var certs []*x509.Certificate
	pemBytes := fixture(t, "eudss-augmented-"+kind+"-pki.pem")
	for b, rest := pem.Decode(pemBytes); b != nil; b, rest = pem.Decode(rest) {
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		certs = append(certs, c)
	}
	root, leaf := certs[0], certs[1]
	roots, sealInt, tsaInt := x509.NewCertPool(), x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	sealInt.AddCert(certs[2])
	tsaInt.AddCert(certs[3])
	signing := &trust.Bundle{Roots: roots, Intermediates: sealInt}
	tsa := &trust.Bundle{Roots: roots, Intermediates: tsaInt}
	v, err := pades.NewVerifier(staticKey{leaf.PublicKey}, pades.VerifyOptions{
		TSA:           map[seal.TSAProfile]seal.TSATrust{seal.TSAPlatform: {Bundle: tsa, PolicyOIDs: []string{"1.3.6.1.4.1.99999.1"}}},
		SigningBundle: signing,
	}, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return v
}
