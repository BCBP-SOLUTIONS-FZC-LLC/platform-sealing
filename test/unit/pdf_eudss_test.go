package unit

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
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

// TestPDF_EUDSSCertsOrder: EU DSS 6.5.1 writes the /Certs streams (and the VRI
// /Cert array) in an order that varies between runs (augmenter LLD delta D6,
// §7.5.2). The §7.5.4 checker and VerifyPDF must give the same answer for any
// order. The references have equal width, so the arrays are permuted in place
// inside the appended update and no offset moves; the signed revision is
// untouched.
func TestPDF_EUDSSCertsOrder(t *testing.T) {
	t.Parallel()
	arrays := regexp.MustCompile(`/Certs? \[([0-9 R]+)\]`)
	for _, kind := range []string{"classic", "objstm"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			orig := fixture(t, "eudss-augmented-"+kind+".pdf")
			sig, err := pdf.ReadSignature(orig)
			if err != nil {
				t.Fatal(err)
			}
			want, err := pdf.CheckRevisions(orig, sig.SignedEnd, 1<<20)
			if err != nil || want == nil {
				t.Fatal(err)
			}
			wantSet := certSet(want.Certs)
			v := eudssVerifier(t, kind)

			for seed := int64(0); seed < 12; seed++ {
				raw := append([]byte(nil), orig...)
				rng := rand.New(rand.NewSource(seed)) //nolint:gosec // test shuffle, not security
				changed := false
				for _, loc := range arrays.FindAllSubmatchIndex(raw, -1) {
					if loc[0] < sig.SignedEnd {
						t.Fatalf("array inside the signed revision at %d", loc[0])
					}
					refs := bytes.Split(bytes.TrimSpace(raw[loc[2]:loc[3]]), []byte(" R"))
					var toks [][]byte
					for _, r := range refs {
						if len(bytes.TrimSpace(r)) > 0 {
							toks = append(toks, append(bytes.TrimSpace(r), []byte(" R")...))
						}
					}
					rng.Shuffle(len(toks), func(i, j int) { toks[i], toks[j] = toks[j], toks[i] })
					joined := bytes.Join(toks, []byte(" "))
					if len(joined) != loc[3]-loc[2] {
						t.Fatalf("permutation changed the array width: %q", joined)
					}
					if !bytes.Equal(joined, raw[loc[2]:loc[3]]) {
						changed = true
					}
					copy(raw[loc[2]:loc[3]], joined)
				}
				if seed == 0 && !changed {
					t.Fatal("test did not reorder anything")
				}
				if !bytes.Equal(raw[:sig.SignedEnd], orig[:sig.SignedEnd]) {
					t.Fatal("signed revision changed")
				}

				got, err := pdf.CheckRevisions(raw, sig.SignedEnd, 1<<20)
				if err != nil || got == nil {
					t.Fatalf("seed %d: §7.5.4 refused a reordered /Certs: %v", seed, err)
				}
				if !reflect.DeepEqual(certSet(got.Certs), wantSet) {
					t.Fatalf("seed %d: certificate set changed", seed)
				}
				res, err := v.VerifyPDF(context.Background(), uuid.Nil, 1, raw)
				if err != nil {
					t.Fatalf("seed %d: VerifyPDF: %v", seed, err)
				}
				if res.Level != pades.LevelBLT {
					t.Fatalf("seed %d: level %v", seed, res.Level)
				}
			}
		})
	}
}

// certSet is the sorted hex of the DER certificates, order-free.
func certSet(certs [][]byte) []string {
	out := make([]string, 0, len(certs))
	for _, c := range certs {
		out = append(out, hex.EncodeToString(c))
	}
	sort.Strings(out)
	return out
}
