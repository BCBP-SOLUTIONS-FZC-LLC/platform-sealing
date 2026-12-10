package unit

import (
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"testing"
	"time"

	"github.com/digitorus/timestamp"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/seal"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/trust"
)

const (
	policyNow = "1.3.6.1.4.1.99999.1"
	policyOld = "1.3.6.1.4.1.99999.0"
)

// tsaFixture is a throwaway Platform TSA hierarchy: Root, TSA Intermediate and
// a timestamping leaf, until pkg/sealtest.NewTSA exists (Phase 4).
type tsaFixture struct {
	root, inter, leaf *testCert
	bundle            *trust.Bundle
}

func newTSAFixture(t *testing.T) *tsaFixture {
	t.Helper()
	root := newTestCert(t, "TSA Root", nil, true)
	inter := newTestCert(t, "TSA Intermediate", root, true)
	leaf := newTSALeaf(t, inter, "TSA", ekuCritical, time.Time{}, time.Time{})
	b, err := trust.ParseBundle(root.pem, inter.pem)
	if err != nil {
		t.Fatal(err)
	}
	return &tsaFixture{root: root, inter: inter, leaf: leaf, bundle: b}
}

// trustFor returns the profile entry that accepts the given policy OIDs.
func (f *tsaFixture) trustFor(oids ...string) seal.TSATrust {
	return seal.TSATrust{Bundle: f.bundle, PolicyOIDs: oids}
}

func (f *tsaFixture) options(oids ...string) seal.VerifyOptions {
	return seal.VerifyOptions{TSA: map[seal.TSAProfile]seal.TSATrust{seal.TSAPlatform: f.trustFor(oids...)}}
}

// tokenSpec describes one token. The zero value is a good SHA-256 token at
// "now" under policyNow, signed by the fixture leaf with its certificate
// embedded.
type tokenSpec struct {
	hash    crypto.Hash
	at      time.Time
	policy  string
	signer  *testCert
	chain   *testCert // intermediate embedded in the token; default: the fixture's
	noCerts bool
}

// stamp makes a DER RFC 3161 token over imprint and returns it with the
// parsed serial and genTime.
func (f *tsaFixture) stamp(t *testing.T, imprint []byte, spec tokenSpec) (token []byte, serial string, at time.Time) {
	t.Helper()
	if spec.hash == 0 {
		spec.hash = crypto.SHA256
	}
	if spec.at.IsZero() {
		spec.at = time.Now().UTC().Truncate(time.Second)
	}
	if spec.policy == "" {
		spec.policy = policyNow
	}
	signer := spec.signer
	if signer == nil {
		signer = f.leaf
	}
	var oid asn1.ObjectIdentifier
	for _, part := range splitOID(spec.policy) {
		oid = append(oid, part)
	}
	chain := spec.chain
	if chain == nil {
		chain = f.inter
	}
	ts := timestamp.Timestamp{
		HashAlgorithm: spec.hash, HashedMessage: imprint, Time: spec.at, Policy: oid,
		AddTSACertificate: !spec.noCerts, Certificates: []*x509.Certificate{chain.cert},
	}
	resp, err := ts.CreateResponseWithOpts(signer.cert, signer.key, crypto.SHA256)
	if err != nil {
		t.Fatalf("CreateResponse: %v", err)
	}
	// response ::= SEQUENCE { status, timeStampToken }. Take the token without
	// timestamp.ParseResponse, which refuses tokens some tests need (for
	// example a signing time outside the certificate's validity).
	var r struct {
		Status asn1.RawValue
		Token  asn1.RawValue
	}
	if _, err := asn1.Unmarshal(resp, &r); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	token = r.Token.FullBytes
	if parsed, err := timestamp.Parse(token); err == nil {
		return token, parsed.SerialNumber.String(), parsed.Time
	}
	return token, "", spec.at
}

func splitOID(s string) []int {
	var out []int
	n, have := 0, false
	for _, c := range s + "." {
		if c == '.' {
			if have {
				out = append(out, n)
			}
			n, have = 0, false
			continue
		}
		n = n*10 + int(c-'0')
		have = true
	}
	return out
}

// bundleOf builds a trust bundle from a root and an intermediate.
func bundleOf(t *testing.T, root, inter *testCert) *trust.Bundle {
	t.Helper()
	b, err := trust.ParseBundle(root.pem, inter.pem)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// bundleWithoutRoots is a hand-built bundle that LoadBundle would never
// return: no root pool at all.
func bundleWithoutRoots() *trust.Bundle { return &trust.Bundle{} }
