package sealtest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/trust"
)

// Cert is a test certificate with its private key.
type Cert struct {
	Cert *x509.Certificate
	Key  *ecdsa.PrivateKey
	PEM  []byte
}

// CA is a throwaway Platform PKI for tests (LLD §5.8): a root, a TSA
// intermediate and a sealing intermediate, with the two trust bundles built
// from them. Never use it outside tests.
type CA struct {
	Root, TSAIntermediate, SealingIntermediate *Cert
	// TSABundle and SigningBundle are what a Verifier and a Sealer take:
	// the root as anchor, the matching intermediate as chain element.
	TSABundle, SigningBundle *trust.Bundle
	// RevocationURL is where the AIA and CDP extensions of every certificate
	// point. Until NewRevocation installs its handler it answers 503.
	RevocationURL string

	handler atomic.Value // http.Handler of NewRevocation
}

var serial atomic.Int64

// EKUMode selects how a leaf carries its extended key usage.
type EKUMode int

const (
	// EKUCritical is a critical extension holding timeStamping only, as
	// RFC 3161 §2.3 and SL-D-1 require. The default for TSA leaves.
	EKUCritical EKUMode = iota
	// EKUNonCritical is timeStamping, not critical.
	EKUNonCritical
	// EKUCriticalPlusServerAuth is critical with a second usage.
	EKUCriticalPlusServerAuth
	// EKUNone has no EKU extension.
	EKUNone
)

// LeafOptions tunes an issued leaf. The zero value is valid from an hour ago
// for a day.
type LeafOptions struct {
	NotBefore, NotAfter time.Time
	EKU                 EKUMode // TSA leaves only
	CommonName          string
	// KeyUsage replaces the default digitalSignature of a leaf when not zero, and
	// AsCA makes the leaf a CA certificate: both build a certificate that must
	// not seal.
	KeyUsage x509.KeyUsage
	AsCA     bool
}

// NewCA builds the test PKI. AIA and CDP extensions arrive with NewRevocation.
func NewCA(t testing.TB) *CA {
	t.Helper()
	ca := &CA{}
	// The revocation endpoint exists before any certificate, so its URL can go
	// into every AIA and CDP extension. NewRevocation fills in the handler.
	srv := httptest.NewServer(http.HandlerFunc(ca.serve))
	t.Cleanup(srv.Close)
	ca.build(t, srv.URL)
	return ca
}

// NewCAAt builds the test PKI for a process that serves it itself (the
// end-to-end compose stack): no listener is opened, every AIA and CDP URL starts
// with publicURL, and Handler is what the caller serves there.
func NewCAAt(t testing.TB, publicURL string) *CA {
	t.Helper()
	ca := &CA{}
	ca.build(t, strings.TrimRight(publicURL, "/"))
	return ca
}

// Handler serves the revocation endpoints of NewRevocation (503 until it is
// called) at the paths /ocsp/, /crl/ and /ca/ under RevocationURL.
func (c *CA) Handler() http.Handler { return http.HandlerFunc(c.serve) }

func (c *CA) serve(w http.ResponseWriter, r *http.Request) {
	if h, ok := c.handler.Load().(http.Handler); ok {
		h.ServeHTTP(w, r)
		return
	}
	w.WriteHeader(http.StatusServiceUnavailable)
}

func (c *CA) build(t testing.TB, base string) {
	t.Helper()
	c.RevocationURL = base
	c.Root = mustCert(t, "Test Platform Root", nil, true, LeafOptions{}, nil, nil, certURLs{})
	rootURLs := certURLs{ocsp: base + "/ocsp/root", issuer: base + "/ca/root.cer", crl: base + "/crl/root.crl"}
	// A TSA CA that carries the timeStamping EKU, as Sigstore's timestamp authority requires of the CAs above its leaf.
	c.TSAIntermediate = mustCert(t, "Test TSA Intermediate", c.Root, true, LeafOptions{}, nil, tsaEKU(t, EKUNonCritical), rootURLs)
	c.SealingIntermediate = mustCert(t, "Test Sealing Intermediate", c.Root, true, LeafOptions{}, nil, nil, rootURLs)
	c.TSABundle = mustBundle(t, c.Root, c.TSAIntermediate)
	c.SigningBundle = mustBundle(t, c.Root, c.SealingIntermediate)
}

// IssueTSALeaf issues a TSA signing certificate under the TSA intermediate.
func (c *CA) IssueTSALeaf(t testing.TB, o LeafOptions) *Cert {
	t.Helper()
	if o.CommonName == "" {
		o.CommonName = "Test TSA"
	}
	return mustCert(t, o.CommonName, c.TSAIntermediate, false, o, nil, tsaEKU(t, o.EKU), c.leafURLs("tsa"))
}

// IssueSealingLeaf issues a sealing certificate for pub under the sealing
// intermediate (digitalSignature, nonRepudiation).
func (c *CA) IssueSealingLeaf(t testing.TB, pub *ecdsa.PublicKey, o LeafOptions) *Cert {
	t.Helper()
	if o.CommonName == "" {
		o.CommonName = "Test Sealing Key"
	}
	return mustCert(t, o.CommonName, c.SealingIntermediate, false, o, pub, nil, c.leafURLs("sealing"))
}

func tsaEKU(t testing.TB, m EKUMode) []pkix.Extension {
	t.Helper()
	var oids []asn1.ObjectIdentifier
	critical := true
	switch m {
	case EKUNone:
		return nil
	case EKUNonCritical:
		critical = false
		oids = []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 8}}
	case EKUCriticalPlusServerAuth:
		oids = []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 8}, {1, 3, 6, 1, 5, 5, 7, 3, 1}}
	default:
		oids = []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 8}}
	}
	v, err := asn1.Marshal(oids)
	if err != nil {
		t.Fatal(err)
	}
	return []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Critical: critical, Value: v}}
}

// certURLs are the AIA and CDP entries of a certificate; empty means none.
type certURLs struct{ ocsp, issuer, crl string }

// leafURLs are the AIA entries of an end-entity certificate: OCSP only, since
// leaves get OCSP evidence and no CRL (LLD §7.5.1).
func (c *CA) leafURLs(issuer string) certURLs {
	return certURLs{ocsp: c.RevocationURL + "/ocsp/" + issuer, issuer: c.RevocationURL + "/ca/" + issuer + ".cer"}
}

func mustCert(t testing.TB, cn string, parent *Cert, isCA bool, o LeafOptions, pub *ecdsa.PublicKey, ext []pkix.Extension, urls certURLs) *Cert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if pub == nil {
		pub = &key.PublicKey
	}
	nb, na := o.NotBefore, o.NotAfter
	if nb.IsZero() {
		nb = time.Now().Add(-time.Hour)
	}
	if na.IsZero() {
		na = time.Now().Add(24 * time.Hour)
	}
	if isCA {
		// Backdated, so tests can model tokens made in the past.
		nb, na = time.Now().Add(-30*24*time.Hour), time.Now().Add(10*365*24*time.Hour)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial.Add(1)), Subject: pkix.Name{CommonName: cn},
		NotBefore: nb, NotAfter: na, BasicConstraintsValid: true, IsCA: isCA,
		ExtraExtensions: ext,
	}
	if urls.ocsp != "" {
		tmpl.OCSPServer = []string{urls.ocsp}
	}
	if urls.issuer != "" {
		tmpl.IssuingCertificateURL = []string{urls.issuer}
	}
	if urls.crl != "" {
		tmpl.CRLDistributionPoints = []string{urls.crl}
	}
	switch {
	case isCA:
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	default:
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		if o.KeyUsage != 0 {
			tmpl.KeyUsage = o.KeyUsage
		}
		if o.AsCA {
			tmpl.IsCA = true
		}
	}
	signer, issuer := key, tmpl
	if parent != nil {
		signer, issuer = parent.Key, parent.Cert
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &Cert{Cert: c, Key: key, PEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func mustBundle(t testing.TB, root, inter *Cert) *trust.Bundle {
	t.Helper()
	b, err := trust.ParseBundle(root.PEM, inter.PEM)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
