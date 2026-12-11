package unit

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/pades"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/transit"
)

// keyWrap is the transit client with each step of the key and chain lookups
// replaceable, so a test can make exactly one of them fail.
type keyWrap struct {
	*transit.Client
	sealable func(context.Context, uuid.UUID) (int, error)
	chain    func(context.Context, uuid.UUID, int) ([]*x509.Certificate, error)
	public   func(context.Context, uuid.UUID, int) (crypto.PublicKey, error)
}

func (k keyWrap) SealableVersion(ctx context.Context, tn uuid.UUID) (int, error) {
	if k.sealable != nil {
		return k.sealable(ctx, tn)
	}
	return k.Client.SealableVersion(ctx, tn)
}

func (k keyWrap) Chain(ctx context.Context, tn uuid.UUID, v int) ([]*x509.Certificate, error) {
	if k.chain != nil {
		return k.chain(ctx, tn, v)
	}
	return k.Client.Chain(ctx, tn, v)
}

func (k keyWrap) PublicKey(ctx context.Context, tn uuid.UUID, v int) (crypto.PublicKey, error) {
	if k.public != nil {
		return k.public(ctx, tn, v)
	}
	return k.Client.PublicKey(ctx, tn, v)
}

func (e *sealEnv) sealerOver(t *testing.T, k keyWrap, mod func(*pades.Config), opts ...pades.Option) *pades.PDFSealer {
	t.Helper()
	ac := e.augClient(t)
	cfg := pades.Config{TSAURL: e.tsa.URL, TSAPolicyOID: e.tsa.Policy, TSABundle: e.ca.TSABundle, SigningBundle: e.ca.SigningBundle}
	if mod != nil {
		mod(&cfg)
	}
	s, err := pades.New(k, k, ac, cfg, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Each lookup SealPDF makes before signing fails closed with its own kind, and
// nothing is returned (SL-INV-2).
func TestPDF_KeyLookupsFailClosed(t *testing.T) {
	t.Parallel()
	e := newSealEnv(t, sealEnvOpts{})
	boom := errors.New("lookup failed")
	for name, tc := range map[string]struct {
		k      keyWrap
		reason string
	}{
		"no sealable version": {keyWrap{Client: e.keys, sealable: func(context.Context, uuid.UUID) (int, error) { return 0, nil }}, sealerr.ReasonNoChain},
		"chain fails":         {keyWrap{Client: e.keys, chain: func(context.Context, uuid.UUID, int) ([]*x509.Certificate, error) { return nil, boom }}, sealerr.ReasonNoChain},
		"public key fails": {keyWrap{Client: e.keys, public: func(context.Context, uuid.UUID, int) (crypto.PublicKey, error) { return nil, boom }},
			sealerr.ReasonKeyService},
	} {
		got, err := e.sealerOver(t, tc.k, nil).SealPDF(context.Background(), tenantT, approval(t))
		wantNoOutput(t, got, err)
		if !errors.Is(err, sealerr.ErrSealingUnavailable) || sealerr.ReasonOf(err) != tc.reason {
			t.Errorf("%s: %v (reason %s)", name, err, sealerr.ReasonOf(err))
		}
	}
}

// A certificate for the tenant's key that is not fit to sign (key usage for
// encipherment only) is refused as cert_untrusted, before anything is signed.
func TestPDF_LeafNotFitToSign(t *testing.T) {
	t.Parallel()
	e := newSealEnv(t, sealEnvOpts{})
	pub, err := e.keys.PublicKey(context.Background(), tenantT, 1)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "not a signer"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageKeyEncipherment,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, other)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	k := keyWrap{Client: e.keys, chain: func(context.Context, uuid.UUID, int) ([]*x509.Certificate, error) {
		return []*x509.Certificate{leaf}, nil
	}}
	got, err := e.sealerOver(t, k, nil).SealPDF(context.Background(), tenantT, approval(t))
	wantNoOutput(t, got, err)
	if sealerr.ReasonOf(err) != sealerr.ReasonCertUntrusted || e.tsa.Requests() != 0 || len(e.bao.SignRequests()) != 0 {
		t.Fatalf("%v: tsa %d, signs %d", err, e.tsa.Requests(), len(e.bao.SignRequests()))
	}
}

// An https TSA URL is accepted at construction, and running without a signing
// bundle by explicit opt-out logs a warning.
func TestPDF_Config_HTTPSAndOptOutWarning(t *testing.T) {
	t.Parallel()
	e := newSealEnv(t, sealEnvOpts{})
	k := keyWrap{Client: e.keys}
	e.sealerOver(t, k, func(c *pades.Config) { c.TSAURL = "https://tsa.internal/api/v1/timestamp" })
	lg := &fieldLogger{}
	e.sealerOver(t, k, func(c *pades.Config) { c.SigningBundle, c.AllowNoSigningBundle = nil, true }, pades.WithLogger(lg))
	if len(lg.lines) == 0 {
		t.Error("no warning for running without a signing bundle")
	}
}
