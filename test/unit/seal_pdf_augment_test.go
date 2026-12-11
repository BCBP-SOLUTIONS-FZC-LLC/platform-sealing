package unit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/pades"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/seal"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealtest"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/trust"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/tsa"
)

// LLD §7.5.4, SL-INV-2, SL-INV-13: the augmenter's word is never taken, and
// whatever it does wrong, nothing comes out.
func TestPDF_AugmenterOutageWritesNothing(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		faults sealtest.AugmenterFaults
		kind   error
		reason string
	}{
		{"unreachable (5xx)", sealtest.AugmenterFaults{HTTPStatus: http.StatusBadGateway}, sealerr.ErrRevocationUnavailable, sealerr.ReasonAugmenterUnavailable},
		{"no revocation evidence", sealtest.AugmenterFaults{Refuse: sealtest.RefuseEvidenceUnavailable}, sealerr.ErrRevocationUnavailable, sealerr.ReasonRevocationUnavailable},
		{"signer chain revoked", sealtest.AugmenterFaults{Refuse: sealtest.RefuseRevokedSigner}, sealerr.ErrSealingUnavailable, sealerr.ReasonCertRevoked},
		{"TSA chain revoked", sealtest.AugmenterFaults{Refuse: sealtest.RefuseRevokedTSA}, sealerr.ErrTimestampUnavailable, sealerr.ReasonCertRevoked},
		{"bad input", sealtest.AugmenterFaults{Refuse: sealtest.RefuseBadInput}, sealerr.ErrSealingUnavailable, sealerr.ReasonAugmentInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newSealEnv(t, sealEnvOpts{})
			e.aug.SetFaults(tc.faults)
			got, err := e.seal(approval(t))
			wantNoOutput(t, got, err)
			wantReason(t, err, tc.kind, tc.reason)
		})
	}
}

func TestPDF_AugmenterAlteredSignedRevisionRejected(t *testing.T) {
	t.Parallel()
	e := newSealEnv(t, sealEnvOpts{})
	e.aug.SetFaults(sealtest.AugmenterFaults{AlterSignedRevision: true})
	got, err := e.seal(approval(t))
	wantNoOutput(t, got, err)
	wantReason(t, err, sealerr.ErrSealingUnavailable, sealerr.ReasonAugmentInvalid)
}

func TestPDF_AugmenterExtraObjectRejected(t *testing.T) {
	t.Parallel()
	e := newSealEnv(t, sealEnvOpts{})
	e.aug.SetFaults(sealtest.AugmenterFaults{AddForeignObject: true})
	got, err := e.seal(approval(t))
	wantNoOutput(t, got, err)
	wantReason(t, err, sealerr.ErrSealingUnavailable, sealerr.ReasonAugmentInvalid)
}

func TestPDF_AugmenterMissingEvidenceRejected(t *testing.T) {
	t.Parallel()
	for name, f := range map[string]sealtest.AugmenterFaults{
		"no OCSP and no CRL": {OmitEvidence: true},
		"no DSS at all":      {NoDSS: true},
		"an oversized DSS":   {PadBytes: 2 << 20},
	} {
		t.Run(name, func(t *testing.T) {
			e := newSealEnv(t, sealEnvOpts{})
			e.aug.SetFaults(f)
			got, err := e.seal(approval(t))
			wantNoOutput(t, got, err)
			if sealerr.ReasonOf(err) != sealerr.ReasonAugmentInvalid || !errors.Is(err, sealerr.ErrSealingUnavailable) {
				t.Errorf("%v", err)
			}
		})
	}
}

// customAug lets a test shape the augmenter's output itself.
type customAug func(ctx context.Context, pdf []byte) ([]byte, error)

func (f customAug) Extend(ctx context.Context, pdf []byte) ([]byte, error) { return f(ctx, pdf) }

// LLD §7.5.4 rules 1, 2 and 4, for outputs the fake augmenter cannot produce.
func TestPDF_AugmenterOutputChecked(t *testing.T) {
	t.Parallel()
	base := newSealEnv(t, sealEnvOpts{})
	real := base.augClient(t)
	for name, mod := range map[string]func(bt, lt []byte) ([]byte, error){
		"the input back":            func(bt, _ []byte) ([]byte, error) { return bt, nil },
		"empty":                     func(_, _ []byte) ([]byte, error) { return nil, nil },
		"a prefix of the input":     func(bt, _ []byte) ([]byte, error) { return bt[:len(bt)/2], nil },
		"another PDF":               func(bt, _ []byte) ([]byte, error) { return sealtest.NewPDF(t), nil },
		"a byte of the update gone": func(_, lt []byte) ([]byte, error) { return lt[:len(lt)-1], nil },
		"junk after the update":     func(_, lt []byte) ([]byte, error) { return append(append([]byte(nil), lt...), "junk"...), nil },
		"the update, twice":         func(bt, lt []byte) ([]byte, error) { return append(append([]byte(nil), lt...), lt[len(bt):]...), nil },
		"first byte flipped":        func(_, lt []byte) ([]byte, error) { c := append([]byte(nil), lt...); c[0] ^= 1; return c, nil },
	} {
		e := newSealEnv(t, sealEnvOpts{augment: customAug(func(ctx context.Context, bt []byte) ([]byte, error) {
			lt, err := real.Extend(ctx, bt)
			if err != nil {
				return nil, err
			}
			return mod(bt, lt)
		})})
		got, err := e.seal(approval(t))
		wantNoOutput(t, got, err)
		if sealerr.ReasonOf(err) != sealerr.ReasonAugmentInvalid || !errors.Is(err, sealerr.ErrSealingUnavailable) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A plain error from a custom augmenter is an outage, and a context error is kept.
	e := newSealEnv(t, sealEnvOpts{augment: customAug(func(context.Context, []byte) ([]byte, error) { return nil, io.ErrUnexpectedEOF })})
	_, err := e.seal(approval(t))
	wantReason(t, err, sealerr.ErrRevocationUnavailable, sealerr.ReasonAugmenterUnavailable)
}

// LLD §7.3 rule 4, §8.2 step 9: pdfsign's own checks. A TSA that answers a wrong
// imprint, a wrong nonce or no nonce is stopped by pdfsign, after the signature,
// so it is still a timestamp failure and nothing comes out.
func TestPDF_TimestampFailuresWriteNothing(t *testing.T) {
	t.Parallel()
	for name, f := range map[string]sealtest.TSAFaults{
		"wrong imprint": {WrongImprint: true},
		"wrong nonce":   {WrongNonce: true},
		"no nonce":      {OmitNonce: true},
		"not granted":   {RejectStatus: true},
		"outage":        {HTTPStatus: http.StatusServiceUnavailable},
	} {
		e := newSealEnv(t, sealEnvOpts{})
		e.tsa.SetFaults(f)
		got, err := e.seal(approval(t))
		wantNoOutput(t, got, err)
		if !errors.Is(err, sealerr.ErrTimestampUnavailable) {
			t.Errorf("%s: %v", name, err)
		}
		if e.aug.Requests() != 0 {
			t.Errorf("%s: a PDF without a good timestamp went to the augmenter", name)
		}
	}
}

// signerStub replaces Sign and keeps everything else of the real signer.
type signerStub struct {
	seal.Signer
	sign func(ctx context.Context, tenant uuid.UUID, version int, digest []byte) ([]byte, int, error)
}

func (s signerStub) Sign(ctx context.Context, tenant uuid.UUID, version int, digest []byte) ([]byte, int, error) {
	return s.sign(ctx, tenant, version, digest)
}

// LLD §8.2 steps 7 to 9: a signer that fails, signs with another version or
// returns a signature that is not over the digest never yields a PDF, and a
// failing signer costs no timestamp request.
func TestPDF_SignerFaults(t *testing.T) {
	t.Parallel()
	e := newSealEnv(t, sealEnvOpts{})
	cfg := pades.Config{TSAURL: e.tsa.URL, TSAPolicyOID: e.tsa.Policy, TSABundle: e.ca.TSABundle, SigningBundle: e.ca.SigningBundle}
	for name, tc := range map[string]struct {
		sign     func(context.Context, uuid.UUID, int, []byte) ([]byte, int, error)
		reason   string
		stampsOK bool // the TSA is asked: the signer returned something
	}{
		"it fails": {func(context.Context, uuid.UUID, int, []byte) ([]byte, int, error) {
			return nil, 0, io.ErrUnexpectedEOF
		}, sealerr.ReasonKeyService, false},
		"another version signed": {func(ctx context.Context, tn uuid.UUID, _ int, d []byte) ([]byte, int, error) {
			sig, _, err := e.keys.Sign(ctx, tn, 1, d)
			return sig, 2, err
		}, sealerr.ReasonKeyService, false},
		"a signature over other data": {func(ctx context.Context, tn uuid.UUID, v int, _ []byte) ([]byte, int, error) {
			other := sha256.Sum256([]byte("not what pdfsign asked to sign"))
			return e.keys.Sign(ctx, tn, v, other[:])
		}, "", true},
	} {
		before := e.tsa.Requests()
		sealer, err := pades.New(signerStub{e.keys, tc.sign}, e.keys, e.augClient(t), cfg)
		if err != nil {
			t.Fatal(err)
		}
		got, err := sealer.SealPDF(context.Background(), tenantT, approval(t))
		wantNoOutput(t, got, err)
		if !errors.Is(err, sealerr.ErrSealingUnavailable) || sealerr.ReasonOf(err) != tc.reason {
			t.Errorf("%s: %v", name, err)
		}
		if asked := e.tsa.Requests() > before; asked != tc.stampsOK {
			t.Errorf("%s: timestamp requested = %v", name, asked)
		}
	}
}

// LLD §5.1: SealTimeout bounds the whole seal, and the context error stays in the chain.
func TestPDF_SealTimeout(t *testing.T) {
	t.Parallel()
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
	}))
	t.Cleanup(slow.Close)
	e := newSealEnv(t, sealEnvOpts{tsaURL: slow.URL, cfg: func(c *pades.Config) { c.SealTimeout = 400 * time.Millisecond }})
	start := time.Now()
	got, err := e.seal(approval(t))
	wantNoOutput(t, got, err)
	if !errors.Is(err, sealerr.ErrTimestampUnavailable) || !errors.Is(err, context.DeadlineExceeded) || sealerr.ReasonOf(err) != sealerr.ReasonTimeout {
		t.Fatalf("%v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("the seal outran its timeout")
	}
	// The caller's own context ends it too.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = e.sealer.SealPDF(ctx, tenantT, approval(t))
	if !errors.Is(err, context.Canceled) || sealerr.ReasonOf(err) != sealerr.ReasonCanceled {
		t.Fatalf("%v", err)
	}
}

// LLD §8.2 step 2a: SealedAt is the injected clock's time, in UTC.
func TestPDF_SealedAtFromClock(t *testing.T) {
	t.Parallel()
	// The certificate is valid now, so the clock must be inside its validity.
	at := time.Now().Add(time.Minute).Truncate(time.Second).In(time.FixedZone("x", 3600))
	e := newSealEnv(t, sealEnvOpts{options: []pades.Option{pades.WithClock(fixedClock{at})}})
	got, err := e.seal(approval(t))
	if err != nil {
		t.Fatal(err)
	}
	if got.SealedAt.Location() != time.UTC || !got.SealedAt.Equal(at) {
		t.Fatalf("SealedAt %v, clock %v", got.SealedAt, at)
	}
}

// LLD §5.1: safe for concurrent use; every result is its own PDF.
func TestPDF_Concurrent(t *testing.T) {
	t.Parallel()
	e := newSealEnv(t, sealEnvOpts{})
	var wg sync.WaitGroup
	out := make([]pades.PDFSealed, 8)
	for i := range out {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := e.seal(approval(t))
			if err != nil {
				t.Error(err)
				return
			}
			out[i] = got
		}()
	}
	wg.Wait()
	for i, g := range out {
		if g.PDF == nil {
			continue
		}
		if _, err := e.verify.VerifyPDF(context.Background(), tenantT, g.KeyVersion, g.PDF); err != nil {
			t.Errorf("seal %d: %v", i, err)
		}
		for j := i + 1; j < len(out); j++ {
			if bytes.Equal(g.PDF, out[j].PDF) {
				t.Errorf("seals %d and %d are identical", i, j)
			}
		}
	}
}

// LLD §17.2, SL-INV-3: a bad configuration is a startup error.
func TestPDF_Config_Refused(t *testing.T) {
	t.Parallel()
	e := newSealEnv(t, sealEnvOpts{})
	good := pades.Config{TSAURL: e.tsa.URL, TSAPolicyOID: e.tsa.Policy, TSABundle: e.ca.TSABundle, SigningBundle: e.ca.SigningBundle}
	ac := e.augClient(t)
	for name, mod := range map[string]func(*pades.Config){
		"empty TSA URL":            func(c *pades.Config) { c.TSAURL = "" },
		"relative TSA URL":         func(c *pades.Config) { c.TSAURL = "/ts" },
		"unknown scheme":           func(c *pades.Config) { c.TSAURL = "ftp://tsa/x" },
		"credentials in the URL":   func(c *pades.Config) { c.TSAURL = "https://user:pass@tsa.internal/x" },
		"http outside local":       func(c *pades.Config) { c.TSAURL = "http://tsa.internal/x" },
		"no timestamp bundle":      func(c *pades.Config) { c.TSABundle = nil },
		"timestamp bundle no root": func(c *pades.Config) { c.TSABundle = &trust.Bundle{} },
		"no policy OID":            func(c *pades.Config) { c.TSAPolicyOID = "" },
		"bad policy OID":           func(c *pades.Config) { c.TSAPolicyOID = "x.y" },
		"signing bundle no root":   func(c *pades.Config) { c.SigningBundle = &trust.Bundle{} },
		"negative timeout":         func(c *pades.Config) { c.SealTimeout = -1 },
		"negative skew":            func(c *pades.Config) { c.MaxClockSkew = -1 },
		"no signing bundle outside local": func(c *pades.Config) {
			c.TSAURL, c.TSAMeshMTLS, c.SigningBundle = "http://tsa.internal/x", true, nil
		},
	} {
		cfg := good
		mod(&cfg)
		if s, err := pades.New(e.keys, e.keys, ac, cfg); s != nil || !errors.Is(err, sealerr.ErrConfig) {
			t.Errorf("%s: want ErrConfig, got %v %v", name, s, err)
		}
	}
	if _, err := pades.New(nil, e.keys, ac, good); !errors.Is(err, sealerr.ErrConfig) {
		t.Errorf("nil signer: %v", err)
	}
	if _, err := pades.New(e.keys, nil, ac, good); !errors.Is(err, sealerr.ErrConfig) {
		t.Errorf("nil chains: %v", err)
	}
	if _, err := pades.New(e.keys, e.keys, nil, good); !errors.Is(err, sealerr.ErrConfig) {
		t.Errorf("nil augmenter: %v", err)
	}
	// Local development: a loopback TSA needs no signing bundle; mesh http works with the flag.
	local := good
	local.SigningBundle, local.AllowNoSigningBundle = nil, true
	if _, err := pades.New(e.keys, e.keys, ac, local); err != nil {
		t.Errorf("local without a signing bundle: %v", err)
	}
	// Without the explicit flag a nil bundle is refused, even for a loopback TSA (delta #57).
	local.AllowNoSigningBundle = false
	if _, err := pades.New(e.keys, e.keys, ac, local); !errors.Is(err, sealerr.ErrConfig) {
		t.Errorf("loopback TSA must not imply local mode: %v", err)
	}
	mesh := good
	mesh.TSAURL, mesh.TSAMeshMTLS = "http://tsa.internal/api/v1/timestamp", true
	if _, err := pades.New(e.keys, e.keys, ac, mesh); err != nil {
		t.Errorf("mesh: %v", err)
	}
}

// SL-OQ-12, LLD §8.2 step 8: a panic inside pdfsign is recovered and reported as
// invalid input, never a crash. No malformed PDF found by 70 000 random
// mutations makes pdfsign panic, so the recovery is exercised through a signer
// that panics, which runs inside the same pdfsign call.
func TestPDF_PanicRecovered(t *testing.T) {
	t.Parallel()
	e := newSealEnv(t, sealEnvOpts{})
	cfg := pades.Config{TSAURL: e.tsa.URL, TSAPolicyOID: e.tsa.Policy, TSABundle: e.ca.TSABundle, SigningBundle: e.ca.SigningBundle}
	sealer, err := pades.New(signerStub{e.keys, func(context.Context, uuid.UUID, int, []byte) ([]byte, int, error) {
		panic("boom inside the signing call")
	}}, e.keys, e.augClient(t), cfg)
	if err != nil {
		t.Fatal(err)
	}
	got, err := sealer.SealPDF(context.Background(), tenantT, approval(t))
	wantNoOutput(t, got, err)
	if !errors.Is(err, sealerr.ErrInvalidInput) {
		t.Fatalf("%v", err)
	}
	// The sealer is still usable afterwards.
	if _, err := e.seal(approval(t)); err != nil {
		t.Fatal(err)
	}
}

// "Local" is a loopback TSA host for the sealer and the TSA client alike.
func TestPDF_Config_LoopbackNames(t *testing.T) {
	t.Parallel()
	e := newSealEnv(t, sealEnvOpts{})
	for host, ok := range map[string]bool{"localhost": true, "127.0.0.1": true, "[::1]": true, "10.0.0.5": false, "tsa.example": false} {
		cfg := pades.Config{TSAURL: "http://" + host + ":3318/ts", TSAPolicyOID: e.tsa.Policy, TSABundle: e.ca.TSABundle, AllowNoSigningBundle: true}
		_, err := pades.New(e.keys, e.keys, e.augClient(t), cfg)
		if ok != (err == nil) {
			t.Errorf("pades %s: %v", host, err)
		}
		_, err = tsa.New(tsa.Config{URL: cfg.TSAURL, Bundle: e.ca.TSABundle, PolicyOID: e.tsa.Policy})
		if ok != (err == nil) {
			t.Errorf("tsa %s: %v", host, err)
		}
	}
}
