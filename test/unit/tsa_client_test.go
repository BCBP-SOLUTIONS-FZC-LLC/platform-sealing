package unit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/core/verify"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/seal"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealtest"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/trust"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/tsa"
)

func tsaConfig(f *sealtest.TSA, ca *sealtest.CA) tsa.Config {
	return tsa.Config{URL: f.URL, Bundle: ca.TSABundle, PolicyOID: f.Policy, Timeout: 2 * time.Second}
}

func newTSAClient(t testing.TB, f *sealtest.TSA, ca *sealtest.CA, mod ...func(*tsa.Config)) *tsa.Client {
	t.Helper()
	cfg := tsaConfig(f, ca)
	for _, m := range mod {
		m(&cfg)
	}
	c, err := tsa.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// LLD §8.3: a good token over SHA-256(signature), and an anchor over the digest
// itself, both of which the verifier accepts.
func TestTSA_StampAndAnchor(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ca := sealtest.NewCA(t)
	f := sealtest.NewTSA(t, ca)
	c := newTSAClient(t, f, ca)
	sig := []byte("a signature value")

	token, at, err := c.Stamp(ctx, sig)
	if err != nil || len(token) == 0 || time.Since(at) > time.Minute || time.Until(at) > time.Minute {
		t.Fatalf("stamp: %v at=%v", err, at)
	}
	// The imprint is SHA-256 of the signature, not of the record.
	sum := sha256.Sum256(sig)
	tt, err := verify.NewTokenTrust(ca.TSABundle.Roots, ca.TSABundle.Intermediates, []string{f.Policy})
	if err != nil {
		t.Fatal(err)
	}
	if tok, err := verify.CheckToken(token, sum[:], tt); err != nil || !tok.Time.Equal(at) {
		t.Fatalf("the token does not cover SHA-256(signature): %v", err)
	}

	d := sha256.Sum256([]byte("checkpoint"))
	a, err := c.Anchor(ctx, d[:])
	if err != nil || a.TSAProfile != seal.TSAPlatform || a.Token == nil || a.Serial == "" || a.At.Location().String() != "UTC" {
		t.Fatalf("anchor: %+v %v", a, err)
	}
	if _, ok := new(big.Int).SetString(a.Serial, 10); !ok {
		t.Fatalf("serial %q is not decimal", a.Serial)
	}
	if err := anchorVerifier(t, ca, f.Policy).VerifyAnchor(ctx, d[:], a); err != nil {
		t.Fatalf("the anchor does not verify: %v", err)
	}
}

// LLD §7.3 rules 1 to 4: every refusal is ErrTimestampUnavailable and none is
// retried (a mismatch could be tampering).
func TestTSA_RepliesRefused(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ca := sealtest.NewCA(t)
	for _, tc := range []struct {
		name   string
		faults sealtest.TSAFaults
		reason string
	}{
		{"not granted (rule 1)", sealtest.TSAFaults{RejectStatus: true}, sealerr.ReasonTimestampRefused},
		{"wrong nonce (rule 2)", sealtest.TSAFaults{WrongNonce: true}, sealerr.ReasonTimestampRefused},
		{"no nonce (rule 2)", sealtest.TSAFaults{OmitNonce: true}, sealerr.ReasonTimestampRefused},
		{"wrong imprint (rule 2)", sealtest.TSAFaults{WrongImprint: true}, sealerr.ReasonTimestampRefused},
		{"untrusted chain (rule 3)", sealtest.TSAFaults{UntrustedChain: true}, sealerr.ReasonTimestampUntrusted},
		{"no certificate in the token (rule 3)", sealtest.TSAFaults{NoCertificate: true}, sealerr.ReasonTimestampUntrusted},
		{"wrong policy (rule 4)", sealtest.TSAFaults{WrongPolicy: "1.3.6.1.4.1.99999.2"}, sealerr.ReasonTimestampRefused},
		{"ESSCertIDv2 names another certificate (rule 4)", sealtest.TSAFaults{ESSMismatch: true}, sealerr.ReasonTimestampRefused},
		{"genTime too far ahead (rule 4)", sealtest.TSAFaults{Skew: 10 * time.Minute}, sealerr.ReasonTimestampRefused},
		{"genTime too far behind (rule 4)", sealtest.TSAFaults{Skew: -10 * time.Minute}, sealerr.ReasonTimestampRefused},
		{"EKU not critical (rule 3)", sealtest.TSAFaults{Leaf: ca.IssueTSALeaf(t, sealtest.LeafOptions{EKU: sealtest.EKUNonCritical})}, sealerr.ReasonTimestampUntrusted},
		{"EKU with another usage (rule 3)", sealtest.TSAFaults{Leaf: ca.IssueTSALeaf(t, sealtest.LeafOptions{EKU: sealtest.EKUCriticalPlusServerAuth})}, sealerr.ReasonTimestampUntrusted},
		{"no EKU (rule 3)", sealtest.TSAFaults{Leaf: ca.IssueTSALeaf(t, sealtest.LeafOptions{EKU: sealtest.EKUNone})}, sealerr.ReasonTimestampUntrusted},
		{"a client error is final", sealtest.TSAFaults{HTTPStatus: http.StatusBadRequest}, sealerr.ReasonTimestampRefused},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := sealtest.NewTSA(t, ca)
			f.SetFaults(tc.faults)
			c := newTSAClient(t, f, ca)
			tok, _, err := c.Stamp(ctx, []byte("sig"))
			wantReason(t, err, sealerr.ErrTimestampUnavailable, tc.reason)
			if tok != nil {
				t.Fatal("a token came with the error")
			}
			if f.Requests() != 1 {
				t.Fatalf("requests = %d: a refusal must not be retried", f.Requests())
			}
			if _, err := c.Anchor(ctx, bytes.Repeat([]byte{1}, 32)); !errors.Is(err, sealerr.ErrTimestampUnavailable) {
				t.Fatalf("anchor: %v", err)
			}
		})
	}
}

// LLD §7.3 rule 4: the skew window is the configured one, five minutes by default.
func TestTSA_Skew(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ca := sealtest.NewCA(t)
	f := sealtest.NewTSA(t, ca)
	f.SetFaults(sealtest.TSAFaults{Skew: 4 * time.Minute})
	if _, _, err := newTSAClient(t, f, ca).Stamp(ctx, []byte("s")); err != nil {
		t.Fatalf("4 min is inside the default 5 min: %v", err)
	}
	f.SetFaults(sealtest.TSAFaults{Skew: 2 * time.Minute})
	c := newTSAClient(t, f, ca, func(c *tsa.Config) { c.MaxClockSkew = time.Minute })
	if _, _, err := c.Stamp(ctx, []byte("s")); !errors.Is(err, sealerr.ErrTimestampUnavailable) {
		t.Fatalf("2 min is outside a 1 min limit: %v", err)
	}
	// The clock is injectable: the same token is fine against a clock two minutes ahead.
	clock := newStepClock()
	clock.Advance(2 * time.Minute)
	c2, err := tsa.New(func() tsa.Config { cfg := tsaConfig(f, ca); cfg.MaxClockSkew = time.Minute; return cfg }(), tsa.WithClock(clock))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := c2.Stamp(ctx, []byte("s")); err != nil {
		t.Fatalf("with a clock two minutes ahead: %v", err)
	}
}

// proxy forwards to target, answering the first n requests with status.
func proxy(t testing.TB, target string, status, n int) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var seen atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if int(seen.Add(1)) <= n {
			w.WriteHeader(status)
			return
		}
		body, _ := io.ReadAll(r.Body)
		resp, err := http.Post(target, r.Header.Get("Content-Type"), bytes.NewReader(body)) //nolint:noctx,gosec // local test server
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
		_, _ = io.Copy(w, resp.Body)
	}))
	t.Cleanup(srv.Close)
	return srv, &seen
}

// LLD §8.3: one retry on a network error or a 5xx; a 4xx is never retried.
func TestTSA_Retries(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ca := sealtest.NewCA(t)
	for _, tc := range []struct {
		name    string
		status  int
		fails   int
		retries int
		calls   int32
		ok      bool
	}{
		{"one 5xx then success", 503, 1, 0, 2, true},
		{"two 5xx exhaust the default retry", 503, 2, 0, 2, false},
		{"no retries", 503, 1, -1, 1, false},
		{"two retries", 502, 2, 2, 3, true},
		{"a 404 is final", 404, 1, 0, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := sealtest.NewTSA(t, ca)
			srv, seen := proxy(t, f.URL, tc.status, tc.fails)
			c := newTSAClient(t, f, ca, func(c *tsa.Config) { c.URL = srv.URL; c.Retries = tc.retries })
			_, _, err := c.Stamp(ctx, []byte("s"))
			if (err == nil) != tc.ok || seen.Load() != tc.calls {
				t.Fatalf("calls=%d err=%v", seen.Load(), err)
			}
			if err != nil && tc.status >= 500 {
				wantReason(t, err, sealerr.ErrTimestampUnavailable, sealerr.ReasonTimestampUnreachable)
			}
		})
	}
	t.Run("connection refused is unreachable", func(t *testing.T) {
		f := sealtest.NewTSA(t, ca)
		srv := httptest.NewServer(http.NotFoundHandler())
		url := srv.URL
		srv.Close()
		c := newTSAClient(t, f, ca, func(c *tsa.Config) { c.URL = url })
		_, _, err := c.Stamp(ctx, []byte("s"))
		wantReason(t, err, sealerr.ErrTimestampUnavailable, sealerr.ReasonTimestampUnreachable)
	})
}

// LLD §8.3: unusable bodies and redirects.
func TestTSA_BadReplies(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ca := sealtest.NewCA(t)
	f := sealtest.NewTSA(t, ca)
	serve := func(h http.HandlerFunc) *tsa.Client {
		srv := httptest.NewServer(h)
		t.Cleanup(srv.Close)
		return newTSAClient(t, f, ca, func(c *tsa.Config) { c.URL = srv.URL })
	}

	_, _, err := serve(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("not a reply")) }).Stamp(ctx, []byte("s"))
	wantReason(t, err, sealerr.ErrTimestampUnavailable, sealerr.ReasonTimestampRefused)

	_, _, err = serve(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(make([]byte, 2<<20)) }).Stamp(ctx, []byte("s"))
	wantReason(t, err, sealerr.ErrTimestampUnavailable, sealerr.ReasonTimestampRefused)

	var hits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	t.Cleanup(other.Close)
	_, _, err = serve(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}).Stamp(ctx, []byte("s"))
	wantReason(t, err, sealerr.ErrTimestampUnavailable, sealerr.ReasonTimestampRefused)
	if hits.Load() != 0 {
		t.Fatal("the redirect was followed")
	}
}

// LLD §5.4, §5.6: the inputs of Anchor and Stamp are checked before any call.
func TestTSA_InputsChecked(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ca := sealtest.NewCA(t)
	f := sealtest.NewTSA(t, ca)
	c := newTSAClient(t, f, ca)
	for _, n := range []int{0, 1, 31, 33, 64} {
		if _, err := c.Anchor(ctx, make([]byte, n)); !errors.Is(err, sealerr.ErrInvalidInput) {
			t.Errorf("anchor of %d bytes: %v", n, err)
		}
	}
	if _, _, err := c.Stamp(ctx, nil); !errors.Is(err, sealerr.ErrInvalidInput) {
		t.Errorf("empty signature: %v", err)
	}
	if f.Requests() != 0 {
		t.Fatal("an invalid input reached the TSA")
	}
}

// LLD §5.1: an ended context ends the call and stays in the error chain.
func TestTSA_ContextEnds(t *testing.T) {
	t.Parallel()
	ca := sealtest.NewCA(t)
	f := sealtest.NewTSA(t, ca)
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
	}))
	t.Cleanup(slow.Close)
	c := newTSAClient(t, f, ca, func(c *tsa.Config) { c.URL = slow.URL; c.Retries = -1; c.Timeout = 5 * time.Second })

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err := c.Stamp(ctx, []byte("s"))
	wantReason(t, err, sealerr.ErrTimestampUnavailable, sealerr.ReasonCanceled)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("ctx.Err() must stay in the chain: %v", err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, _, err = c.Stamp(ctx, []byte("s"))
	wantReason(t, err, sealerr.ErrTimestampUnavailable, sealerr.ReasonTimeout)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ctx.Err() must stay in the chain: %v", err)
	}
}

// LLD §17.2, SL-INV-3: bad configuration is a startup error.
func TestTSA_Config_Refused(t *testing.T) {
	t.Parallel()
	ca := sealtest.NewCA(t)
	f := sealtest.NewTSA(t, ca)
	for name, mod := range map[string]func(*tsa.Config){
		"empty URL":              func(c *tsa.Config) { c.URL = "" },
		"relative URL":           func(c *tsa.Config) { c.URL = "/api/v1/timestamp" },
		"unknown scheme":         func(c *tsa.Config) { c.URL = "ftp://tsa.internal/x" },
		"credentials in the URL": func(c *tsa.Config) { c.URL = "https://user:pass@tsa.internal/x" },
		"http outside local":     func(c *tsa.Config) { c.URL = "http://tsa.internal/api/v1/timestamp" },
		"nil bundle":             func(c *tsa.Config) { c.Bundle = nil },
		"bundle without roots":   func(c *tsa.Config) { c.Bundle = &trust.Bundle{} },
		"no policy OID":          func(c *tsa.Config) { c.PolicyOID = "" },
		"unparsable policy OID":  func(c *tsa.Config) { c.PolicyOID = "1.x.3" },
		"one-arc policy OID":     func(c *tsa.Config) { c.PolicyOID = "1" },
		"negative timeout":       func(c *tsa.Config) { c.Timeout = -1 },
		"negative skew":          func(c *tsa.Config) { c.MaxClockSkew = -1 },
	} {
		cfg := tsaConfig(f, ca)
		mod(&cfg)
		if c, err := tsa.New(cfg); c != nil || !errors.Is(err, sealerr.ErrConfig) {
			t.Errorf("%s: want ErrConfig, got %v %v", name, c, err)
		}
	}
	for name, mod := range map[string]func(*tsa.Config){
		"http with MeshMTLS": func(c *tsa.Config) { c.URL = "http://tsa.internal/api/v1/timestamp"; c.MeshMTLS = true },
		"https":              func(c *tsa.Config) { c.URL = "https://tsa.example/api/v1/timestamp" },
	} {
		cfg := tsaConfig(f, ca)
		mod(&cfg)
		if _, err := tsa.New(cfg); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if f.Requests() != 0 {
		t.Fatal("New called the TSA")
	}
}

func tsaRefuses(t *testing.T, f sealtest.TSAFaults, reason string) {
	t.Helper()
	ca := sealtest.NewCA(t)
	srv := sealtest.NewTSA(t, ca)
	srv.SetFaults(f)
	_, _, err := newTSAClient(t, srv, ca).Stamp(context.Background(), []byte("signature"))
	if srv.Requests() == 0 {
		t.Fatal("the TSA was not asked")
	}
	wantReason(t, err, sealerr.ErrTimestampUnavailable, reason)
}

// LLD §14.5 canonical names for §7.3 rules 2 and 3.
func TestTSA_RejectsWrongNonce(t *testing.T) {
	t.Parallel()
	tsaRefuses(t, sealtest.TSAFaults{WrongNonce: true}, sealerr.ReasonTimestampRefused)
}

func TestTSA_RejectsWrongImprint(t *testing.T) {
	t.Parallel()
	tsaRefuses(t, sealtest.TSAFaults{WrongImprint: true}, sealerr.ReasonTimestampRefused)
}

func TestTSA_RejectsUntrustedChain(t *testing.T) {
	t.Parallel()
	tsaRefuses(t, sealtest.TSAFaults{UntrustedChain: true}, sealerr.ReasonTimestampUntrusted)
}

// Some servers (Sigstore's timestamp-authority) answer a granted request with
// 201 Created. The reply is validated like any other.
func TestTSA_AcceptsCreated(t *testing.T) {
	t.Parallel()
	ca := sealtest.NewCA(t)
	srv := sealtest.NewTSA(t, ca)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		resp, err := http.Post(srv.URL, r.Header.Get("Content-Type"), bytes.NewReader(body)) //nolint:noctx,gosec // local test server
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
		w.WriteHeader(http.StatusCreated)
		_, _ = io.Copy(w, resp.Body)
	}))
	t.Cleanup(proxy.Close)
	c, err := tsa.New(tsa.Config{URL: proxy.URL, Bundle: ca.TSABundle, PolicyOID: srv.Policy})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.Stamp(context.Background(), []byte("sig")); err != nil {
		t.Fatalf("201: %v", err)
	}
}
