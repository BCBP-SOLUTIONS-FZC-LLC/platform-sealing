package unit

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	adapter "github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/adapter/transit"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/seal"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealtest"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/transit"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/trust"
)

var tenantT = uuid.MustParse("33333333-3333-4333-8333-333333333333")

// stepClock is a clock a test moves by hand.
type stepClock struct {
	mu sync.Mutex
	t  time.Time
}

func newStepClock() *stepClock { return &stepClock{t: time.Now()} }
func (c *stepClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}
func (c *stepClock) Advance(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

// transitConfig is a Config that talks to the fake with a static token, the
// local-development mode (it is a loopback address).
func transitConfig(t testing.TB, f *sealtest.Transit) transit.Config {
	t.Helper()
	return transit.Config{
		Addr: f.URL, Mount: f.Mount, SealingKeyTemplate: f.SealingKeyTemplate, ChainPathTemplate: f.ChainPathTemplate,
		TokenFile: writeFile(t, "token", []byte(sealtest.StaticToken+"\n")), CAFile: f.CAFile, Timeout: 2 * time.Second,
	}
}

func newTransit(t testing.TB, f *sealtest.Transit, ca *sealtest.CA, opts ...transit.Option) *transit.Client {
	t.Helper()
	c, err := transit.New(transitConfig(t, f), append([]transit.Option{transit.WithSigningBundle(ca.SigningBundle)}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func wantReason(t testing.TB, err error, kind error, reason string) {
	t.Helper()
	var e *sealerr.Error
	if !errors.As(err, &e) || !errors.Is(err, kind) || e.Reason != reason {
		t.Fatalf("want %v reason %q, got %v", kind, reason, err)
	}
}

// LLD §5.3, §7.1, §7.2: sign, key reads and the chain against the fake OpenBao.
func TestTransit_SignKeysChain(t *testing.T) {
	t.Parallel()
	ca := sealtest.NewCA(t)
	f := sealtest.NewTransit(t, ca)
	f.WriteChain(tenantT, 1, sealtest.ChainOptions{})
	c := newTransit(t, f, ca)
	ctx := context.Background()

	d := sha256.Sum256([]byte("digest me"))
	sig, v, err := c.Sign(ctx, tenantT, seal.CurrentVersion, d[:])
	if err != nil || v != 1 || !ecdsa.VerifyASN1(f.PublicKey(tenantT, 1), d[:], sig) {
		t.Fatalf("sign: v=%d err=%v", v, err)
	}
	if _, v, err = c.Sign(ctx, tenantT, 1, d[:]); err != nil || v != 1 {
		t.Fatalf("sign v1: %d %v", v, err)
	}
	reqs := f.SignRequests()
	if len(reqs) != 2 || !reqs[0].Prehashed || reqs[0].HashAlgorithm != "sha2-256" ||
		strings.Join(reqs[0].Fields, ",") != "hash_algorithm,input,prehashed" || // no key_version: the current one
		strings.Join(reqs[1].Fields, ",") != "hash_algorithm,input,key_version,prehashed" {
		t.Fatalf("sign requests: %+v", reqs)
	}

	if n, err := c.LatestVersion(ctx, tenantT); err != nil || n != 1 {
		t.Fatalf("latest: %d %v", n, err)
	}
	pk, err := c.PublicKey(ctx, tenantT, 1)
	if err != nil || !pk.(*ecdsa.PublicKey).Equal(f.PublicKey(tenantT, 1)) {
		t.Fatalf("public key: %v", err)
	}
	chain, err := c.Chain(ctx, tenantT, 1)
	if err != nil || len(chain) != 2 || !chain[0].PublicKey.(*ecdsa.PublicKey).Equal(f.PublicKey(tenantT, 1)) {
		t.Fatalf("chain: %d %v", len(chain), err)
	}
	if n, err := c.SealableVersion(ctx, tenantT); err != nil || n != 1 {
		t.Fatalf("sealable: %d %v", n, err)
	}
	if _, err := c.PublicKey(ctx, tenantT, 9); err == nil || !errors.Is(err, sealerr.ErrSealingUnavailable) {
		t.Fatalf("a missing version must be refused: %v", err)
	}
}

// LLD §17.2, SL-INV-3: a bad configuration is a startup error, never a panic.
func TestTransit_Config_Refused(t *testing.T) {
	t.Parallel()
	ca := sealtest.NewCA(t)
	f := sealtest.NewTransit(t, ca)
	cases := map[string]func(*transit.Config){
		"empty address":              func(c *transit.Config) { c.Addr = "" },
		"address with a path":        func(c *transit.Config) { c.Addr = f.URL + "/v1" },
		"unknown scheme":             func(c *transit.Config) { c.Addr = "ftp://127.0.0.1:1" },
		"http outside local":         func(c *transit.Config) { c.Addr = "http://openbao.internal:8200"; c.TokenFile = "" },
		"https outside local no CA":  func(c *transit.Config) { c.Addr = "https://openbao.internal:8200"; c.CAFile = ""; c.TokenFile = "" },
		"token file outside local":   func(c *transit.Config) { c.Addr = "https://openbao.internal:8200"; c.AuthRole = "r" },
		"CA file unreadable":         func(c *transit.Config) { c.CAFile = filepath.Join(t.TempDir(), "none.pem") },
		"CA file without a cert":     func(c *transit.Config) { c.CAFile = writeFile(t, "ca.pem", []byte("not pem")) },
		"no mount":                   func(c *transit.Config) { c.Mount = "" },
		"mount with a dot dot":       func(c *transit.Config) { c.Mount = "a/../b" },
		"key template without id":    func(c *transit.Config) { c.SealingKeyTemplate = "tenant-sealing" },
		"key template with a slash":  func(c *transit.Config) { c.SealingKeyTemplate = "t/{tenant_id}" },
		"chain template without id":  func(c *transit.Config) { c.ChainPathTemplate = "kv/data/chain" },
		"chain template absolute":    func(c *transit.Config) { c.ChainPathTemplate = "/kv/{tenant_id}" },
		"chain template with a dots": func(c *transit.Config) { c.ChainPathTemplate = "kv/../{tenant_id}" },
		"no token file and no role":  func(c *transit.Config) { c.TokenFile = "" },
		"negative timeout":           func(c *transit.Config) { c.Timeout = -1 },
	}
	for name, mod := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := transitConfig(t, f)
			mod(&cfg)
			c, err := transit.New(cfg, transit.WithoutSigningBundle())
			if c != nil || !errors.Is(err, sealerr.ErrConfig) {
				t.Fatalf("want ErrConfig, got %v %v", c, err)
			}
		})
	}
	if _, err := transit.New(transitConfig(t, f), transit.WithSigningBundle(&trust.Bundle{})); !errors.Is(err, sealerr.ErrConfig) {
		t.Fatalf("a signing bundle without roots: %v", err)
	}
	// No bundle and no explicit opt-out is refused, whatever the address (delta #57).
	if _, err := transit.New(transitConfig(t, f)); !errors.Is(err, sealerr.ErrConfig) {
		t.Fatalf("no signing bundle: %v", err)
	}
	// No call to OpenBao at construction (§6.2): the fake saw nothing.
	if f.Logins() != 0 || len(f.SignRequests()) != 0 {
		t.Fatal("New called OpenBao")
	}
	// A good config, with the caller's own client and no CA file, is accepted.
	cfg := transitConfig(t, f)
	cfg.CAFile, cfg.HTTPClient = "", f.HTTPClient
	if _, err := transit.New(cfg, transit.WithoutSigningBundle()); err != nil {
		t.Fatal(err)
	}
}

// LLD §7.1: every unversioned, mis-versioned or wrongly typed answer is refused.
func TestTransit_AnswersRefused(t *testing.T) {
	t.Parallel()
	ca := sealtest.NewCA(t)
	f := sealtest.NewTransit(t, ca)
	f.WriteChain(tenantT, 1, sealtest.ChainOptions{})
	c := newTransit(t, f, ca)
	ctx := context.Background()
	d := sha256.Sum256([]byte("x"))

	for name, tc := range map[string]struct {
		faults  sealtest.TransitFaults
		version int
	}{
		"no vault:v prefix":          {sealtest.TransitFaults{UnversionedSignature: true}, 0},
		"a different version signed": {sealtest.TransitFaults{SignatureVersionSkew: 1}, 1},
		"version fields disagree":    {sealtest.TransitFaults{SignatureVersionSkew: 1}, 0},
		"an outage":                  {sealtest.TransitFaults{HTTPStatus: http.StatusServiceUnavailable}, 0},
		"connections dropped":        {sealtest.TransitFaults{DropConnections: true}, 0},
	} {
		f.SetFaults(tc.faults)
		_, _, err := c.Sign(ctx, tenantT, tc.version, d[:])
		if !errors.Is(err, sealerr.ErrSealingUnavailable) || sealerr.ReasonOf(err) != sealerr.ReasonKeyService {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, faults := range map[string]sealtest.TransitFaults{
		"latest_version 0": {LatestVersionZero: true},
		"an RSA key":       {KeyType: "rsa-2048"},
	} {
		f.SetFaults(faults)
		if _, err := c.LatestVersion(ctx, tenantT); !errors.Is(err, sealerr.ErrSealingUnavailable) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := c.PublicKey(ctx, tenantT, 1); !errors.Is(err, sealerr.ErrSealingUnavailable) {
			t.Errorf("%s public key: %v", name, err)
		}
	}
	f.SetFaults(sealtest.TransitFaults{})

	// Input checks come before any call.
	before := len(f.SignRequests())
	for name, args := range map[string]struct {
		v int
		d []byte
	}{"short digest": {0, d[:16]}, "long digest": {0, append(d[:], 0)}, "negative version": {-1, d[:]}} {
		if _, _, err := c.Sign(ctx, tenantT, args.v, args.d); !errors.Is(err, sealerr.ErrInvalidInput) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(f.SignRequests()) != before {
		t.Fatal("an invalid input reached OpenBao")
	}
}

// countingServer answers with the statuses in order, then 200 with body, and
// counts the requests.
func countingServer(t testing.TB, body string, statuses ...int) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := int(n.Add(1)) - 1
		if i < len(statuses) {
			w.WriteHeader(statuses[i])
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv, &n
}

const keysBody = `{"data":{"type":"ecdsa-p256","latest_version":3,"keys":{}}}`

func plainClient(t testing.TB, addr string, retries int) *transit.Client {
	t.Helper()
	c, err := transit.New(transit.Config{
		Addr: addr, Mount: "m", SealingKeyTemplate: "k-{tenant_id}", ChainPathTemplate: "kv/{tenant_id}",
		TokenFile: writeFile(t, "token", []byte("tok")), Timeout: time.Second, Retries: retries,
	}, transit.WithoutSigningBundle())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// LLD §5.3, §6.3: a call is sent at most 1+Retries times; a network error, a 5xx
// and a 403 are retried, any other 4xx is not.
func TestTransit_Retries(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, tc := range []struct {
		name     string
		statuses []int
		retries  int
		calls    int32
		ok       bool
	}{
		{"one 5xx then success (default)", []int{500}, 0, 2, true},
		{"a 403 then success (re-login)", []int{403}, 0, 2, true},
		{"two 5xx exhaust the default", []int{500, 500}, 0, 2, false},
		{"a 4xx is final", []int{400}, 0, 1, false},
		{"a 404 is final", []int{404}, 0, 1, false},
		{"no retries", []int{500}, -1, 1, false},
		{"two retries", []int{500, 502}, 2, 3, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, n := countingServer(t, keysBody, tc.statuses...)
			_, err := plainClient(t, srv.URL, tc.retries).LatestVersion(ctx, tenantT)
			if (err == nil) != tc.ok || n.Load() != tc.calls {
				t.Fatalf("calls=%d err=%v", n.Load(), err)
			}
			if err != nil {
				wantReason(t, err, sealerr.ErrSealingUnavailable, sealerr.ReasonKeyService)
			}
		})
	}
}

// LLD §7.2: a redirect is never followed, so the token cannot be sent elsewhere.
func TestTransit_RedirectNotFollowed(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	t.Cleanup(other.Close)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(srv.Close)
	_, err := plainClient(t, srv.URL, 0).LatestVersion(context.Background(), tenantT)
	wantReason(t, err, sealerr.ErrSealingUnavailable, sealerr.ReasonKeyService)
	if hits.Load() != 0 {
		t.Fatal("the redirect was followed")
	}
}

// LLD §5.1: an ended context ends the call and stays in the error chain.
func TestTransit_ContextEnds(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)
	c := plainClient(t, srv.URL, -1)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := c.LatestVersion(ctx, tenantT)
	wantReason(t, err, sealerr.ErrSealingUnavailable, sealerr.ReasonCanceled)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("ctx.Err() must stay in the chain: %v", err)
	}

	ctx, cancel = context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err = c.LatestVersion(ctx, tenantT)
	wantReason(t, err, sealerr.ErrSealingUnavailable, sealerr.ReasonTimeout)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ctx.Err() must stay in the chain: %v", err)
	}
}

// adapterFor builds the adapter directly, to use the service-account login that
// pkg/transit offers only through the pod's token path.
func adapterFor(t testing.TB, f *sealtest.Transit, ca *sealtest.CA, clock seal.Clock) *adapter.Client {
	t.Helper()
	return adapter.New(adapter.Config{
		Addr: f.URL, Mount: f.Mount, SealingKeyTemplate: f.SealingKeyTemplate, ChainPathTemplate: f.ChainPathTemplate,
		AuthRole: f.AuthRole, Timeout: 2 * time.Second, Retries: 1, HTTP: f.HTTPClient, Now: clock.Now, Bundle: ca.SigningBundle,
		ServiceAccountPath: writeFile(t, "sa-token", []byte("jwt-of-the-pod\n")),
	})
}

// LLD §6.3: Kubernetes login, renewal at two thirds of the lease, re-login on a
// 403, one login for concurrent callers.
func TestTransit_KubernetesLogin(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	d := sha256.Sum256([]byte("x"))

	t.Run("renews at two thirds of the lease", func(t *testing.T) {
		ca := sealtest.NewCA(t)
		f := sealtest.NewTransit(t, ca)
		f.SetLease(90 * time.Second)
		clock := newStepClock()
		c := adapterFor(t, f, ca, clock)
		for i := 0; i < 3; i++ {
			if _, _, err := c.Sign(ctx, tenantT, 0, d[:]); err != nil {
				t.Fatal(err)
			}
		}
		if f.Logins() != 1 {
			t.Fatalf("logins = %d, want 1", f.Logins())
		}
		clock.Advance(59 * time.Second)
		if _, _, err := c.Sign(ctx, tenantT, 0, d[:]); err != nil || f.Logins() != 1 {
			t.Fatalf("before two thirds: logins=%d %v", f.Logins(), err)
		}
		clock.Advance(2 * time.Second) // 61 s > 60 s
		if _, _, err := c.Sign(ctx, tenantT, 0, d[:]); err != nil || f.Logins() != 2 {
			t.Fatalf("after two thirds: logins=%d %v", f.Logins(), err)
		}
	})

	t.Run("a 403 logs in again and the call is retried once", func(t *testing.T) {
		ca := sealtest.NewCA(t)
		f := sealtest.NewTransit(t, ca)
		c := adapterFor(t, f, ca, newStepClock())
		if _, _, err := c.Sign(ctx, tenantT, 0, d[:]); err != nil {
			t.Fatal(err)
		}
		f.SetFaults(sealtest.TransitFaults{Forbidden403Once: true})
		if _, _, err := c.Sign(ctx, tenantT, 0, d[:]); err != nil || f.Logins() != 2 {
			t.Fatalf("logins=%d %v", f.Logins(), err)
		}
	})

	t.Run("concurrent callers share one login", func(t *testing.T) {
		ca := sealtest.NewCA(t)
		f := sealtest.NewTransit(t, ca)
		c := adapterFor(t, f, ca, newStepClock())
		var wg sync.WaitGroup
		for i := 0; i < 16; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, _, err := c.Sign(ctx, tenantT, 0, d[:]); err != nil {
					t.Error(err)
				}
			}()
		}
		wg.Wait()
		if f.Logins() != 1 {
			t.Fatalf("logins = %d, want 1", f.Logins())
		}
	})

	t.Run("a refused login is final and unavailable", func(t *testing.T) {
		ca := sealtest.NewCA(t)
		f := sealtest.NewTransit(t, ca)
		f.AuthRole = "another-role"
		c := adapterFor(t, f, ca, newStepClock())
		f.AuthRole = "sealing" // the server now wants a role the client does not send
		_, _, err := c.Sign(ctx, tenantT, 0, d[:])
		wantReason(t, err, sealerr.ErrSealingUnavailable, sealerr.ReasonKeyService)
		if f.Logins() != 0 {
			t.Fatal("a login succeeded")
		}
	})

	t.Run("a missing service account token is unavailable", func(t *testing.T) {
		ca := sealtest.NewCA(t)
		f := sealtest.NewTransit(t, ca)
		c := adapter.New(adapter.Config{
			Addr: f.URL, Mount: f.Mount, SealingKeyTemplate: f.SealingKeyTemplate, ChainPathTemplate: f.ChainPathTemplate,
			AuthRole: f.AuthRole, Timeout: time.Second, HTTP: f.HTTPClient, Now: time.Now,
			ServiceAccountPath: filepath.Join(t.TempDir(), "absent"),
		})
		_, _, err := c.Sign(ctx, tenantT, 0, d[:])
		wantReason(t, err, sealerr.ErrSealingUnavailable, sealerr.ReasonKeyService)
	})
}

// LLD §7.2: what a chain must be to be used.
func TestTransit_Chain_Rules(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		opts   sealtest.ChainOptions
		reason string // "" means accepted
	}{
		{"valid", sealtest.ChainOptions{}, ""},
		{"leaf only, the bundle supplies the intermediate", sealtest.ChainOptions{LeafOnly: true}, ""},
		{"expired leaf", sealtest.ChainOptions{Expired: true}, sealerr.ReasonCertExpired},
		{"issued by an unrelated CA", sealtest.ChainOptions{Untrusted: true}, sealerr.ReasonCertUntrusted},
		{"leaf certifies another key", sealtest.ChainOptions{WrongKey: true}, sealerr.ReasonNoChain},
		{"unparsable PEM", sealtest.ChainOptions{Garbage: true}, sealerr.ReasonNoChain},
		{"empty value", sealtest.ChainOptions{EmptyValue: true}, sealerr.ReasonNoChain},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ca := sealtest.NewCA(t)
			f := sealtest.NewTransit(t, ca)
			f.WriteChain(tenantT, 1, tc.opts)
			c := newTransit(t, f, ca)
			chain, err := c.Chain(ctx, tenantT, 1)
			if tc.reason == "" {
				if err != nil || len(chain) == 0 {
					t.Fatal(err)
				}
				return
			}
			wantReason(t, err, sealerr.ErrSealingUnavailable, tc.reason)
			if chain != nil {
				t.Fatal("a partial chain was returned")
			}
		})
	}

	t.Run("no chain stored for the tenant", func(t *testing.T) {
		ca := sealtest.NewCA(t)
		f := sealtest.NewTransit(t, ca)
		_, err := newTransit(t, f, ca).Chain(ctx, tenantT, 1)
		wantReason(t, err, sealerr.ErrSealingUnavailable, sealerr.ReasonNoChain)
	})
	t.Run("a version with no entry", func(t *testing.T) {
		ca := sealtest.NewCA(t)
		f := sealtest.NewTransit(t, ca)
		f.WriteChain(tenantT, 1, sealtest.ChainOptions{})
		_, err := newTransit(t, f, ca).Chain(ctx, tenantT, 2)
		wantReason(t, err, sealerr.ErrSealingUnavailable, sealerr.ReasonNoChain)
	})
	t.Run("an untrusted chain is accepted when no signing bundle is configured", func(t *testing.T) {
		ca := sealtest.NewCA(t)
		f := sealtest.NewTransit(t, ca)
		f.WriteChain(tenantT, 1, sealtest.ChainOptions{Untrusted: true})
		c, err := transit.New(transitConfig(t, f), transit.WithoutSigningBundle()) // local development: no bundle
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Chain(ctx, tenantT, 1); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("an outage is key_service, not no_chain", func(t *testing.T) {
		ca := sealtest.NewCA(t)
		f := sealtest.NewTransit(t, ca)
		f.WriteChain(tenantT, 1, sealtest.ChainOptions{})
		f.SetFaults(sealtest.TransitFaults{HTTPStatus: http.StatusInternalServerError})
		_, err := newTransit(t, f, ca).Chain(ctx, tenantT, 1)
		wantReason(t, err, sealerr.ErrSealingUnavailable, sealerr.ReasonKeyService)
	})
}

// LLD §6.1: a chain is kept for the life of the process while valid, and an
// entry whose leaf has expired is dropped and read again.
func TestTransit_Chain_Cache(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ca := sealtest.NewCA(t)
	f := sealtest.NewTransit(t, ca)
	clock := newStepClock()
	now := clock.Now()
	f.WriteChain(tenantT, 1, sealtest.ChainOptions{Leaf: sealtest.LeafOptions{NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}})
	c := newTransit(t, f, ca, transit.WithClock(clock))

	first, err := c.Chain(ctx, tenantT, 1)
	if err != nil {
		t.Fatal(err)
	}
	f.ClearChain(tenantT, 1) // the next read would fail: a success is the cache
	second, err := c.Chain(ctx, tenantT, 1)
	if err != nil || second[0].SerialNumber.Cmp(first[0].SerialNumber) != 0 {
		t.Fatalf("not served from the cache: %v", err)
	}

	// The leaf expires. The entry is dropped; the store is empty, so the re-read fails.
	clock.Advance(2 * time.Hour)
	if _, err := c.Chain(ctx, tenantT, 1); err == nil {
		t.Fatal("an expired chain was served")
	}
	// Platform re-issues the certificate for the same version: it is picked up.
	f.WriteChain(tenantT, 1, sealtest.ChainOptions{Leaf: sealtest.LeafOptions{NotBefore: clock.Now().Add(-time.Hour), NotAfter: clock.Now().Add(time.Hour)}})
	third, err := c.Chain(ctx, tenantT, 1)
	if err != nil || third[0].SerialNumber.Cmp(first[0].SerialNumber) == 0 {
		t.Fatalf("re-issued certificate not picked up: %v", err)
	}
}

// LLD §7.2, §20.4: the sealable version is the highest with a valid chain, so a
// rotation causes no window of failures.
func TestTransit_SealableVersion(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ca := sealtest.NewCA(t)
	f := sealtest.NewTransit(t, ca)
	f.WriteChain(tenantT, 1, sealtest.ChainOptions{})
	c := newTransit(t, f, ca)

	// Transit rotate: version 2 is current, its certificate is not written yet.
	if n := f.Rotate(tenantT); n != 2 {
		t.Fatalf("rotate = %d", n)
	}
	if n, err := c.LatestVersion(ctx, tenantT); err != nil || n != 2 {
		t.Fatalf("latest %d %v", n, err)
	}
	if n, err := c.SealableVersion(ctx, tenantT); err != nil || n != 1 {
		t.Fatalf("during rotation: %d %v", n, err)
	}
	// Platform writes the chain of version 2: the library switches on its own.
	f.WriteChain(tenantT, 2, sealtest.ChainOptions{})
	if n, err := c.SealableVersion(ctx, tenantT); err != nil || n != 2 {
		t.Fatalf("after the chain appears: %d %v", n, err)
	}
	// A newer version with an expired certificate is skipped too.
	f.Rotate(tenantT)
	f.WriteChain(tenantT, 3, sealtest.ChainOptions{Expired: true})
	if n, err := c.SealableVersion(ctx, tenantT); err != nil || n != 2 {
		t.Fatalf("expired newest: %d %v", n, err)
	}

	// An outage stops the walk instead of falling back to an older version.
	f.SetFaults(sealtest.TransitFaults{HTTPStatus: http.StatusBadGateway})
	if _, err := c.SealableVersion(ctx, tenantT); sealerr.ReasonOf(err) != sealerr.ReasonKeyService {
		t.Fatalf("outage: %v", err)
	}
	f.SetFaults(sealtest.TransitFaults{})

	// Nothing qualifies: the error is that of the highest version.
	other := uuid.MustParse("44444444-4444-4444-8444-444444444444")
	f.Latest(other)
	f.WriteChain(other, 1, sealtest.ChainOptions{Expired: true})
	_, err := c.SealableVersion(ctx, other)
	wantReason(t, err, sealerr.ErrSealingUnavailable, sealerr.ReasonCertExpired)
	third := uuid.MustParse("55555555-5555-4555-8555-555555555555")
	f.Latest(third)
	_, err = c.SealableVersion(ctx, third)
	wantReason(t, err, sealerr.ErrSealingUnavailable, sealerr.ReasonNoChain)
}

// LLD §5.3, §10.5: the CSR helper signs SHA-256 digests with the pinned version
// and holds no key.
func TestTransit_CryptoSigner(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ca := sealtest.NewCA(t)
	f := sealtest.NewTransit(t, ca)
	f.WriteChain(tenantT, 1, sealtest.ChainOptions{})
	f.Rotate(tenantT)
	c := newTransit(t, f, ca)

	signer, err := c.CryptoSigner(ctx, tenantT, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !signer.Public().(*ecdsa.PublicKey).Equal(f.PublicKey(tenantT, 1)) {
		t.Fatal("Public is not the version's key")
	}
	d := sha256.Sum256([]byte("csr"))
	sig, err := signer.Sign(nil, d[:], crypto.SHA256)
	if err != nil || !ecdsa.VerifyASN1(f.PublicKey(tenantT, 1), d[:], sig) {
		t.Fatalf("sign: %v", err)
	}
	if reqs := f.SignRequests(); reqs[len(reqs)-1].Version != 1 { // pinned, though 2 is current
		t.Fatalf("not pinned: %+v", reqs[len(reqs)-1])
	}
	d512 := sha512.Sum512([]byte("csr"))
	if _, err := signer.Sign(nil, d512[:], crypto.SHA512); err == nil {
		t.Fatal("a SHA-512 digest was signed")
	}
	if _, err := signer.Sign(nil, d[:], nil); err == nil {
		t.Fatal("no hash option was accepted")
	}
	if _, err := signer.Sign(nil, d[:16], crypto.SHA256); err == nil {
		t.Fatal("a short digest was signed")
	}
	if _, err := c.CryptoSigner(ctx, tenantT, 0); !errors.Is(err, sealerr.ErrInvalidInput) {
		t.Fatalf("version 0: %v", err)
	}
	if _, err := c.CryptoSigner(ctx, tenantT, 7); err == nil {
		t.Fatal("a missing version has a signer")
	}
}

// LLD §10.3: neither the token nor the file path it came from is in an error.
func TestTransit_ErrorsHoldNoToken(t *testing.T) {
	t.Parallel()
	ca := sealtest.NewCA(t)
	f := sealtest.NewTransit(t, ca)
	cfg := transitConfig(t, f)
	c, err := transit.New(cfg, transit.WithoutSigningBundle())
	if err != nil {
		t.Fatal(err)
	}
	f.SetFaults(sealtest.TransitFaults{HTTPStatus: http.StatusForbidden})
	d := sha256.Sum256([]byte("x"))
	_, _, err = c.Sign(context.Background(), tenantT, 0, d[:])
	if err == nil {
		t.Fatal("expected a failure")
	}
	raw, _ := os.ReadFile(cfg.TokenFile)
	if strings.Contains(err.Error(), strings.TrimSpace(string(raw))) {
		t.Fatalf("the token is in the error: %v", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// LLD §6.2, §6.3: the HTTP client keeps TLS 1.2+ and the CA pool whatever
// transport the caller brings, and "local" means any loopback host name or address.
func TestStartup_TransitHTTPClientAndLoopback(t *testing.T) {
	t.Parallel()
	ca := sealtest.NewCA(t)
	f := sealtest.NewTransit(t, ca)
	for name, hc := range map[string]*http.Client{
		"no client":              nil,
		"client, default":        {},
		"client with transport":  {Transport: &http.Transport{}},
		"transport with TLS set": {Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13}}},
		"custom round tripper":   {Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, io.EOF })},
	} {
		cfg := transitConfig(t, f)
		cfg.HTTPClient = hc
		if _, err := transit.New(cfg, transit.WithoutSigningBundle()); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, host := range []string{"localhost", "127.0.0.1", "[::1]"} {
		cfg := transitConfig(t, f)
		cfg.Addr, cfg.CAFile = "http://"+host+":8200", ""
		if _, err := transit.New(cfg, transit.WithoutSigningBundle()); err != nil {
			t.Errorf("%s: %v", host, err)
		}
	}
	for _, host := range []string{"example.com", "10.0.0.5"} {
		cfg := transitConfig(t, f)
		cfg.Addr, cfg.CAFile = "http://"+host+":8200", ""
		if _, err := transit.New(cfg, transit.WithoutSigningBundle()); !errors.Is(err, sealerr.ErrConfig) {
			t.Errorf("%s: %v", host, err)
		}
	}
}
