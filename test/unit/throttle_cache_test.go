package unit

import (
	"context"
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/augment"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealtest"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/tsa"

	"github.com/google/uuid"

	adapter "github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/adapter/transit"
)

// throttle answers every request with 429 and counts them.
func throttle(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n.Add(1)
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	t.Cleanup(srv.Close)
	return srv, &n
}

// HTTP 429 is a dependency asking to be tried again: each client retries it as
// it does a 5xx, and gives up with its outage reason when the retries are spent.
func TestThrottled_IsRetried(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	t.Run("transit", func(t *testing.T) {
		srv, n := throttle(t)
		c := adapter.New(adapter.Config{
			Addr: srv.URL, Mount: "transit", SealingKeyTemplate: "k-{tenant_id}", ChainPathTemplate: "kv/{tenant_id}",
			TokenFile: writeFile(t, "tok", []byte("t")), Timeout: time.Second, Retries: 2, HTTP: srv.Client(), Now: time.Now,
		})
		sum := sha256.Sum256([]byte("x"))
		_, _, err := c.Sign(ctx, tenantT, 1, sum[:])
		wantReason(t, err, sealerr.ErrSealingUnavailable, "key_service")
		if n.Load() != 3 {
			t.Fatalf("%d attempts, want 3", n.Load())
		}
	})
	t.Run("tsa", func(t *testing.T) {
		srv, n := throttle(t)
		ca := sealtest.NewCA(t)
		c, err := tsa.New(tsa.Config{URL: srv.URL, Bundle: ca.TSABundle, PolicyOID: sealtest.DefaultTSAPolicy, Retries: 1, Timeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := c.Stamp(ctx, []byte("sig")); err == nil {
			t.Fatal("stamped")
		}
		if n.Load() != 2 {
			t.Fatalf("%d attempts, want 2", n.Load())
		}
	})
	t.Run("augmenter", func(t *testing.T) {
		srv, n := throttle(t)
		c, err := augment.New(augment.Config{URL: srv.URL, Retries: 1, Timeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Extend(ctx, []byte("%PDF-1.7")); err == nil {
			t.Fatal("extended")
		}
		if n.Load() != 2 {
			t.Fatalf("%d attempts, want 2", n.Load())
		}
	})
}

// The chain cache is bounded: past the limit the least recently used entry goes,
// so a tenant that stopped sealing does not stay in memory. A cached chain is
// served from memory (the stored one is replaced behind it), an evicted one is
// read again.
func TestTransit_ChainCacheIsBounded(t *testing.T) {
	t.Parallel()
	ca := sealtest.NewCA(t)
	f := sealtest.NewTransit(t, ca)
	tenants := []uuid.UUID{uuid.New(), uuid.New(), uuid.New()}
	for _, id := range tenants {
		f.WriteChain(id, 1, sealtest.ChainOptions{})
	}
	clock := newStepClock()
	c := adapter.New(adapter.Config{
		Addr: f.URL, Mount: f.Mount, SealingKeyTemplate: f.SealingKeyTemplate, ChainPathTemplate: f.ChainPathTemplate,
		TokenFile: writeFile(t, "tok", []byte(sealtest.StaticToken)), Timeout: 2 * time.Second, HTTP: f.HTTPClient, Now: clock.Now,
		Bundle: ca.SigningBundle, MaxChains: 2,
	})
	ctx := context.Background()
	serial := func(id uuid.UUID) string {
		t.Helper()
		ch, err := c.Chain(ctx, id, 1)
		if err != nil {
			t.Fatal(err)
		}
		return ch[0].SerialNumber.String()
	}
	first := []string{serial(tenants[0]), serial(tenants[1])}
	clock.Advance(time.Second)
	for _, id := range tenants[:2] {
		f.WriteChain(id, 1, sealtest.ChainOptions{}) // a new certificate is now stored
	}
	if serial(tenants[0]) != first[0] { // used last: stays cached
		t.Fatal("tenant 0 was read again")
	}
	clock.Advance(time.Second)
	serial(tenants[2]) // the third entry evicts the least recently used: tenant 1
	if serial(tenants[0]) != first[0] {
		t.Fatal("tenant 0 was evicted")
	}
	if serial(tenants[1]) == first[1] {
		t.Fatal("tenant 1 was still cached")
	}
}
