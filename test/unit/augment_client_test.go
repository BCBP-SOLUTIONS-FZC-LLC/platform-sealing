package unit

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/augment"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealtest"
)

func kindReason(t *testing.T, err error, kind error, reason string) {
	t.Helper()
	var e *sealerr.Error
	if !errors.As(err, &e) || !errors.Is(err, kind) || e.Reason != reason {
		t.Fatalf("want %v/%q, got %v", kind, reason, err)
	}
}

// LLD §5.6a, §7.5.4: the client against the fake augmenter.
func TestAugment_Client_FakeAugmenter(t *testing.T) {
	t.Parallel()
	f := newBT(t)
	c, err := augment.New(augment.Config{URL: f.aug.URL})
	if err != nil {
		t.Fatal(err)
	}
	out, err := c.Extend(context.Background(), f.pdf)
	if err != nil || len(out) <= len(f.pdf) {
		t.Fatalf("%d %v", len(out), err)
	}
	for _, tc := range []struct {
		name   string
		r      sealtest.Refusal
		kind   error
		reason string
	}{
		{"signer revoked", sealtest.RefuseRevokedSigner, sealerr.ErrSealingUnavailable, sealerr.ReasonCertRevoked},
		{"TSA revoked", sealtest.RefuseRevokedTSA, sealerr.ErrTimestampUnavailable, sealerr.ReasonCertRevoked},
		{"evidence unavailable", sealtest.RefuseEvidenceUnavailable, sealerr.ErrRevocationUnavailable, sealerr.ReasonRevocationUnavailable},
		{"bad input", sealtest.RefuseBadInput, sealerr.ErrSealingUnavailable, sealerr.ReasonAugmentInvalid},
	} {
		f.aug.SetFaults(sealtest.AugmenterFaults{Refuse: tc.r})
		_, err := c.Extend(context.Background(), f.pdf)
		kindReason(t, err, tc.kind, tc.reason)
	}
	f.aug.SetFaults(sealtest.AugmenterFaults{HTTPStatus: 503})
	_, err = c.Extend(context.Background(), f.pdf)
	kindReason(t, err, sealerr.ErrRevocationUnavailable, sealerr.ReasonAugmenterUnavailable)
}

func TestAugment_Client_Wire(t *testing.T) {
	t.Parallel()
	serve := func(h http.HandlerFunc) (*augment.Client, *atomic.Int32) {
		var n atomic.Int32
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n.Add(1)
			_, _ = io.Copy(io.Discard, r.Body) // lets the server see the client go away
			h(w, r)
		}))
		t.Cleanup(s.Close)
		c, err := augment.New(augment.Config{URL: s.URL, Timeout: 300 * time.Millisecond, MaxBytes: 1000})
		if err != nil {
			t.Fatal(err)
		}
		return c, &n
	}
	ctx := context.Background()
	in := []byte("%PDF-1.4 x")

	t.Run("request shape", func(t *testing.T) {
		c, _ := serve(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/pdf" {
				t.Errorf("%s %q", r.Method, r.Header.Get("Content-Type"))
			}
			_, _ = w.Write([]byte("out"))
		})
		if out, err := c.Extend(ctx, in); err != nil || string(out) != "out" {
			t.Fatalf("%q %v", out, err)
		}
	})
	t.Run("5xx is retried once, a 4xx is not", func(t *testing.T) {
		c, n := serve(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(502) })
		_, err := c.Extend(ctx, in)
		kindReason(t, err, sealerr.ErrRevocationUnavailable, sealerr.ReasonAugmenterUnavailable)
		if n.Load() != 2 {
			t.Errorf("%d calls", n.Load())
		}
		c, n = serve(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(404) })
		_, err = c.Extend(ctx, in)
		kindReason(t, err, sealerr.ErrSealingUnavailable, sealerr.ReasonAugmentInvalid)
		if n.Load() != 1 {
			t.Errorf("%d calls", n.Load())
		}
	})
	t.Run("a retry can succeed", func(t *testing.T) {
		var calls atomic.Int32
		c, _ := serve(func(w http.ResponseWriter, _ *http.Request) {
			if calls.Add(1) == 1 {
				w.WriteHeader(503)
				return
			}
			_, _ = w.Write([]byte("ok"))
		})
		if out, err := c.Extend(ctx, in); err != nil || string(out) != "ok" {
			t.Fatalf("%q %v", out, err)
		}
	})
	t.Run("a hung augmenter times out and is retried", func(t *testing.T) {
		c, n := serve(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
		_, err := c.Extend(ctx, in)
		kindReason(t, err, sealerr.ErrRevocationUnavailable, sealerr.ReasonAugmenterUnavailable)
		if n.Load() != 2 {
			t.Errorf("%d calls", n.Load())
		}
	})
	t.Run("the caller's context wins", func(t *testing.T) {
		c, _ := serve(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
		cctx, cancel := context.WithCancel(ctx)
		cancel()
		_, err := c.Extend(cctx, in)
		kindReason(t, err, sealerr.ErrRevocationUnavailable, sealerr.ReasonCanceled)
		dctx, cancel2 := context.WithTimeout(ctx, 20*time.Millisecond)
		defer cancel2()
		_, err = c.Extend(dctx, in)
		kindReason(t, err, sealerr.ErrRevocationUnavailable, sealerr.ReasonTimeout)
	})
	t.Run("redirects are not followed", func(t *testing.T) {
		c, n := serve(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
		})
		_, err := c.Extend(ctx, in)
		kindReason(t, err, sealerr.ErrSealingUnavailable, sealerr.ReasonAugmentInvalid)
		if n.Load() != 1 {
			t.Errorf("%d calls", n.Load())
		}
	})
	t.Run("size limits", func(t *testing.T) {
		c, n := serve(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(make([]byte, 1001)) })
		_, err := c.Extend(ctx, in)
		kindReason(t, err, sealerr.ErrSealingUnavailable, sealerr.ReasonAugmentInvalid)
		_, err = c.Extend(ctx, make([]byte, 1001))
		kindReason(t, err, sealerr.ErrInvalidInput, sealerr.ReasonInvalidInput)
		if n.Load() != 1 {
			t.Errorf("an oversize request was sent: %d calls", n.Load())
		}
	})
	t.Run("empty 200, junk error body, revoked without a chain", func(t *testing.T) {
		for name, h := range map[string]http.HandlerFunc{
			"empty":    func(w http.ResponseWriter, _ *http.Request) {},
			"junk 422": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(422); _, _ = w.Write([]byte("<html>")) },
			"no chain": func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(422)
				_, _ = w.Write([]byte(`{"code":"revoked"}`))
			},
			"unknown": func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(422)
				_, _ = w.Write([]byte(`{"code":"x"}`))
			},
			"2xx not 200": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) },
		} {
			c, _ := serve(h)
			_, err := c.Extend(ctx, in)
			if !errors.Is(err, sealerr.ErrSealingUnavailable) {
				t.Errorf("%s: %v", name, err)
			}
		}
	})
	t.Run("errors carry no body", func(t *testing.T) {
		c, _ := serve(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(422)
			_, _ = w.Write([]byte(`{"code":"bad_input","message":"SECRET-PDF-BYTES"}`))
		})
		_, err := c.Extend(ctx, in)
		if err == nil || strings.Contains(err.Error(), "SECRET") {
			t.Fatalf("%v", err)
		}
	})
}

func TestAugment_New_Config(t *testing.T) {
	t.Parallel()
	for name, cfg := range map[string]augment.Config{
		"empty":            {},
		"relative":         {URL: "/v1/extend"},
		"ftp":              {URL: "ftp://x/y"},
		"credentials":      {URL: "https://user:pass@augmenter.internal/"}, //nolint:gosec // a refused test value
		"http no mesh":     {URL: "http://augmenter.svc:8080/v1/extend"},
		"negative timeout": {URL: "https://a/v1/extend", Timeout: -1},
		"negative max":     {URL: "https://a/v1/extend", MaxBytes: -1},
	} {
		if c, err := augment.New(cfg); !errors.Is(err, sealerr.ErrConfig) || c != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, cfg := range map[string]augment.Config{
		"https":      {URL: "https://a/v1/extend"},
		"http mesh":  {URL: "http://a.svc:8080/v1/extend", MeshMTLS: true},
		"loopback":   {URL: "http://127.0.0.1:1/x"},
		"localhost":  {URL: "http://localhost:1/x"},
		"ipv6 local": {URL: "http://[::1]:1/x"},
		"no retries": {URL: "https://a/x", Retries: -1, HTTPClient: &http.Client{}},
	} {
		if _, err := augment.New(cfg, augment.WithLogger(nil)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
