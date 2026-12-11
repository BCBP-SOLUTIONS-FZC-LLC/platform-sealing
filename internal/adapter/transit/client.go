// Package transit is the OpenBao client of the library: Kubernetes-auth login,
// transit sign and key reads (LLD §7.1) and KV v2 chain reads (§7.2).
//
// It is extracted from the Tender Service's transit adapter (Appendix A): the
// sealing calls and the login only. The erasure-key calls (encrypt, decrypt,
// datakey) stay in Tender (§2.4). It speaks the small HTTP surface directly, so
// any Vault-API-compatible server works; there is no OpenBao SDK (§3.1).
//
// Nothing here is logged except call counts and HTTP statuses: never a token,
// a signature or a response body (§10.3).
package transit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-gincommon/v2/pkg/gincommon"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/adapter/metrics"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/trust"
)

// ServiceAccountTokenPath is where Kubernetes mounts the pod's token (§6.3).
const ServiceAccountTokenPath = "/var/run/secrets/kubernetes.io/serviceaccount/token" //nolint:gosec // G101: a file path, not a credential

// maxResponse bounds any OpenBao response read.
const maxResponse = 1 << 20

// Config is an already validated and defaulted configuration; pkg/transit
// builds it.
type Config struct {
	Addr               string // https://host:port, no trailing slash
	Mount              string
	SealingKeyTemplate string
	ChainPathTemplate  string
	AuthRole           string
	TokenFile          string
	Timeout            time.Duration // one HTTP attempt
	Retries            int           // extra attempts; a 403 re-login counts here
	HTTP               *http.Client  // transport and TLS settings; redirects are never followed
	Now                func() time.Time
	// Bundle is the signing bundle that a sealing certificate must chain to.
	// Nil only in local environments (§4.4).
	Bundle *trust.Bundle
	Logger gincommon.Logger
	// MaxChains bounds the chain cache; 0 means 4096.
	MaxChains int
	// ServiceAccountPath overrides ServiceAccountTokenPath (tests).
	ServiceAccountPath string
}

// Client talks to OpenBao. Safe for concurrent use.
type Client struct {
	cfg Config
	hc  http.Client

	sf singleflight.Group

	mu      sync.Mutex
	token   string
	renewAt time.Time
	chains  map[string]*chainEntry
}

// New returns a Client for a validated cfg.
func New(cfg Config) *Client {
	hc := *cfg.HTTP
	// A redirect would carry the X-Vault-Token header to wherever it points.
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if cfg.ServiceAccountPath == "" {
		cfg.ServiceAccountPath = ServiceAccountTokenPath
	}
	return &Client{cfg: cfg, hc: hc, chains: map[string]*chainEntry{}}
}

func (c *Client) now() time.Time { return c.cfg.Now() }

// statusError carries an HTTP status in an error chain. It never holds a body.
type statusError struct{ Status int }

func (e *statusError) Error() string { return fmt.Sprintf("OpenBao answered HTTP %d", e.Status) }

func unavailable(reason string, cause error) error {
	return sealerr.New(sealerr.ErrSealingUnavailable, reason, cause)
}

func keyService(cause error) error { return unavailable(sealerr.ReasonKeyService, cause) }

// ctxErr maps a finished context to the reason a caller can act on.
func ctxErr(cerr error) error {
	reason := sealerr.ReasonCanceled
	if errors.Is(cerr, context.DeadlineExceeded) {
		reason = sealerr.ReasonTimeout
	}
	return unavailable(reason, cerr)
}

func (c *Client) keyName(tenant string) string {
	return strings.ReplaceAll(c.cfg.SealingKeyTemplate, "{tenant_id}", tenant)
}

// call sends one request with the current token and decodes a 2xx JSON body
// into out. It makes at most 1+Retries attempts; a network error, a 5xx and a
// 403 (after dropping the token, so the next attempt logs in again) are retried.
// Any other status is final. Errors are *sealerr.Error.
func (c *Client) call(ctx context.Context, op, method, path string, body, out any) (err error) {
	ctx, done := metrics.Dependency(ctx, "openbao", op)
	defer func() { done(err) }()

	var payload []byte
	if body != nil {
		if payload, err = json.Marshal(body); err != nil {
			return keyService(fmt.Errorf("transit: encoding the request: %w", err))
		}
	}
	var last error
	for attempt := 0; attempt <= c.cfg.Retries; attempt++ {
		if cerr := ctx.Err(); cerr != nil {
			return ctxErr(cerr)
		}
		token, retry, err := c.currentToken(ctx)
		if err == nil {
			retry, err = c.once(ctx, method, path, token, payload, out)
		}
		if err == nil {
			return nil
		}
		last = err
		if cerr := ctx.Err(); cerr != nil {
			return ctxErr(cerr)
		}
		if !retry {
			break
		}
		if c.cfg.Logger != nil && attempt < c.cfg.Retries {
			c.cfg.Logger.Warn("transit: retrying an OpenBao call", map[string]interface{}{"operation": op, "attempt": attempt + 1})
		}
	}
	return last
}

// once makes one HTTP attempt. retry reports whether another attempt may help.
func (c *Client) once(ctx context.Context, method, path, token string, payload []byte, out any) (retry bool, err error) {
	cctx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()
	var rd io.Reader
	if payload != nil {
		rd = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(cctx, method, c.cfg.Addr+path, rd)
	if err != nil {
		return false, keyService(fmt.Errorf("transit: building the request: %w", err))
	}
	req.Header.Set("X-Vault-Token", token)
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		// The text of a *url.Error holds the URL (configuration, never a secret).
		return true, keyService(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, rerr := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	switch {
	case resp.StatusCode == http.StatusForbidden:
		c.dropToken(token)
		return true, keyService(&statusError{Status: resp.StatusCode})
	case resp.StatusCode >= 500, resp.StatusCode == http.StatusTooManyRequests:
		return true, keyService(&statusError{Status: resp.StatusCode})
	case resp.StatusCode < 200 || resp.StatusCode > 299:
		return false, keyService(&statusError{Status: resp.StatusCode})
	case rerr != nil:
		return true, keyService(fmt.Errorf("transit: reading the response: %w", rerr))
	case len(raw) > maxResponse:
		return false, keyService(errors.New("transit: response is over the size limit"))
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return false, keyService(errors.New("transit: the response is not the expected JSON"))
		}
	}
	return false, nil
}

// currentToken returns the cached token, or logs in. retry reports whether a
// failed login may succeed on another attempt.
func (c *Client) currentToken(ctx context.Context) (token string, retry bool, err error) {
	c.mu.Lock()
	if c.token != "" && c.now().Before(c.renewAt) {
		token = c.token
		c.mu.Unlock()
		return token, false, nil
	}
	c.mu.Unlock()

	type result struct {
		token string
		retry bool
	}
	// One login serves every waiting caller. It runs on a context that one
	// caller's cancellation cannot end; each waiter still obeys its own.
	ch := c.sf.DoChan("login", func() (any, error) {
		lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.cfg.Timeout)
		defer cancel()
		tok, lease, retry, err := c.login(lctx)
		if err != nil {
			return result{retry: retry}, err
		}
		if lease <= 0 {
			lease = time.Minute
		}
		c.mu.Lock()
		c.token, c.renewAt = tok, c.now().Add(lease*2/3)
		c.mu.Unlock()
		return result{token: tok}, nil
	})
	select {
	case <-ctx.Done():
		return "", false, ctxErr(ctx.Err())
	case r := <-ch:
		res, _ := r.Val.(result)
		if r.Err != nil {
			return "", res.retry, r.Err
		}
		return res.token, false, nil
	}
}

func (c *Client) dropToken(token string) {
	c.mu.Lock()
	if c.token == token {
		c.token = ""
	}
	c.mu.Unlock()
}

// login obtains a token: from TokenFile in local development, otherwise by the
// Kubernetes auth method with the pod's service-account token (§6.3).
func (c *Client) login(ctx context.Context) (token string, lease time.Duration, retry bool, err error) {
	ctx, done := metrics.Dependency(ctx, "openbao", "login")
	defer func() { done(err) }()
	if c.cfg.TokenFile != "" {
		raw, err := os.ReadFile(c.cfg.TokenFile)
		if err != nil {
			return "", 0, false, keyService(errors.New("transit: cannot read the token file"))
		}
		tok := strings.TrimSpace(string(raw))
		if tok == "" {
			return "", 0, false, keyService(errors.New("transit: the token file is empty"))
		}
		return tok, time.Minute, false, nil
	}
	jwt, err := os.ReadFile(c.cfg.ServiceAccountPath)
	if err != nil {
		return "", 0, false, keyService(errors.New("transit: cannot read the service account token"))
	}
	payload, err := json.Marshal(map[string]string{"role": c.cfg.AuthRole, "jwt": strings.TrimSpace(string(jwt))})
	if err != nil {
		return "", 0, false, keyService(err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.Addr+"/v1/auth/kubernetes/login", bytes.NewReader(payload))
	if err != nil {
		return "", 0, false, keyService(errors.New("transit: building the login request"))
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return "", 0, true, keyService(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, rerr := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	switch {
	case resp.StatusCode >= 500, resp.StatusCode == http.StatusTooManyRequests:
		return "", 0, true, keyService(&statusError{Status: resp.StatusCode})
	case resp.StatusCode != http.StatusOK:
		return "", 0, false, keyService(fmt.Errorf("transit login: %w", &statusError{Status: resp.StatusCode}))
	case rerr != nil || len(raw) > maxResponse:
		return "", 0, true, keyService(errors.New("transit: reading the login response"))
	}
	var body struct {
		Auth struct {
			ClientToken   string `json:"client_token"`
			LeaseDuration int    `json:"lease_duration"`
		} `json:"auth"`
	}
	if err := json.Unmarshal(raw, &body); err != nil || body.Auth.ClientToken == "" {
		return "", 0, false, keyService(errors.New("transit: the login answered no token"))
	}
	return body.Auth.ClientToken, time.Duration(body.Auth.LeaseDuration) * time.Second, false, nil
}

// flight runs fn once for concurrent callers of the same key; each waiter
// obeys its own context, and fn runs on one that no waiter can cancel.
func flight[T any](ctx context.Context, c *Client, key string, timeout time.Duration, fn func(context.Context) (T, error)) (T, error) {
	var zero T
	ch := c.sf.DoChan(key, func() (any, error) {
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
		defer cancel()
		return fn(fctx)
	})
	select {
	case <-ctx.Done():
		return zero, ctxErr(ctx.Err())
	case r := <-ch:
		if r.Err != nil {
			return zero, r.Err
		}
		v, _ := r.Val.(T)
		return v, nil
	}
}
