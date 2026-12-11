package tsa

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-gincommon/v2/pkg/gincommon"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/adapter/metrics"
	adapter "github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/adapter/tsa"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/core/verify"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/seal"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/trust"
)

const (
	defaultTimeout = 2 * time.Second
	defaultRetries = 1
	defaultSkew    = 5 * time.Minute
)

// Config configures a Client (LLD §5.6).
type Config struct {
	// URL is TSA_URL: http:// to the in-mesh TSA when MeshMTLS (SL-D-8), else
	// https://. An http URL to a loopback host is allowed without MeshMTLS
	// (local environments and tests).
	URL string
	// MeshMTLS is TSA_MESH_MTLS: an Istio sidecar provides mTLS.
	MeshMTLS bool
	// Bundle is the timestamp bundle (§4.4): required.
	Bundle *trust.Bundle
	// PolicyOID is the Platform TSA policy, in dotted form: required, requested
	// and checked on every token (§7.3 rule 4).
	PolicyOID string
	// Timeout bounds one HTTP attempt; 0 means 2 s.
	Timeout time.Duration
	// Retries are the extra attempts after a network error or a 5xx; 0 means 1,
	// a negative value means none. A 4xx is never retried.
	Retries int
	// MaxClockSkew bounds genTime against the local clock at request time; 0
	// means 5 min.
	MaxClockSkew time.Duration
	// HTTPClient is used as is, apart from redirects, which are never followed.
	// Nil means a client with no extra settings.
	HTTPClient *http.Client
}

// Option configures a Client.
type Option func(*options)

type options struct {
	clock  seal.Clock
	logger gincommon.Logger
}

// WithClock sets the clock used for the genTime skew check. A nil clock is
// ignored.
func WithClock(c seal.Clock) Option {
	return func(o *options) {
		if c != nil {
			o.clock = c
		}
	}
}

// WithLogger sets the platform-gincommon logger. A nil logger is ignored. The
// client logs nothing about a request or a token.
func WithLogger(l gincommon.Logger) Option {
	return func(o *options) {
		if l != nil {
			o.logger = l
		}
	}
}

// Client implements seal.Stamper. Safe for concurrent use.
type Client struct {
	c      *adapter.Client
	logger gincommon.Logger
}

var _ seal.Stamper = (*Client)(nil)

type systemClock struct{}

// Now returns the system time.
func (systemClock) Now() time.Time { return time.Now() }

// New validates cfg and returns a Client (LLD §6.2 step 3). Every failure is
// sealerr.ErrConfig, a startup error: an unparsable URL, a scheme other than
// http and https, an http URL to a non-loopback host without MeshMTLS, a nil
// bundle or one without roots, a missing or unparsable policy OID, a negative
// Timeout or MaxClockSkew.
func New(cfg Config, opts ...Option) (*Client, error) {
	bad := func(format string, args ...any) (*Client, error) {
		return nil, sealerr.New(sealerr.ErrConfig, "", fmt.Errorf("tsa: "+format, args...))
	}
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Host == "" || u.Hostname() == "" || u.User != nil {
		return bad("TSA_URL is not an absolute URL without credentials")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !cfg.MeshMTLS && !loopback(u.Hostname()) {
			return bad("an http URL needs MeshMTLS outside local environments")
		}
	default:
		return bad("URL scheme %q", u.Scheme)
	}
	if cfg.Bundle == nil || cfg.Bundle.Roots == nil {
		return bad("the timestamp bundle is missing or has no roots")
	}
	if cfg.Timeout < 0 || cfg.MaxClockSkew < 0 {
		return bad("negative Timeout or MaxClockSkew")
	}
	if cfg.PolicyOID == "" {
		return bad("the policy OID is required")
	}
	oid, err := verify.ParseOID(cfg.PolicyOID)
	if err != nil {
		return bad("the policy OID: %v", err)
	}
	tt, err := verify.NewTokenTrust(cfg.Bundle.Roots, cfg.Bundle.Intermediates, []string{cfg.PolicyOID})
	if err != nil {
		return bad("%v", err)
	}

	var o options
	for _, f := range opts {
		f(&o)
	}
	clock := o.clock
	if clock == nil {
		clock = systemClock{}
	}
	ac := adapter.Config{
		URL: cfg.URL, Timeout: cfg.Timeout, Retries: cfg.Retries, HTTP: cfg.HTTPClient, Trust: tt, Policy: oid,
		MaxSkew: cfg.MaxClockSkew, Now: clock.Now,
	}
	if ac.HTTP == nil {
		ac.HTTP = &http.Client{}
	}
	if ac.Timeout == 0 {
		ac.Timeout = defaultTimeout
	}
	switch {
	case ac.Retries == 0:
		ac.Retries = defaultRetries
	case ac.Retries < 0:
		ac.Retries = 0
	}
	if ac.MaxSkew == 0 {
		ac.MaxSkew = defaultSkew
	}
	return &Client{c: adapter.New(ac), logger: o.logger}, nil
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Stamp obtains a timestamp token over SHA-256(signature) and returns it with
// its genTime (LLD §8.3). Errors are *sealerr.Error of kind
// ErrTimestampUnavailable, with ErrInvalidInput for an empty signature; no reply
// is returned unless every check of §7.3 passed.
func (c *Client) Stamp(ctx context.Context, signature []byte) (token []byte, at time.Time, err error) {
	ctx, call := metrics.Start(ctx, "stamp")
	defer func() { call.End(err) }()
	if len(signature) == 0 {
		return nil, time.Time{}, sealerr.New(sealerr.ErrInvalidInput, sealerr.ReasonInvalidInput, errors.New("tsa: nothing to timestamp"))
	}
	tok, err := c.c.Stamp(ctx, signature)
	if err != nil {
		return nil, time.Time{}, err
	}
	return tok.Raw, tok.Time, nil
}

// Anchor obtains a token whose message imprint is the 32-byte digest itself
// (a tenant checkpoint, §4.5). Any other length is ErrInvalidInput.
func (c *Client) Anchor(ctx context.Context, digest []byte) (a seal.Anchor, err error) {
	ctx, call := metrics.Start(ctx, "anchor")
	defer func() { call.End(err) }()
	tok, err := c.c.Anchor(ctx, digest)
	if err != nil {
		return seal.Anchor{}, err
	}
	return seal.Anchor{Token: tok.Raw, Serial: tok.Serial.String(), At: tok.Time.UTC(), TSAProfile: seal.TSAPlatform}, nil
}
