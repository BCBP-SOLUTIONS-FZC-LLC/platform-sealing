// Package augment is the default pades.Augmenter client.
//
// Specified in LLD §5.6a, §7.5.4. It never logs request or response bodies.
package augment

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-gincommon/v2/pkg/gincommon"

	adapter "github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/adapter/augment"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
)

const (
	defaultTimeout = 3 * time.Second
	defaultRetries = 1
	// defaultMaxBytes is the default WithMaxPDFSize (64 MiB) plus 1 MiB.
	defaultMaxBytes = 65 << 20
)

// Config configures a Client (LLD §5.6a).
type Config struct {
	// URL is AUGMENTER_URL: http:// to the in-mesh service when MeshMTLS, else
	// https://. An http URL to a loopback host is allowed without MeshMTLS (local
	// environments and tests).
	URL string
	// MeshMTLS is AUGMENTER_MESH_MTLS: an Istio sidecar provides mTLS.
	MeshMTLS bool
	// Timeout bounds one call; 0 means 3 s.
	Timeout time.Duration
	// Retries are the extra attempts after a network error or 5xx; 0 means 1,
	// a negative value means none. A 4xx is never retried.
	Retries int
	// MaxBytes limits the request and the response; 0 means 65 MiB
	// (WithMaxPDFSize's default plus 1 MiB).
	MaxBytes int64
	// HTTPClient is used as is, apart from redirects, which are never followed.
	// Nil means a client with no extra settings.
	HTTPClient *http.Client
}

// Option configures a Client.
type Option func(*options)

type options struct{ logger gincommon.Logger }

// WithLogger sets the platform-gincommon logger. A nil logger is ignored.
func WithLogger(l gincommon.Logger) Option {
	return func(o *options) {
		if l != nil {
			o.logger = l
		}
	}
}

// Client implements pades.Augmenter. Safe for concurrent use.
type Client struct {
	c      *adapter.Client
	logger gincommon.Logger
}

// New validates cfg and returns a Client. It returns sealerr.ErrConfig for an
// unparsable URL, a scheme other than http and https, an http URL to a
// non-loopback host without MeshMTLS, and a negative Timeout or MaxBytes.
func New(cfg Config, opts ...Option) (*Client, error) {
	bad := func(err error) (*Client, error) { return nil, sealerr.New(sealerr.ErrConfig, "", err) }
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Host == "" || u.Hostname() == "" || u.User != nil {
		return bad(errors.New("augment: AUGMENTER_URL is not an absolute URL without credentials"))
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !cfg.MeshMTLS && !loopback(u.Hostname()) {
			return bad(errors.New("augment: an http URL needs MeshMTLS outside local environments"))
		}
	default:
		return bad(fmt.Errorf("augment: URL scheme %q", u.Scheme))
	}
	if cfg.Timeout < 0 || cfg.MaxBytes < 0 {
		return bad(errors.New("augment: negative Timeout or MaxBytes"))
	}
	ac := &adapter.Client{URL: cfg.URL, HTTP: cfg.HTTPClient, Timeout: cfg.Timeout, Retries: cfg.Retries, MaxBytes: cfg.MaxBytes}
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
	if ac.MaxBytes == 0 {
		ac.MaxBytes = defaultMaxBytes
	}
	var o options
	for _, f := range opts {
		f(&o)
	}
	return &Client{c: ac, logger: o.logger}, nil
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// MaxRequestBytes is the largest PDF the client sends (Config.MaxBytes): the
// augmenter's own limit. SealPDF reads it to refuse an input that cannot be
// extended before it is signed and timestamped.
func (c *Client) MaxRequestBytes() int64 { return c.c.MaxBytes }

// Extend posts the B-T PDF to the augmenter and returns its output, which the
// caller must check (LLD §7.5.4) before using. Errors are *sealerr.Error.
func (c *Client) Extend(ctx context.Context, pdf []byte) ([]byte, error) {
	return c.c.Extend(ctx, pdf)
}
