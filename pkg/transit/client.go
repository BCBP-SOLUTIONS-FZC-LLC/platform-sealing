package transit

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-gincommon/v2/pkg/gincommon"

	adapter "github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/adapter/transit"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/seal"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/trust"
)

const (
	defaultTimeout = time.Second
	defaultRetries = 1
)

// Config configures a Client (LLD §5.3).
type Config struct {
	// Addr is OPENBAO_ADDR: https outside local environments. An http address is
	// accepted only for a loopback host (the local dev server).
	Addr string
	// Mount is the transit mount, for example transit-sealing.
	Mount string
	// SealingKeyTemplate names the tenant's sealing key and contains {tenant_id}.
	SealingKeyTemplate string
	// ChainPathTemplate is the KV v2 path of the tenant's chains and contains
	// {tenant_id}.
	ChainPathTemplate string
	// AuthRole is the Kubernetes auth role.
	AuthRole string
	// TokenFile holds a static token for local development; empty means
	// Kubernetes auth. Refused unless Addr is a loopback host.
	TokenFile string
	// Timeout bounds one HTTP attempt; 0 means 1 s.
	Timeout time.Duration
	// Retries are the extra attempts after a network error, a 5xx or a 403; 0
	// means 1, a negative value means none.
	Retries int
	// CAFile is OPENBAO_CA_FILE, OpenBao's server CA (SL-D-8). Required for a
	// non-loopback address.
	CAFile string
	// HTTPClient is optional (proxy settings). When its transport has no TLS
	// configuration it gets the CAFile pool. Redirects are never followed.
	HTTPClient *http.Client
}

// Option configures a Client.
type Option func(*options)

type options struct {
	logger gincommon.Logger
	clock  seal.Clock
	bundle *trust.Bundle
	// noBundle is WithoutSigningBundle: the caller chose to run without one.
	noBundle bool
}

// WithLogger sets the platform-gincommon logger. Nothing secret is logged. A
// nil logger is ignored.
func WithLogger(l gincommon.Logger) Option {
	return func(o *options) {
		if l != nil {
			o.logger = l
		}
	}
}

// WithClock sets the clock used for certificate validity. A nil clock is ignored.
func WithClock(c seal.Clock) Option {
	return func(o *options) {
		if c != nil {
			o.clock = c
		}
	}
}

// WithSigningBundle sets the signing bundle every sealing certificate must
// chain to (§4.4). New requires it unless WithoutSigningBundle is given.
func WithSigningBundle(b *trust.Bundle) Option {
	return func(o *options) { o.bundle = b }
}

// WithoutSigningBundle lets New run with no signing bundle, so a certificate's
// validity and key are checked but not its chain. For local development only:
// it is never inferred from the address (delta #57).
func WithoutSigningBundle() Option {
	return func(o *options) { o.noBundle = true }
}

// Client implements seal.Signer, seal.ChainSource and seal.PublicKeySource. It
// makes no call to OpenBao until it is used. Safe for concurrent use.
type Client struct{ c *adapter.Client }

var (
	_ seal.Signer          = (*Client)(nil)
	_ seal.ChainSource     = (*Client)(nil)
	_ seal.PublicKeySource = (*Client)(nil)
)

// templateChars are the characters a mount or path template may use.
var templateChars = regexp.MustCompile(`^[A-Za-z0-9_./{}-]+$`)

// New validates cfg and returns a Client (LLD §6.2 step 2). Every failure is
// sealerr.ErrConfig, a startup error: an unparsable address, a non-HTTPS
// address or a missing CAFile for a non-loopback host, an unreadable CA file, a
// template without {tenant_id}, a missing mount or auth role, a TokenFile with a
// non-loopback address, a negative Timeout.
//
// Environments: gincommon v2.8.0 exposes no environment name, so "local" means a
// loopback address (delta #39).
func New(cfg Config, opts ...Option) (*Client, error) {
	bad := func(format string, args ...any) (*Client, error) {
		return nil, sealerr.New(sealerr.ErrConfig, "", fmt.Errorf("transit: "+format, args...))
	}
	u, err := url.Parse(cfg.Addr)
	if err != nil || u.Host == "" || u.Hostname() == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.User != nil {
		return bad("OPENBAO_ADDR is not a plain address")
	}
	local := loopback(u.Hostname())
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && local:
	case u.Scheme == "http":
		return bad("OPENBAO_ADDR must be https outside local environments")
	default:
		return bad("OPENBAO_ADDR scheme %q", u.Scheme)
	}
	if !local && cfg.CAFile == "" {
		return bad("OPENBAO_CA_FILE is required outside local environments")
	}
	if cfg.Mount == "" || !templateChars.MatchString(cfg.Mount) || strings.Contains(cfg.Mount, "..") || strings.ContainsAny(cfg.Mount, "{}") {
		return bad("the transit mount is missing or not a plain path")
	}
	for name, t := range map[string]string{"SealingKeyTemplate": cfg.SealingKeyTemplate, "ChainPathTemplate": cfg.ChainPathTemplate} {
		if !strings.Contains(t, "{tenant_id}") || !templateChars.MatchString(t) || strings.Contains(t, "..") || strings.HasPrefix(t, "/") {
			return bad("%s must contain {tenant_id} and be a plain path", name)
		}
	}
	if strings.Contains(cfg.SealingKeyTemplate, "/") {
		return bad("SealingKeyTemplate names one key and holds no slash")
	}
	switch {
	case cfg.TokenFile != "" && !local:
		return bad("TokenFile is for local development only")
	case cfg.TokenFile == "" && cfg.AuthRole == "":
		return bad("an auth role is required without a token file")
	case cfg.Timeout < 0:
		return bad("negative Timeout")
	}
	hc, err := httpClient(cfg)
	if err != nil {
		return nil, err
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
		Addr: strings.TrimSuffix(cfg.Addr, "/"), Mount: cfg.Mount, SealingKeyTemplate: cfg.SealingKeyTemplate,
		ChainPathTemplate: cfg.ChainPathTemplate, AuthRole: cfg.AuthRole, TokenFile: cfg.TokenFile,
		Timeout: cfg.Timeout, Retries: cfg.Retries, HTTP: hc, Now: clock.Now, Bundle: o.bundle, Logger: o.logger,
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
	if o.bundle != nil && o.bundle.Roots == nil {
		return bad("the signing bundle has no roots")
	}
	if o.bundle == nil && !o.noBundle {
		return bad("a signing bundle is required (WithoutSigningBundle is for local development only)")
	}
	return &Client{c: adapter.New(ac)}, nil
}

type systemClock struct{}

// Now returns the system time.
func (systemClock) Now() time.Time { return time.Now() }

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// httpClient builds the client that talks to OpenBao: TLS 1.2 or later, the
// CAFile pool as the only roots when one is given and the caller's transport has
// no TLS settings of its own.
func httpClient(cfg Config) (*http.Client, error) {
	var pool *x509.CertPool
	if cfg.CAFile != "" {
		raw, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, sealerr.New(sealerr.ErrConfig, "", errors.New("transit: OPENBAO_CA_FILE cannot be read"))
		}
		pool = x509.NewCertPool()
		if !pool.AppendCertsFromPEM(raw) {
			return nil, sealerr.New(sealerr.ErrConfig, "", errors.New("transit: OPENBAO_CA_FILE holds no certificate"))
		}
	}
	tlsConf := func() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool} }
	base := func() *http.Transport {
		t, _ := http.DefaultTransport.(*http.Transport)
		if t == nil {
			return &http.Transport{}
		}
		return t.Clone()
	}
	if cfg.HTTPClient == nil {
		t := base()
		t.TLSClientConfig = tlsConf()
		return &http.Client{Transport: t}, nil
	}
	hc := *cfg.HTTPClient
	switch t := hc.Transport.(type) {
	case nil:
		nt := base()
		nt.TLSClientConfig = tlsConf()
		hc.Transport = nt
	case *http.Transport:
		if t.TLSClientConfig == nil && pool != nil {
			nt := t.Clone()
			nt.TLSClientConfig = tlsConf()
			hc.Transport = nt
		}
	}
	return &hc, nil
}

// Sign signs the 32-byte SHA-256 digest with the tenant's sealing key version
// (seal.CurrentVersion for the current one) and returns the ASN.1 signature and
// the version that signed (LLD §7.1). Errors: ErrInvalidInput for a digest of
// another length; ErrSealingUnavailable for any OpenBao failure or a refused
// answer.
func (c *Client) Sign(ctx context.Context, tenant uuid.UUID, keyVersion int, digest []byte) ([]byte, int, error) {
	return c.c.Sign(ctx, tenant, keyVersion, digest)
}

// LatestVersion reads the current version of the tenant's sealing key.
func (c *Client) LatestVersion(ctx context.Context, tenant uuid.UUID) (int, error) {
	return c.c.LatestVersion(ctx, tenant)
}

// SealableVersion returns the highest version, at most latest_version, with a
// valid chain (§7.2). No qualifying version is ErrSealingUnavailable.
func (c *Client) SealableVersion(ctx context.Context, tenant uuid.UUID) (int, error) {
	return c.c.SealableVersion(ctx, tenant)
}

// PublicKey reads a key version's public key. A key that is not ECDSA P-256 is
// ErrSealingUnavailable (SL-D-5).
func (c *Client) PublicKey(ctx context.Context, tenant uuid.UUID, keyVersion int) (crypto.PublicKey, error) {
	return c.c.PublicKey(ctx, tenant, keyVersion)
}

// Chain returns the sealing certificate chain of a key version, leaf first. See
// the adapter for the checks it makes (§7.2).
func (c *Client) Chain(ctx context.Context, tenant uuid.UUID, keyVersion int) ([]*x509.Certificate, error) {
	return c.c.Chain(ctx, tenant, keyVersion)
}

// CryptoSigner returns a crypto.Signer bound to one tenant key version, for
// provisioning tools that build a CSR (§10.5). Its Public returns the version's
// public key and its Sign calls transit with that version, for SHA-256 digests
// only. The signer holds no private key and keeps ctx for its calls.
func (c *Client) CryptoSigner(ctx context.Context, tenant uuid.UUID, keyVersion int) (crypto.Signer, error) {
	if keyVersion < 1 {
		return nil, sealerr.New(sealerr.ErrInvalidInput, sealerr.ReasonInvalidInput, errors.New("transit: CryptoSigner needs a key version of at least 1"))
	}
	pub, err := c.c.PublicKey(ctx, tenant, keyVersion)
	if err != nil {
		return nil, err
	}
	return adapter.NewKeySigner(ctx, pub, func(ctx context.Context, digest []byte) ([]byte, error) {
		sig, _, err := c.c.Sign(ctx, tenant, keyVersion, digest)
		return sig, err
	}), nil
}
