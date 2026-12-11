package transit

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/adapter/metrics"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/core/verify"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
)

// chainEntry is a chain that was read, parsed and found to certify the transit
// key of its version.
type chainEntry struct {
	chain    []*x509.Certificate
	lastUsed time.Time
}

// defaultMaxChains bounds the chain cache. A tenant that is no longer sealing would
// otherwise stay cached until the process ends; past the bound, entries with an
// expired leaf go first, then the least recently used.
const defaultMaxChains = 4096

// evictLocked makes room for one entry. c.mu is held.
func (c *Client) evictLocked() {
	limit := c.cfg.MaxChains
	if limit <= 0 {
		limit = defaultMaxChains
	}
	if len(c.chains) < limit {
		return
	}
	now := c.now()
	var oldest string
	for k, e := range c.chains {
		if now.After(e.chain[0].NotAfter) {
			delete(c.chains, k)
		} else if oldest == "" || e.lastUsed.Before(c.chains[oldest].lastUsed) {
			oldest = k
		}
	}
	if len(c.chains) >= limit && oldest != "" {
		delete(c.chains, oldest)
	}
}

func noChain(cause error) error { return unavailable(sealerr.ReasonNoChain, cause) }

// Chain returns the sealing certificate chain of a key version, leaf first
// (LLD §7.2). A chain is read once and kept; every use re-checks the leaf's
// validity and the signing chain at the clock's time, and an entry whose leaf
// has expired is dropped and read again, so a re-issued certificate is picked up
// (§6.1). Errors are *sealerr.Error with reason no_chain, cert_expired or
// cert_untrusted for a chain that is unusable, key_service for an outage.
func (c *Client) Chain(ctx context.Context, tenant uuid.UUID, keyVersion int) ([]*x509.Certificate, error) {
	return c.chain(ctx, tenant, keyVersion, nil)
}

func (c *Client) chain(ctx context.Context, tenant uuid.UUID, version int, info *keysInfo) ([]*x509.Certificate, error) {
	cacheKey := tenant.String() + "/" + strconv.Itoa(version)
	c.mu.Lock()
	e := c.chains[cacheKey]
	if e != nil {
		e.lastUsed = c.now()
	}
	c.mu.Unlock()
	if e != nil {
		if err := c.usable(e.chain); err == nil {
			return e.chain, nil
		}
		c.mu.Lock()
		delete(c.chains, cacheKey)
		n := len(c.chains)
		c.mu.Unlock()
		metrics.SetChainCacheEntries(n)
	}

	// Concurrent readers of one version share one read.
	span := c.cfg.Timeout * time.Duration(3*(c.cfg.Retries+1))
	chain, err := flight(ctx, c, "chain/"+cacheKey, span, func(fctx context.Context) ([]*x509.Certificate, error) {
		return c.fetchChain(fctx, tenant, version, info)
	})
	if err != nil {
		return nil, err
	}
	if err := c.usable(chain); err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.evictLocked()
	c.chains[cacheKey] = &chainEntry{chain: chain, lastUsed: c.now()}
	n := len(c.chains)
	c.mu.Unlock()
	metrics.SetChainCacheEntries(n)
	return chain, nil
}

// fetchChain reads the KV value, parses the PEM blocks and checks that the leaf
// certifies the transit key of the same version. There is no partial chain.
func (c *Client) fetchChain(ctx context.Context, tenant uuid.UUID, version int, info *keysInfo) ([]*x509.Certificate, error) {
	var resp struct {
		Data struct {
			Data map[string]string `json:"data"`
		} `json:"data"`
	}
	path := "/v1/" + strings.ReplaceAll(c.cfg.ChainPathTemplate, "{tenant_id}", tenant.String())
	if err := c.call(ctx, "chain", http.MethodGet, path, nil, &resp); err != nil {
		var se *statusError
		if errors.As(err, &se) && se.Status == http.StatusNotFound {
			return nil, noChain(fmt.Errorf("transit: no chain is stored for the tenant: %w", se))
		}
		return nil, err
	}
	rest := []byte(resp.Data.Data[strconv.Itoa(version)])
	var chain []*x509.Certificate
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, noChain(fmt.Errorf("transit: a certificate of version %d does not parse: %w", version, err))
		}
		chain = append(chain, cert)
	}
	if len(chain) == 0 || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, noChain(fmt.Errorf("transit: no usable sealing certificate chain for key version %d", version))
	}

	if info == nil {
		var err error
		if info, err = c.readKeys(ctx, tenant); err != nil {
			return nil, err
		}
	}
	if _, ok := info.pub[version]; !ok {
		return nil, noChain(fmt.Errorf("transit holds no key version %d", version))
	}
	pub, err := info.public(version)
	if err != nil {
		return nil, err
	}
	if !pub.Equal(chain[0].PublicKey) {
		return nil, noChain(fmt.Errorf("transit: the leaf certificate of version %d does not certify the transit key", version))
	}
	return chain, nil
}

// usable checks the leaf at the clock's time: inside its validity (cert_expired)
// and, when a signing bundle is configured, chaining through the KV chain and
// the bundle's intermediates to a bundle root (cert_untrusted) (§7.2).
func (c *Client) usable(chain []*x509.Certificate) error {
	now := c.now()
	leaf := chain[0]
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return unavailable(sealerr.ReasonCertExpired, errors.New("transit: the sealing certificate is outside its validity"))
	}
	if err := verify.CheckSealingLeaf(leaf); err != nil {
		return unavailable(sealerr.ReasonCertUntrusted, fmt.Errorf("transit: %w", err))
	}
	if c.cfg.Bundle == nil {
		return nil
	}
	inter := x509.NewCertPool()
	if c.cfg.Bundle.Intermediates != nil {
		inter = c.cfg.Bundle.Intermediates.Clone()
	}
	for _, x := range chain[1:] {
		inter.AddCert(x)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots: c.cfg.Bundle.Roots, Intermediates: inter, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return unavailable(sealerr.ReasonCertUntrusted, fmt.Errorf("transit: the sealing certificate does not chain to the signing bundle: %w", err))
	}
	return nil
}

// SealableVersion returns the highest version, at most latest_version, whose
// chain is present and valid (§7.2). Transit rotate makes a new version current
// before Platform has written its certificate; this walks down to the last
// version a certificate exists for, so there is no window of failures on
// rotation. An outage stops the walk: only an unusable chain is skipped. When
// no version qualifies the error is that of the highest one.
func (c *Client) SealableVersion(ctx context.Context, tenant uuid.UUID) (int, error) {
	info, err := c.readKeys(ctx, tenant)
	if err != nil {
		return 0, err
	}
	var first error
	for v := info.latest; v >= 1; v-- {
		_, err := c.chain(ctx, tenant, v, info)
		if err == nil {
			return v, nil
		}
		switch sealerr.ReasonOf(err) {
		case sealerr.ReasonNoChain, sealerr.ReasonCertExpired, sealerr.ReasonCertUntrusted:
			if first == nil {
				first = err
			}
		default:
			return 0, err
		}
	}
	return 0, first
}
