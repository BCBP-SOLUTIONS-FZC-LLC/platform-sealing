// Package tsa is the RFC 3161 client of the library (LLD §7.3, §8.3).
//
// It is extracted from the Tender Service's timestamp client (Appendix A): the
// same request, the same imprint and nonce checks and the same Anchor method,
// with the Tender peer client replaced by an injected *http.Client and the
// token checks of §7.3 rules 3 and 4 added through internal/core/verify.
//
// It logs nothing about a request or a token.
package tsa

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"time"

	"github.com/digitorus/timestamp"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/adapter/metrics"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/core/verify"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
)

// maxReply bounds a timestamp reply read.
const maxReply = 1 << 20

// Config is an already validated and defaulted configuration; pkg/tsa builds it.
type Config struct {
	URL     string
	Timeout time.Duration // one HTTP attempt
	Retries int           // extra attempts after a network error or a 5xx
	HTTP    *http.Client  // redirects are never followed
	Trust   verify.TokenTrust
	// Policy is the policy OID requested and required in every token. Trust
	// holds the same OID as its only accepted one.
	Policy  asn1.ObjectIdentifier
	MaxSkew time.Duration
	Now     func() time.Time
}

// Token is a validated reply.
type Token struct {
	Raw    []byte // DER RFC 3161 token
	Time   time.Time
	Serial *big.Int
}

// Client requests and validates timestamps. Safe for concurrent use.
type Client struct {
	cfg Config
	hc  http.Client
}

// New returns a Client for a validated cfg.
func New(cfg Config) *Client {
	hc := *cfg.HTTP
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{cfg: cfg, hc: hc}
}

func unavailable(reason string, cause error) error {
	return sealerr.New(sealerr.ErrTimestampUnavailable, reason, cause)
}

func ctxErr(cerr error) error {
	reason := sealerr.ReasonCanceled
	if errors.Is(cerr, context.DeadlineExceeded) {
		reason = sealerr.ReasonTimeout
	}
	return unavailable(reason, cerr)
}

// Stamp obtains a token over SHA-256(signature) (LLD §8.3).
func (c *Client) Stamp(ctx context.Context, signature []byte) (Token, error) {
	sum := sha256.Sum256(signature)
	return c.stamp(ctx, "stamp", sum[:])
}

// Anchor obtains a token whose message imprint is digest itself. A digest of
// any length other than 32 is ErrInvalidInput.
func (c *Client) Anchor(ctx context.Context, digest []byte) (Token, error) {
	if len(digest) != sha256.Size {
		return Token{}, sealerr.New(sealerr.ErrInvalidInput, sealerr.ReasonInvalidInput,
			fmt.Errorf("tsa: an anchor digest is a 32-byte SHA-256 value, got %d bytes", len(digest)))
	}
	return c.stamp(ctx, "anchor", digest)
}

func (c *Client) stamp(ctx context.Context, op string, imprint []byte) (tok Token, err error) {
	ctx, done := metrics.Dependency(ctx, "tsa", op)
	defer func() { done(err) }()

	nonce, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	if err != nil {
		return Token{}, unavailable(sealerr.ReasonTimestampUnreachable, errors.New("tsa: no random nonce"))
	}
	query, err := (&timestamp.Request{
		HashAlgorithm: crypto.SHA256, HashedMessage: imprint, Certificates: true, Nonce: nonce, TSAPolicyOID: c.cfg.Policy,
	}).Marshal()
	if err != nil {
		return Token{}, unavailable(sealerr.ReasonTimestampRefused, fmt.Errorf("tsa: building the request: %w", err))
	}

	reply, err := c.exchange(ctx, query)
	if err != nil {
		return Token{}, err
	}
	return c.validate(reply, imprint, nonce)
}

// exchange posts the query with at most 1+Retries attempts, retrying a network
// error and a 5xx only. A 4xx, and any reply that arrives, is never retried:
// retrying cannot help, and a mismatch could be tampering (§8.3).
func (c *Client) exchange(ctx context.Context, query []byte) ([]byte, error) {
	var last error
	for attempt := 0; attempt <= c.cfg.Retries; attempt++ {
		if cerr := ctx.Err(); cerr != nil {
			return nil, ctxErr(cerr)
		}
		reply, retry, err := c.once(ctx, query)
		if err == nil {
			return reply, nil
		}
		last = err
		if cerr := ctx.Err(); cerr != nil {
			return nil, ctxErr(cerr)
		}
		if !retry {
			break
		}
	}
	return nil, last
}

func (c *Client) once(ctx context.Context, query []byte) (reply []byte, retry bool, err error) {
	cctx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodPost, c.cfg.URL, bytes.NewReader(query))
	if err != nil {
		return nil, false, unavailable(sealerr.ReasonTimestampUnreachable, fmt.Errorf("tsa: building the request: %w", err))
	}
	req.Header.Set("Content-Type", "application/timestamp-query")
	req.Header.Set("Accept", "application/timestamp-reply")
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, true, unavailable(sealerr.ReasonTimestampUnreachable, err)
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode >= 500, resp.StatusCode == http.StatusTooManyRequests:
		return nil, true, unavailable(sealerr.ReasonTimestampUnreachable, fmt.Errorf("tsa: HTTP %d", resp.StatusCode))
	case resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated: // Sigstore's server answers 201
		return nil, false, unavailable(sealerr.ReasonTimestampRefused, fmt.Errorf("tsa: HTTP %d", resp.StatusCode))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
	switch {
	case err != nil:
		return nil, true, unavailable(sealerr.ReasonTimestampUnreachable, fmt.Errorf("tsa: reading the reply: %w", err))
	case len(body) > maxReply:
		return nil, false, unavailable(sealerr.ReasonTimestampRefused, errors.New("tsa: the reply is over the size limit"))
	}
	return body, false, nil
}

// validate applies LLD §7.3 to a reply. None of its failures is retried.
func (c *Client) validate(reply, imprint []byte, nonce *big.Int) (Token, error) {
	refused := func(err error) (Token, error) { return Token{}, unavailable(sealerr.ReasonTimestampRefused, err) }
	// Rule 1: the status is granted.
	ts, err := timestamp.ParseResponse(reply)
	if err != nil {
		return refused(fmt.Errorf("tsa: the reply is not a granted token: %w", err))
	}
	// Rule 2: SHA-256, the request's imprint, and its nonce.
	if ts.HashAlgorithm != crypto.SHA256 || !bytes.Equal(ts.HashedMessage, imprint) {
		return refused(errors.New("tsa: the token imprint differs from the request"))
	}
	if ts.Nonce == nil || ts.Nonce.Cmp(nonce) != 0 {
		return refused(errors.New("tsa: the token nonce differs from the request"))
	}
	// Rule 4, first part: a token under another policy is refused, not untrusted.
	if !ts.Policy.Equal(c.cfg.Policy) {
		return refused(fmt.Errorf("tsa: the token policy %s is not the configured %s", ts.Policy, c.cfg.Policy))
	}
	// Rule 3: the signing chain at the token's time and the critical EKU.
	tok, err := verify.CheckToken(ts.RawToken, imprint, c.cfg.Trust)
	if err != nil {
		reason := sealerr.ReasonTimestampUntrusted
		if errors.Is(err, verify.ErrImprint) {
			reason = sealerr.ReasonTimestampRefused
		}
		return Token{}, unavailable(reason, err)
	}
	// Rule 4: the policy again, the ESSCertID and the skew.
	if err := verify.CheckProfile(ts.RawToken, tok, c.cfg.Policy, c.cfg.Now(), c.cfg.MaxSkew); err != nil {
		return refused(err)
	}
	return Token{Raw: ts.RawToken, Time: tok.Time, Serial: tok.Serial}, nil
}
