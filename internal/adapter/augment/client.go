// Package augment is the HTTP client for the PAdES augmentation service.
//
// Specified in LLD §5.6a, §7.5.4. It posts a B-T PDF and returns the service's
// answer, or an error mapped by the answer's JSON `code`. It does not trust
// the output: the revision checks of §7.5.4 belong to the caller.
package augment

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/adapter/metrics"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
)

// Client posts PDFs to the augmenter's POST /v1/extend.
type Client struct {
	URL      string
	HTTP     *http.Client
	Timeout  time.Duration // one call
	Retries  int           // extra attempts after a network error or 5xx
	MaxBytes int64         // request and response limit
}

// maxErrBody bounds the error body read; it is never copied into an error.
const maxErrBody = 64 << 10

// refusal is the augmenter's structured error body (LLD §1.10).
type refusal struct {
	Code  string `json:"code"`
	Chain string `json:"chain"`
}

// Extend sends pdf and returns the augmented PDF. Errors are *sealerr.Error:
// ErrInvalidInput for a PDF over MaxBytes; for the augmenter's answer see
// LLD §7.5.4: revoked → cert_revoked (ErrSealingUnavailable for chain signer,
// ErrTimestampUnavailable for tsa), evidence_unavailable →
// ErrRevocationUnavailable, bad_input or anything unrecognised →
// ErrSealingUnavailable/augment_invalid, unreachable or 5xx after the retries →
// ErrRevocationUnavailable/augmenter_unavailable. A 4xx is never retried.
func (c *Client) Extend(ctx context.Context, pdf []byte) (result []byte, err error) {
	ctx, done := metrics.Dependency(ctx, "augmenter", "extend")
	defer func() { done(err) }()
	if int64(len(pdf)) > c.MaxBytes {
		return nil, sealerr.New(sealerr.ErrInvalidInput, sealerr.ReasonInvalidInput,
			fmt.Errorf("augment: PDF is %d bytes, over the %d limit", len(pdf), c.MaxBytes))
	}
	hc := *c.HTTP
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	var last error
	for attempt := 0; attempt <= c.Retries; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, callerErr(err)
		}
		out, retry, err := c.once(ctx, &hc, pdf)
		if err == nil {
			return out, nil
		}
		last = err
		if !retry {
			break
		}
	}
	return nil, last
}

func callerErr(err error) error {
	reason := sealerr.ReasonCanceled
	if errors.Is(err, context.DeadlineExceeded) {
		reason = sealerr.ReasonTimeout
	}
	return sealerr.New(sealerr.ErrRevocationUnavailable, reason, err)
}

func unavailable(cause error) error {
	return sealerr.New(sealerr.ErrRevocationUnavailable, sealerr.ReasonAugmenterUnavailable, cause)
}

func invalid(format string, args ...any) error {
	return sealerr.New(sealerr.ErrSealingUnavailable, sealerr.ReasonAugmentInvalid, fmt.Errorf(format, args...))
}

// once makes one call. retry reports whether a failure may be retried.
func (c *Client) once(ctx context.Context, hc *http.Client, pdf []byte) (out []byte, retry bool, err error) {
	cctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodPost, c.URL, bytes.NewReader(pdf))
	if err != nil {
		return nil, false, invalid("augment: request: %w", err)
	}
	req.Header.Set("Content-Type", "application/pdf")
	req.Header.Set("Accept", "application/pdf, application/json")
	resp, err := hc.Do(req)
	if err != nil {
		if cerr := ctx.Err(); cerr != nil {
			return nil, false, callerErr(cerr)
		}
		// Transport error or the per-call timeout: the text of a *url.Error
		// holds the URL, which is configuration, never a PDF byte.
		return nil, true, unavailable(err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusOK {
		body, err := io.ReadAll(io.LimitReader(resp.Body, c.MaxBytes+1))
		switch {
		case err != nil:
			if cerr := ctx.Err(); cerr != nil {
				return nil, false, callerErr(cerr)
			}
			return nil, true, unavailable(fmt.Errorf("augment: reading the response: %w", err))
		case int64(len(body)) > c.MaxBytes:
			return nil, false, invalid("augment: response is over the %d byte limit", c.MaxBytes)
		case len(body) == 0:
			return nil, false, invalid("augment: empty response")
		}
		return body, false, nil
	}

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrBody))
	var r refusal
	if json.Unmarshal(raw, &r) == nil {
		switch r.Code {
		case "revoked":
			switch r.Chain {
			case "signer":
				return nil, false, sealerr.New(sealerr.ErrSealingUnavailable, sealerr.ReasonCertRevoked, errors.New("augment: the signer chain is revoked"))
			case "tsa":
				return nil, false, sealerr.New(sealerr.ErrTimestampUnavailable, sealerr.ReasonCertRevoked, errors.New("augment: the TSA chain is revoked"))
			}
			return nil, false, invalid("augment: revoked without a known chain")
		case "evidence_unavailable":
			// Transient by nature: retried like any 5xx, then mapped by code.
			return nil, resp.StatusCode >= 500, sealerr.New(sealerr.ErrRevocationUnavailable, sealerr.ReasonRevocationUnavailable, errors.New("augment: revocation evidence unavailable"))
		case "bad_input":
			return nil, false, invalid("augment: the augmenter refused the PDF it was sent (bad_input)")
		}
	}
	if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
		return nil, true, unavailable(fmt.Errorf("augment: HTTP %d", resp.StatusCode))
	}
	return nil, false, invalid("augment: unexpected HTTP %d", resp.StatusCode)
}
