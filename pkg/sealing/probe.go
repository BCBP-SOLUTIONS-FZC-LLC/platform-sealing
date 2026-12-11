package sealing

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/transit"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/tsa"
)

// probeDigest is the fixed 32-byte value the probe timestamps. It is not the
// hash of any record.
var probeDigest = func() []byte {
	d := make([]byte, 32)
	copy(d, "platform-sealing probe")
	return d
}()

// ProbeTargets are the dependencies Probe checks (LLD §5.9, §20.1).
type ProbeTargets struct {
	// Transit is checked when ProbeTenant is not zero: the OpenBao login, the
	// probe tenant's key readable and a sealable version (a valid chain) present.
	Transit *transit.Client
	// ProbeTenant is a dedicated Platform probe tenant. Zero skips the key read,
	// and with it the OpenBao check: a login needs a request.
	ProbeTenant uuid.UUID
	// TSA is checked by stamping a fixed 32-byte digest and validating the
	// token with all four §7.3 rules.
	TSA *tsa.Client
	// TSACacheTTL is how long the TSA check's result is reused. Every check is a
	// real timestamp request, so a readiness endpoint that anyone can reach would
	// otherwise let a caller spend the TSA's quota and rate limit. Zero means 5 s;
	// a negative value checks on every call. Concurrent calls share one request.
	TSACacheTTL time.Duration
}

const defaultTSACacheTTL = 5 * time.Second

type tsaProbeEntry struct {
	mu  sync.Mutex
	at  time.Time
	ok  bool // a result is held
	err error
}

// tsaProbes holds one entry per TSA client, so it grows with the number of
// clients a process creates, which is a handful.
var tsaProbes sync.Map

func probeTSA(ctx context.Context, c *tsa.Client, ttl time.Duration) error {
	if ttl < 0 {
		_, err := c.Anchor(ctx, probeDigest)
		return err
	}
	if ttl == 0 {
		ttl = defaultTSACacheTTL
	}
	v, _ := tsaProbes.LoadOrStore(c, &tsaProbeEntry{})
	e := v.(*tsaProbeEntry)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ok && time.Since(e.at) < ttl {
		return e.err
	}
	_, err := c.Anchor(ctx, probeDigest)
	// A call that the caller's own context ended says nothing about the TSA.
	if ctx.Err() == nil {
		e.at, e.ok, e.err = time.Now(), true, err
	}
	return err
}

// Probe checks reachability without sealing anything (LLD §5.9, §20.1). It is
// for readiness checks and operators; a pod's liveness check should not call
// it. Every configured target is checked, and the failures are joined, each
// prefixed by the dependency, so one outage does not hide another. Nothing a
// probe reads or receives is logged or returned. The TSA check is a real
// timestamp request, so its result is reused for ProbeTargets.TSACacheTTL. With no target to check it
// returns an ErrConfig error.
func Probe(ctx context.Context, t ProbeTargets) error {
	var errs []error
	checked := 0
	if t.Transit != nil && t.ProbeTenant != uuid.Nil {
		checked++
		if _, err := t.Transit.SealableVersion(ctx, t.ProbeTenant); err != nil {
			errs = append(errs, fmt.Errorf("probe openbao: %w", err))
		}
	}
	if t.TSA != nil {
		checked++
		if err := probeTSA(ctx, t.TSA, t.TSACacheTTL); err != nil {
			errs = append(errs, fmt.Errorf("probe tsa: %w", err))
		}
	}
	if checked == 0 {
		return sealerr.New(sealerr.ErrConfig, "", errors.New("sealing: Probe has nothing to check"))
	}
	return errors.Join(errs...)
}
