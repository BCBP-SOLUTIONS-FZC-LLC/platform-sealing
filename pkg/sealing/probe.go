package sealing

import (
	"context"
	"errors"
	"fmt"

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
}

// Probe checks reachability without sealing anything (LLD §5.9, §20.1). It is
// for readiness checks and operators; a pod's liveness check should not call
// it. Every configured target is checked, and the failures are joined, each
// prefixed by the dependency, so one outage does not hide another. Nothing a
// probe reads or receives is logged or returned. With no target to check it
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
		if _, err := t.TSA.Anchor(ctx, probeDigest); err != nil {
			errs = append(errs, fmt.Errorf("probe tsa: %w", err))
		}
	}
	if checked == 0 {
		return sealerr.New(sealerr.ErrConfig, "", errors.New("sealing: Probe has nothing to check"))
	}
	return errors.Join(errs...)
}
