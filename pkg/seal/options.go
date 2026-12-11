package seal

import (
	"time"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-gincommon/v2/pkg/gincommon"
)

// Clock makes time injectable for tests. The clock never affects the
// authoritative time, which is the timestamp token's (LLD §5.4).
type Clock interface{ Now() time.Time }

type systemClock struct{}

// Now returns the current system time.
func (systemClock) Now() time.Time { return time.Now() }

type options struct {
	clock  Clock
	logger gincommon.Logger
	chains ChainSource
}

func newOptions(opts []Option) options {
	o := options{clock: systemClock{}}
	for _, opt := range opts {
		opt(&o)
	}
	return o
}

// Option configures a RecordSealer or a Verifier (LLD §5.4: WithClock and
// WithLogger).
type Option func(*options)

// WithClock sets the clock used for SealedAt, certificate validity and
// genTime skew checks. The default is the system clock. A nil clock is ignored.
func WithClock(c Clock) Option {
	return func(o *options) {
		if c != nil {
			o.clock = c
		}
	}
}

// WithChainSource makes a RecordSealer sign only with a key version whose
// certificate chain is valid now, is an end-entity signing certificate, chains
// to the signing bundle and certifies the tenant's key (ChainSource.
// SealableVersion). The version is pinned for the call (SL-INV-4, SL-INV-9).
// Without it the sealer signs with the key service's current version and the
// certificate is not consulted. A Verifier ignores it: a Seal carries no
// certificate, so it verifies against the key service's public key (delta #58).
// A nil source is ignored.
func WithChainSource(c ChainSource) Option {
	return func(o *options) {
		if c != nil {
			o.chains = c
		}
	}
}

// WithLogger sets the platform-gincommon logger. Nothing secret is ever
// logged (LLD §10.3). A nil logger is ignored.
func WithLogger(l gincommon.Logger) Option {
	return func(o *options) {
		if l != nil {
			o.logger = l
		}
	}
}
