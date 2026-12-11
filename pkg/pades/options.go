package pades

import (
	"time"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-gincommon/v2/pkg/gincommon"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/seal"
)

// Defaults of LLD §5.5.
const (
	defaultMaxPDF     = 64 << 20  // WithMaxPDFSize
	defaultMaxMark    = 512 << 10 // WithMaxMarkSize
	defaultFieldLimit = 256       // WithFieldLimit
	defaultMaxDSS     = 1 << 20   // WithMaxDSSSize
	defaultMaxSeals   = 8         // WithMaxConcurrentSeals, the augmenter's own default
)

type systemClock struct{}

// Now returns the system time.
func (systemClock) Now() time.Time { return time.Now() }

type options struct {
	clock      seal.Clock
	logger     gincommon.Logger
	maxPDF     int
	maxMark    int
	fieldLimit int
	maxDSS     int
	maxSeals   int // concurrent SealPDF calls; 0 or less means no limit
}

func newOptions(opts []Option) options {
	o := options{clock: systemClock{}, maxPDF: defaultMaxPDF, maxMark: defaultMaxMark, fieldLimit: defaultFieldLimit, maxDSS: defaultMaxDSS, maxSeals: defaultMaxSeals}
	for _, f := range opts {
		f(&o)
	}
	return o
}

// Option configures a Verifier or a PDFSealer (LLD §5.5).
type Option func(*options)

// WithClock sets the clock. A nil clock is ignored.
func WithClock(c seal.Clock) Option {
	return func(o *options) {
		if c != nil {
			o.clock = c
		}
	}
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

// WithMaxPDFSize bounds the PDF accepted (default 64 MiB). A value below 1 is ignored.
func WithMaxPDFSize(n int) Option {
	return func(o *options) {
		if n > 0 {
			o.maxPDF = n
		}
	}
}

// WithMaxMarkSize bounds the mark image (default 512 KiB). A value below 1 is ignored.
func WithMaxMarkSize(n int) Option {
	return func(o *options) {
		if n > 0 {
			o.maxMark = n
		}
	}
}

// WithFieldLimit bounds the signature dictionary fields (default 256 bytes). A
// value below 1 is ignored.
func WithFieldLimit(n int) Option {
	return func(o *options) {
		if n > 0 {
			o.fieldLimit = n
		}
	}
}

// WithMaxDSSSize bounds the incremental update (default 1 MiB). A value below 1
// is ignored.
func WithMaxDSSSize(n int) Option {
	return func(o *options) {
		if n > 0 {
			o.maxDSS = n
		}
	}
}

// WithMaxConcurrentSeals bounds how many SealPDF calls run at once (default 8,
// the augmenter's own default): each holds several copies of the PDF in memory,
// up to 64 MiB each. A call over the limit waits for a slot until its SealTimeout
// or context ends, then fails with reason timeout or canceled. A value below 1
// removes the limit; the caller then owns the memory bound.
func WithMaxConcurrentSeals(n int) Option {
	return func(o *options) { o.maxSeals = n }
}
