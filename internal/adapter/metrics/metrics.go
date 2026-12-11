// Package metrics holds the library's collectors, their fail-soft registration
// and the spans of LLD §11.5. Everything goes through platform-gincommon.
//
// Without Init every call is a no-op: sealing works and nothing is exported
// (§11.2).
package metrics

import (
	"context"
	"errors"
	"runtime/debug"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-gincommon/v2/pkg/gincommon"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/obsregistry"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
)

// modulePath is this module, as a dependency in a service's build info.
const modulePath = "github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing"

// devVersion is reported when the build does not say which release it holds
// (a test of this repository, or a replace directive).
const devVersion = "0.1.0-dev"

// Version is reported by platform_library_info: the release of this module in
// the service's build, so the fleet view shows what is deployed.
var Version = VersionFrom(debug.ReadBuildInfo())

// VersionFrom is the version of this module in a build's dependencies, without
// the leading v, or the development version when there is none.
func VersionFrom(info *debug.BuildInfo, ok bool) string {
	if ok && info != nil {
		for _, d := range info.Deps {
			if d.Path == modulePath {
				if d.Replace != nil && d.Replace.Version != "" {
					d = d.Replace
				}
				if v := strings.TrimPrefix(d.Version, "v"); v != "" && v != "(devel)" {
					return v
				}
			}
		}
	}
	return devVersion
}

// Warning says why a collector was disabled.
type Warning struct {
	Metric string
	Err    error
}

// Constructors build collectors. Production uses the gincommon ones; tests
// supply their own, because gincommon refuses unratified platform_* names.
type Constructors struct {
	Counter   func(name, help string, labels ...string) (*gincommon.CounterVec, error)
	Gauge     func(name, help string, labels ...string) (*gincommon.GaugeVec, error)
	Histogram func(name, help string, labels ...string) (*gincommon.HistogramVec, error)
	// Shared build registry metrics (platform_dependency_request_seconds, ...).
	SharedHistogram func(name string) (*gincommon.HistogramVec, error)
	SharedGauge     func(name string) (*gincommon.GaugeVec, error)
}

// Default builds collectors on reg (nil means gincommon.MetricsRegisterer()).
// Every metric of the library is in the central registry (platform-gincommon
// v2.10.0), so gincommon builds it from its registry entry: help, labels and
// buckets come from there and the name, help and labels passed are not used.
func Default(reg gincommon.Registerer) Constructors {
	return Constructors{
		Counter: func(n, h string, l ...string) (*gincommon.CounterVec, error) {
			return gincommon.NewSharedCounterVec(reg, n)
		},
		Gauge: func(n, h string, l ...string) (*gincommon.GaugeVec, error) {
			return gincommon.NewSharedGaugeVec(reg, n)
		},
		Histogram: func(n, h string, l ...string) (*gincommon.HistogramVec, error) {
			return gincommon.NewSharedHistogramVec(reg, n)
		},
		SharedHistogram: func(n string) (*gincommon.HistogramVec, error) { return gincommon.NewSharedHistogramVec(reg, n) },
		SharedGauge:     func(n string) (*gincommon.GaugeVec, error) { return gincommon.NewSharedGaugeVec(reg, n) },
	}
}

type set struct {
	ops    *gincommon.CounterVec
	durH   *gincommon.HistogramVec
	cacheG *gincommon.GaugeVec
	dep    *gincommon.HistogramVec
}

var active atomic.Pointer[set]

// replace installs s (nil disables everything).
func replace(s *set) { active.Store(s) }

// Reset disables every collector; tests use it to restore process state.
func Reset() { replace(nil) }

// Init builds the collectors with c and makes them the active set. A collector
// that cannot be built is disabled and returned as a warning; Init never fails.
func Init(c Constructors) []Warning {
	s := &set{}
	var ws []Warning
	warn := func(name string, err error) {
		if err != nil {
			ws = append(ws, Warning{Metric: name, Err: err})
		}
	}
	e := obsregistry.Entries
	var err error
	s.ops, err = c.Counter(e[0].Name, e[0].Help, e[0].Labels...)
	warn(e[0].Name, err)
	s.durH, err = c.Histogram(e[1].Name, e[1].Help, e[1].Labels...)
	warn(e[1].Name, err)
	s.cacheG, err = c.Gauge(e[2].Name, e[2].Help)
	warn(e[2].Name, err)
	s.dep, err = c.SharedHistogram("platform_dependency_request_seconds")
	warn("platform_dependency_request_seconds", err)
	if info, err := c.SharedGauge("platform_library_info"); err != nil {
		warn("platform_library_info", err)
	} else if info != nil {
		info.WithLabelValues("platform-sealing", Version).Set(1)
	}
	replace(s)
	return ws
}

// Call is one public operation in flight.
type Call struct {
	s     *set
	op    string
	start time.Time
	end   func(error)
	ctx   context.Context
}

// spanScope is the tracer scope of every span of the library (§11.5).
const spanScope = "platform-sealing"

// Start begins operation op (one of obsregistry.OperationValues): a client span
// `sealing.<op>` and a timer. The returned context carries the span.
func Start(ctx context.Context, op string) (context.Context, *Call) {
	s := active.Load()
	if s == nil {
		return ctx, &Call{}
	}
	ctx, end := gincommon.StartSpan(ctx, spanScope, "sealing."+op, gincommon.WithSpanKind(gincommon.SpanKindClient))
	return ctx, &Call{s: s, op: op, start: time.Now(), end: end, ctx: ctx}
}

// End records the outcome and duration and ends the span. err is the error the
// operation returns, or nil.
func (c *Call) End(err error) {
	if c == nil || c.s == nil {
		return
	}
	if c.s.ops != nil {
		outcome, reason := "success", ""
		if err != nil {
			outcome, reason = "error", Reason(err)
		}
		c.s.ops.WithLabelValues(c.op, outcome, reason).Inc()
	}
	if c.s.durH != nil {
		c.s.durH.WithLabelValues(c.op).Observe(time.Since(c.start).Seconds())
	}
	outcome := "success"
	if err != nil {
		outcome = "error"
		gincommon.RecordSpanError(c.ctx, spanError(err), Reason(err))
	}
	gincommon.SetSpanAttribute(c.ctx, "outcome", outcome)
	c.end(nil)
}

// KeyVersion sets the key_version attribute of the span in ctx (§11.5). It is
// a no-op while metrics are not initialised.
func KeyVersion(ctx context.Context, version int) {
	if active.Load() != nil {
		gincommon.SetSpanAttribute(ctx, "key_version", strconv.Itoa(version))
	}
}

// Dependency records one call to an external dependency ("openbao", "tsa",
// "augmenter") on platform_dependency_request_seconds and returns a child span
// `sealing.<dependency>.<operation>` ended by the returned function.
func Dependency(ctx context.Context, dependency, operation string) (context.Context, func(error)) {
	s := active.Load()
	if s == nil {
		return ctx, func(error) {}
	}
	ctx, end := gincommon.StartSpan(ctx, spanScope, "sealing."+dependency+"."+operation, gincommon.WithSpanKind(gincommon.SpanKindClient))
	start := time.Now()
	return ctx, func(err error) {
		outcome := "success"
		if err != nil {
			outcome = "error"
			gincommon.RecordSpanError(ctx, spanError(err), Reason(err))
		}
		if s.dep != nil {
			s.dep.WithLabelValues(dependency, operation, outcome).Observe(time.Since(start).Seconds())
		}
		end(nil)
	}
}

// SetChainCacheEntries sets platform_sealing_chain_cache_entries.
func SetChainCacheEntries(n int) {
	if s := active.Load(); s != nil && s.cacheG != nil {
		s.cacheG.WithLabelValues().Set(float64(n))
	}
}

// spanError is what a span records for err: the error's kind and its bounded
// reason, never its text. The text of a cause can carry what a peer sent (a key
// type, a certificate subject, a parser message), and a span must hold no
// response body, PDF byte or free text (§11.5, SL-INV-5).
func spanError(err error) error {
	kind := "error"
	for _, k := range []error{
		sealerr.ErrSealingUnavailable, sealerr.ErrTimestampUnavailable, sealerr.ErrRevocationUnavailable,
		sealerr.ErrInvalidInput, sealerr.ErrVerification, sealerr.ErrConfig,
	} {
		if errors.Is(err, k) {
			kind = k.Error()
			break
		}
	}
	return errors.New(kind + " (reason=" + Reason(err) + ")")
}

// Reason maps an error to its bounded `reason` label (§11.2): the reason the
// library set, canceled or timeout for a context error, and "unknown" for an
// error outside the taxonomy.
func Reason(err error) string {
	var ve *sealerr.VerifyError
	if errors.As(err, &ve) && ve.Reason != "" {
		return ve.Reason
	}
	var se *sealerr.Error
	if errors.As(err, &se) && se.Reason != "" {
		return se.Reason
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return sealerr.ReasonTimeout
	case errors.Is(err, context.Canceled):
		return sealerr.ReasonCanceled
	}
	return "unknown"
}
