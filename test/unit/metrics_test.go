package unit

import (
	"context"
	"errors"
	"fmt"
	"runtime/debug"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-gincommon/v2/pkg/gincommon"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-gincommon/v2/pkg/obsregistry"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/adapter/metrics"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/augment"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/seal"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealing"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealtest"
)

// promConstructors builds real collectors on reg, as gincommon would once the
// platform_sealing_* names are ratified. The tests need them because gincommon
// refuses an unratified platform_* name (delta #35).
func promConstructors(reg prometheus.Registerer) metrics.Constructors {
	return metrics.Constructors{
		Counter: func(n, h string, l ...string) (*prometheus.CounterVec, error) {
			v := prometheus.NewCounterVec(prometheus.CounterOpts{Name: n, Help: h}, l)
			return v, reg.Register(v)
		},
		Gauge: func(n, h string, l ...string) (*prometheus.GaugeVec, error) {
			v := prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: n, Help: h}, l)
			return v, reg.Register(v)
		},
		Histogram: func(n, h string, l ...string) (*prometheus.HistogramVec, error) {
			v := prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: n, Help: h}, l)
			return v, reg.Register(v)
		},
		SharedHistogram: func(n string) (*prometheus.HistogramVec, error) {
			v := prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: n, Help: "shared"}, []string{"dependency", "operation", "outcome"})
			return v, reg.Register(v)
		},
		SharedGauge: func(n string) (*prometheus.GaugeVec, error) {
			v := prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: n, Help: "shared"}, []string{"library", "library_version"})
			return v, reg.Register(v)
		},
	}
}

// sample returns a counter or gauge value, or a histogram's sample count, for
// the series of metric name carrying exactly the given labels; -1 if absent.
func sample(t *testing.T, reg *prometheus.Registry, name string, labels map[string]string) float64 {
	t.Helper()
	fams, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fams {
		if f.GetName() != name {
			continue
		}
	next:
		for _, m := range f.GetMetric() {
			if len(m.GetLabel()) != len(labels) {
				continue
			}
			for _, l := range m.GetLabel() {
				if labels[l.GetName()] != l.GetValue() {
					continue next
				}
			}
			switch {
			case m.Counter != nil:
				return m.Counter.GetValue()
			case m.Gauge != nil:
				return m.Gauge.GetValue()
			case m.Histogram != nil:
				return float64(m.Histogram.GetSampleCount())
			}
		}
	}
	return -1
}

// Not parallel: Init changes process-wide state, and the parallel tests only
// start once the sequential ones are done.
func TestMetrics_Recording(t *testing.T) {
	reg := prometheus.NewRegistry()
	if ws := metrics.Init(promConstructors(reg)); len(ws) != 0 {
		t.Fatalf("warnings: %v", ws)
	}
	t.Cleanup(metrics.Reset)
	ctx := context.Background()

	k, f := newKeyring(t, 1), newTSAFixture(t)
	s := sealRecord(t, k, f, tokenSpec{})
	v := newVerifier(t, k, f)
	if err := v.Verify(ctx, tenantA, s); err != nil {
		t.Fatal(err)
	}
	bad := s
	bad.Signature = append([]byte(nil), s.Signature...)
	bad.Signature[0] ^= 1
	if err := v.Verify(ctx, tenantA, bad); err == nil {
		t.Fatal("tampered seal verified")
	}
	if err := v.VerifyAnchor(ctx, []byte("short"), seal.Anchor{}); err == nil {
		t.Fatal("empty anchor verified")
	}

	ops := func(op, outcome, reason string) float64 {
		return sample(t, reg, "platform_sealing_operations_total", map[string]string{"operation": op, "outcome": outcome, "reason": reason})
	}
	if got := ops("record", "success", ""); got != 1 {
		t.Errorf("record ok = %v", got)
	}
	if got := ops("verify", "success", ""); got != 1 {
		t.Errorf("verify ok = %v", got)
	}
	if got := ops("verify", "error", sealerr.ReasonSignatureInvalid); got != 1 {
		t.Errorf("verify error = %v", got)
	}
	anchorErr := v.VerifyAnchor(ctx, []byte("short"), seal.Anchor{})
	if got := ops("verify_anchor", "error", metrics.Reason(anchorErr)); got != 2 {
		t.Errorf("verify_anchor error (%s) = %v", metrics.Reason(anchorErr), got)
	}
	if got := sample(t, reg, "platform_sealing_duration_seconds", map[string]string{"operation": "record"}); got != 1 {
		t.Errorf("record duration samples = %v", got)
	}
	if got := sample(t, reg, "platform_library_info", map[string]string{"library": "platform-sealing", "library_version": metrics.Version}); got != 1 {
		t.Errorf("library info = %v", got)
	}

	// The augmenter is a dependency, not an operation of its own.
	b := newBT(t)
	c, err := augment.New(augment.Config{URL: b.aug.URL})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Extend(ctx, b.pdf); err != nil {
		t.Fatal(err)
	}
	b.aug.SetFaults(sealtest.AugmenterFaults{Refuse: sealtest.RefuseBadInput})
	if _, err := c.Extend(ctx, b.pdf); err == nil {
		t.Fatal("refusal returned no error")
	}
	for outcome, want := range map[string]float64{"success": 1, "error": 1} {
		got := sample(t, reg, "platform_dependency_request_seconds", map[string]string{"dependency": "augmenter", "operation": "extend", "outcome": outcome})
		if got != want {
			t.Errorf("augmenter %s = %v", outcome, got)
		}
	}

	metrics.SetChainCacheEntries(3)
	if got := sample(t, reg, "platform_sealing_chain_cache_entries", map[string]string{}); got != 3 {
		t.Errorf("chain cache = %v", got)
	}
}

// §11.2: registration is fail-soft and without Init everything is a no-op.
func TestMetrics_FailSoft(t *testing.T) {
	t.Cleanup(metrics.Reset)
	boom := errors.New("not ratified")
	c := promConstructors(prometheus.NewRegistry())
	c.Counter = func(string, string, ...string) (*prometheus.CounterVec, error) { return nil, boom }
	c.SharedHistogram = func(string) (*prometheus.HistogramVec, error) { return nil, boom }
	c.SharedGauge = func(string) (*prometheus.GaugeVec, error) { return nil, boom }
	ws := metrics.Init(c)
	if len(ws) != 3 {
		t.Fatalf("warnings: %v", ws)
	}
	for _, w := range ws {
		if w.Metric == "" || !errors.Is(w.Err, boom) {
			t.Errorf("%+v", w)
		}
	}
	// A disabled collector must not break the call or the other collectors.
	k, f := newKeyring(t, 1), newTSAFixture(t)
	s := sealRecord(t, k, f, tokenSpec{})
	if err := newVerifier(t, k, f).Verify(context.Background(), tenantA, s); err != nil {
		t.Fatal(err)
	}
	_, done := metrics.Dependency(context.Background(), "tsa", "stamp")
	done(nil)
	metrics.SetChainCacheEntries(1)

	metrics.Reset()
	_, call := metrics.Start(context.Background(), "record")
	call.End(errors.New("x"))
	_, done = metrics.Dependency(context.Background(), "tsa", "stamp")
	done(errors.New("x"))
	var nilCall *metrics.Call
	nilCall.End(nil)
}

// With platform-gincommon not initialised, or the names unratified, the real
// constructors refuse every collector: the warnings say so and nothing breaks.
func TestSealing_InitMetrics_FailsSoft(t *testing.T) {
	t.Cleanup(metrics.Reset)
	ws := sealing.InitMetrics()
	if len(ws) == 0 {
		t.Fatal("expected warnings: platform-gincommon's metrics are not initialised yet")
	}
	seen := map[string]bool{}
	for _, w := range ws {
		if w.Err == nil || w.Metric == "" {
			t.Errorf("%+v", w)
		}
		seen[w.Metric] = true
	}
	for _, name := range []string{"platform_sealing_operations_total", "platform_sealing_duration_seconds", "platform_sealing_chain_cache_entries"} {
		if !seen[name] {
			t.Errorf("no warning for %s", name)
		}
	}
	k, f := newKeyring(t, 1), newTSAFixture(t)
	s := sealRecord(t, k, f, tokenSpec{})
	if err := newVerifier(t, k, f).Verify(context.Background(), tenantA, s); err != nil {
		t.Fatal(err)
	}

	// Once the service has initialised gincommon (ObservabilityMiddlewares, as
	// every service does) the registry accepts all five collectors, and the
	// real scrape validates (delta #35: ratified in platform-gincommon v2.10.0).
	// gincommon initialises once per process, so this stays in this test.
	gincommon.ObservabilityMiddlewares(gincommon.Config{ServiceName: "tender", Domain: "documents", Environment: "dev"})
	if ws := sealing.InitMetrics(); len(ws) != 0 {
		t.Fatalf("warnings with gincommon initialised: %v", ws)
	}
	if err := newVerifier(t, k, f).Verify(context.Background(), tenantA, s); err != nil {
		t.Fatal(err)
	}
	rep, err := obsregistry.Validate(gincommon.MetricsGatherer(), obsregistry.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, fd := range rep.Errors() {
		t.Errorf("real scrape: %s", fd)
	}
	if rep.Tiers["platform_sealing_operations_total"] == "" {
		t.Errorf("platform_sealing_operations_total missing from the real scrape: %v", rep.Tiers)
	}
}

func TestMetrics_Reason(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		err  error
		want string
	}{
		{&sealerr.VerifyError{Reason: sealerr.ReasonHashMismatch}, sealerr.ReasonHashMismatch},
		{sealerr.New(sealerr.ErrSealingUnavailable, sealerr.ReasonKeyService, nil), sealerr.ReasonKeyService},
		{fmt.Errorf("wrapped: %w", sealerr.New(sealerr.ErrTimestampUnavailable, sealerr.ReasonTimestampRefused, nil)), sealerr.ReasonTimestampRefused},
		{context.DeadlineExceeded, sealerr.ReasonTimeout},
		{context.Canceled, sealerr.ReasonCanceled},
		{sealerr.New(sealerr.ErrConfig, "", nil), "unknown"},
		{errors.New("anything else"), "unknown"},
	} {
		if got := metrics.Reason(tc.err); got != tc.want {
			t.Errorf("%v: %q, want %q", tc.err, got, tc.want)
		}
	}
}

// The library version in platform_library_info is the release the service built
// with, and the development version when the build does not say.
func TestMetrics_VersionFromBuildInfo(t *testing.T) {
	t.Parallel()
	const mod = "github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing"
	dep := func(d ...*debug.Module) *debug.BuildInfo { return &debug.BuildInfo{Deps: d} }
	for name, tc := range map[string]struct {
		info *debug.BuildInfo
		ok   bool
		want string
	}{
		"a release":        {dep(&debug.Module{Path: "other", Version: "v9"}, &debug.Module{Path: mod, Version: "v0.1.3"}), true, "0.1.3"},
		"replaced":         {dep(&debug.Module{Path: mod, Version: "v0.1.3", Replace: &debug.Module{Path: "../x", Version: "v0.2.0"}}), true, "0.2.0"},
		"replaced by path": {dep(&debug.Module{Path: mod, Version: "v0.1.3", Replace: &debug.Module{Path: "../x"}}), true, "0.1.3"},
		"devel":            {dep(&debug.Module{Path: mod, Version: "(devel)"}), true, "0.1.0-dev"},
		"not a dependency": {dep(&debug.Module{Path: "other", Version: "v1"}), true, "0.1.0-dev"},
		"no build info":    {nil, false, "0.1.0-dev"},
	} {
		if got := metrics.VersionFrom(tc.info, tc.ok); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}
