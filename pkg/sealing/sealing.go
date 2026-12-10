// Package sealing provides process-level helpers: InitMetrics and
// RegistrationWarning (LLD §5.9). Probe (§20.1) comes with the transit and
// timestamp clients.
package sealing

import (
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/adapter/metrics"
)

// RegistrationWarning says why a collector was disabled (LLD §5.9).
type RegistrationWarning struct {
	Metric string // e.g. platform_sealing_operations_total
	Err    error  // why the collector was disabled
}

// InitMetrics registers the library's collectors with
// gincommon.MetricsRegisterer() and gincommon.MetricsConstLabels() and returns
// a warning for each that could not be registered. It never fails startup: a
// disabled collector is a no-op and the library keeps sealing.
//
// Call it after gincommon's ObservabilityMiddlewares or DefaultMiddlewares. The
// platform_sealing_* metrics are Proposed (SL-OQ-5): until the Platform
// observability governance ratifies them, platform-gincommon refuses them and
// each comes back as a warning.
func InitMetrics() []RegistrationWarning {
	ws := metrics.Init(metrics.Default(nil))
	out := make([]RegistrationWarning, len(ws))
	for i, w := range ws {
		out[i] = RegistrationWarning{Metric: w.Metric, Err: w.Err}
	}
	return out
}
