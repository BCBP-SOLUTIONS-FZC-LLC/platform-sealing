// Package sealing provides process-level helpers: InitMetrics and
// RegistrationWarning, and Probe (LLD §5.9, §20.1).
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
// platform_sealing_* metrics are in the central registry (platform-gincommon
// v2.10.0, status approved since v2.10.2). Call this after the service has called
// gincommon.ObservabilityMiddlewares; before that each collector comes back as
// a warning and the library works without exporting it.
func InitMetrics() []RegistrationWarning {
	ws := metrics.Init(metrics.Default(nil))
	out := make([]RegistrationWarning, len(ws))
	for i, w := range ws {
		out[i] = RegistrationWarning{Metric: w.Metric, Err: w.Err}
	}
	return out
}
