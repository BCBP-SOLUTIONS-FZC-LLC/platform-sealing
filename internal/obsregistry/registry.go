// Package obsregistry holds the library-local observability registry entries
// (LLD §11.2, §11.3). Every platform_sealing_* entry is Approved: Platform
// observability governance ratified the three metrics (SL-OQ-5, delta #60;
// platform-gincommon v2.10.2). They are also in the central registry, which
// builds them from its own entry: the status is the central one, and
// TestMetricsLint_Entries fails when the two differ.
package obsregistry

import (
	"fmt"
	"strings"
)

// Entry is one metric of the library.
type Entry struct {
	Name    string
	Type    string // counter, gauge, histogram
	Status  string // approved (or proposed, for an entry not yet ratified)
	Labels  []string
	Buckets string // registry bucket preset, "" for none
	Help    string
}

// The metric names, used by the collectors and by metrics-lint.
const (
	Operations = "platform_sealing_operations_total"
	Duration   = "platform_sealing_duration_seconds"
	ChainCache = "platform_sealing_chain_cache_entries"
)

// Operations are the values of the `operation` label (§11.2).
var OperationValues = []string{"record", "pdf", "stamp", "anchor", "verify", "verify_pdf", "verify_anchor"}

// Entries are the library-specific metrics. The shared ones
// (platform_dependency_request_seconds, platform_library_info) belong to the
// central registry and are not repeated here.
var Entries = []Entry{
	{Name: Operations, Type: "counter", Status: "approved", Labels: []string{"operation", "outcome", "reason"},
		Help: "One per public call of platform-sealing, by operation, outcome (success, error) and bounded reason."},
	{Name: Duration, Type: "histogram", Status: "approved", Labels: []string{"operation"}, Buckets: "request_duration",
		Help: "Wall time of one public call of platform-sealing."},
	{Name: ChainCache, Type: "gauge", Status: "approved",
		Help: "Certificate chains cached by the transit client, one per tenant and key version."},
}

// Markdown renders docs/observability/metric-registry.md. It is generated:
// `make metrics-doc` rewrites the file and metrics-lint fails when it drifts.
func Markdown() string {
	var b strings.Builder
	b.WriteString("# platform-sealing metrics registry\n\n")
	b.WriteString("<!-- Generated from internal/obsregistry/registry.go by `make metrics-doc`. Do not edit. -->\n\n")
	b.WriteString("platform-sealing's entry in the Platform Observability Registry (LLD §11.2, §11.3). Every metric is Tier 1 and carries `domain`, `service` and `environment` from `gincommon.MetricsConstLabels()`. The `platform_sealing_*` metrics are in the central registry (since platform-gincommon v2.10.0) with status **approved**: governance ratified them (SL-OQ-5; platform-gincommon v2.10.2). gincommon builds them from that entry, so this table must match it, and `make metrics-lint` fails when it does not. `sealing.InitMetrics` returns a `RegistrationWarning` for each only before the service has called `gincommon.ObservabilityMiddlewares`.\n\n")
	b.WriteString("| Metric | Type | Status | Labels | Buckets | Meaning |\n|---|---|---|---|---|---|\n")
	for _, e := range Entries {
		labels, buckets := "—", "—"
		if len(e.Labels) > 0 {
			labels = "`" + strings.Join(e.Labels, "`, `") + "`"
		}
		if e.Buckets != "" {
			buckets = "`" + e.Buckets + "`"
		}
		fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %s | %s |\n", e.Name, e.Type, e.Status, labels, buckets, e.Help)
	}
	b.WriteString("\nShared metrics emitted by the library, from the central registry: `platform_dependency_request_seconds{dependency=\"openbao\"|\"tsa\"|\"augmenter\", operation, outcome}` and `platform_library_info{library=\"platform-sealing\", library_version}`. `platform_retry_total` is not emitted: its registry definition covers consumed messages and outbox publishes only (delta #35).\n\n")
	b.WriteString("`operation` is one of `" + strings.Join(OperationValues, "`, `") + "`; `outcome` is `success` or `error` (the registry's enum); `reason` is a `sealerr.Reason*` constant, `unknown` for an error outside the library's taxonomy, or empty for `success`. No tenant id, key name, tender id or digest is ever a label.\n")
	return b.String()
}
