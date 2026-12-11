package unit

import (
	"os"
	"regexp"
	"strings"
	"testing"

	gcregistry "github.com/BCBP-SOLUTIONS-FZC-LLC/platform-gincommon/v2/pkg/obsregistry"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/obsregistry"
)

// metrics-lint (LLD §11.3, §13.2). Run by `make metrics-lint`; `make
// metrics-doc` sets UPDATE_DOCS=1 to regenerate the file.
const registryDoc = "../../docs/observability/metric-registry.md"

var (
	nameRE  = regexp.MustCompile(`^platform_sealing_[a-z0-9_]+$`)
	labelOK = map[string]bool{"operation": true, "outcome": true, "reason": true} // the registry's existing vocabulary
)

// inCentralRegistry reports whether the central registry (platform-gincommon)
// carries the entry with the same status. Only governance changes a status, in
// the central registry; this library follows it (LLD §11.3), so a bump of
// platform-gincommon that ratifies or deprecates an entry fails here until
// internal/obsregistry matches.
func inCentralRegistry(name, status string, t *testing.T) bool {
	t.Helper()
	m, ok := gcregistry.Default().Lookup(name)
	if !ok {
		t.Errorf("%s: not in the central registry (platform-gincommon)", name)
		return false
	}
	if string(m.Status) != status {
		t.Errorf("%s: status %q here, %q in the central registry: only governance changes it, then this library follows", name, status, m.Status)
		return false
	}
	return true
}

func TestMetricsLint_Entries(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for _, e := range obsregistry.Entries {
		switch {
		case !nameRE.MatchString(e.Name):
			t.Errorf("%s: not a platform_sealing_ name", e.Name)
		case seen[e.Name]:
			t.Errorf("%s: duplicate", e.Name)
		case e.Status != "proposed" && e.Status != "approved":
			t.Errorf("%s: status %q; only proposed or approved", e.Name, e.Status)
		case !inCentralRegistry(e.Name, e.Status, t):
			// reported by inCentralRegistry
		case e.Type == "counter" && !strings.HasSuffix(e.Name, "_total"):
			t.Errorf("%s: a counter ends in _total", e.Name)
		case e.Type == "histogram" && !strings.HasSuffix(e.Name, "_seconds"):
			t.Errorf("%s: a duration histogram ends in _seconds", e.Name)
		case e.Help == "":
			t.Errorf("%s: no help", e.Name)
		}
		seen[e.Name] = true
		for _, l := range e.Labels {
			if !labelOK[l] {
				t.Errorf("%s: label %q is outside the registry vocabulary (operation, outcome, reason)", e.Name, l)
			}
		}
	}
	for _, want := range []string{obsregistry.Operations, obsregistry.Duration, obsregistry.ChainCache} {
		if !seen[want] {
			t.Errorf("%s missing", want)
		}
	}
}

func TestMetricsLint_GeneratedDocIsCurrent(t *testing.T) {
	want := obsregistry.Markdown()
	if os.Getenv("UPDATE_DOCS") == "1" {
		if err := os.WriteFile(registryDoc, []byte(want), 0o644); err != nil { //nolint:gosec // generated documentation
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(registryDoc)
	if err != nil {
		t.Fatalf("%v (run `make metrics-doc`)", err)
	}
	if string(got) != want {
		t.Fatal("docs/observability/metric-registry.md is out of date: run `make metrics-doc`")
	}
}
