package unit

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-gincommon/v2/pkg/obsregistry"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/adapter/metrics"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/seal"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
)

// The library's scrape, with the central constant labels, is checked against
// the Platform Observability Registry by the validator the Enterprise Platform
// Observability Standard names for CI (gincommon's obsregistry): namespace,
// naming, suffix, required labels, label vocabulary and values, cardinality.
// Anything it reports as an error fails, except one known gap: the registry
// entry says reason is empty on success but its value list has no empty value
// (reported to platform-gincommon, delta #35). Warnings about proposed entries
// are not failures.
func TestMetricsStandard_ScrapeValidates(t *testing.T) {
	reg := prometheus.NewRegistry()
	labelled := prometheus.WrapRegistererWith(prometheus.Labels{"domain": "documents", "service": "tender", "environment": "dev"}, reg)
	if ws := metrics.Init(promConstructors(labelled)); len(ws) != 0 {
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
	_ = v.VerifyAnchor(ctx, []byte("short"), seal.Anchor{})
	for dep, op := range map[string]string{"openbao": "sign", "tsa": "stamp", "augmenter": "extend"} {
		_, done := metrics.Dependency(ctx, dep, op)
		done(nil)
		_, done = metrics.Dependency(ctx, dep, op)
		done(sealerr.New(sealerr.ErrSealingUnavailable, sealerr.ReasonKeyService, errors.New("x")))
	}
	metrics.SetChainCacheEntries(2)

	rep, err := obsregistry.Validate(reg, obsregistry.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Checked == 0 {
		t.Fatal("nothing was validated")
	}
	for _, fd := range rep.Errors() {
		if fd.Metric == "platform_sealing_operations_total" && fd.Rule == obsregistry.RuleLabelValue && strings.Contains(fd.Message, `reason=""`) {
			continue
		}
		t.Errorf("not compliant with the registry: %s", fd)
	}
	t.Logf("%d families checked: %v", rep.Checked, rep.Tiers)
}
