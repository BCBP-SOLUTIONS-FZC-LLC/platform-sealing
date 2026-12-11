package unit

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/adapter/metrics"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/seal"
)

// A span records an error's kind and bounded reason, never the text of its
// causes: a cause can carry what a peer sent (delta #58, SL-INV-5). Not
// parallel: it installs a process-wide tracer provider and metrics.
func TestMetrics_SpansHoldNoErrorText(t *testing.T) {
	sr := tracetest.NewSpanRecorder()
	prev := otel.GetTracerProvider()
	otel.SetTracerProvider(sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(sr)))
	t.Cleanup(func() { otel.SetTracerProvider(prev) })
	if ws := metrics.Init(promConstructors(prometheus.NewRegistry())); len(ws) != 0 {
		t.Fatalf("warnings: %v", ws)
	}
	t.Cleanup(metrics.Reset)

	const secret = "SECRET-PEER-TEXT-XYZ"
	s := &fakeSigner{err: errors.New("key has type " + secret)}
	r, err := seal.NewRecordSealer(s, &fakeStamper{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Record(context.Background(), tenantA, "x"); err == nil {
		t.Fatal("sealed")
	}

	spans := sr.Ended()
	if len(spans) == 0 {
		t.Fatal("no span was recorded")
	}
	var sawError bool
	for _, sp := range spans {
		for _, ev := range sp.Events() {
			sawError = true
			for _, a := range ev.Attributes {
				if strings.Contains(a.Value.String(), secret) {
					t.Errorf("span %s event %s carries peer text in %s", sp.Name(), ev.Name, a.Key)
				}
			}
		}
		if strings.Contains(sp.Status().Description, secret) {
			t.Errorf("span %s status carries peer text", sp.Name())
		}
	}
	if !sawError {
		t.Fatal("the failed call recorded no error event, so the test proves nothing")
	}
}
