package unit

import (
	"context"
	"net/http"
	"testing"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/config"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealing"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealtest"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/transit"
)

// FromEnv reads the process environment: with nothing set it is a startup error.
// Not parallel: it reads the real environment.
func TestConfig_FromEnvWithNothingSet(t *testing.T) {
	for _, k := range []string{"AUGMENTER_URL", "TSA_TRUST_BUNDLE_ROOTS_FILE", "SEALING_TRUST_BUNDLE_ROOTS_FILE"} {
		t.Setenv(k, "")
	}
	if _, err := config.FromEnv(); err == nil {
		t.Fatalf("got %v", err)
	}
}

// The opt-out variable is ignored, with a warning, when the bundle is set too.
func TestConfig_OptOutIgnoredWhenBundleSet(t *testing.T) {
	t.Parallel()
	e := newSealEnv(t, sealEnvOpts{})
	m := env{
		"OPENBAO_ADDR": e.bao.URL, "TRANSIT_MOUNT": e.bao.Mount, "TRANSIT_SEALING_KEY_TEMPLATE": e.bao.SealingKeyTemplate,
		"TRANSIT_SEALING_CHAIN_PATH_TEMPLATE": e.bao.ChainPathTemplate,
		"TSA_URL":                             e.tsa.URL, "TSA_POLICY_OID": e.tsa.Policy, "AUGMENTER_URL": e.aug.URL,
		"TSA_TRUST_BUNDLE_ROOTS_FILE":     pemFile(t, "tr.pem", e.ca.Root),
		"SEALING_TRUST_BUNDLE_ROOTS_FILE": pemFile(t, "sr.pem", e.ca.Root), "SEALING_ALLOW_NO_SIGNING_BUNDLE": "true",
	}
	s, err := config.FromLookup(m.lookup)
	if err != nil || len(s.Warnings) != 1 || s.Verify.SigningBundle == nil {
		t.Fatalf("%+v %v", s, err)
	}
}

// A transit client with a zero Timeout uses the default; a zero probe TTL uses
// its default (a second probe inside it makes no second TSA request).
func TestDefaults_TransitTimeoutAndProbeTTL(t *testing.T) {
	t.Parallel()
	ca := sealtest.NewCA(t)
	bao := sealtest.NewTransit(t, ca)
	cfg := transitConfig(t, bao)
	cfg.Timeout = 0
	if _, err := transit.New(cfg, transit.WithSigningBundle(ca.SigningBundle)); err != nil {
		t.Fatal(err)
	}

	srv := sealtest.NewTSA(t, ca)
	targets := sealing.ProbeTargets{TSA: newTSAClient(t, srv, ca)}
	for range 2 {
		if err := sealing.Probe(context.Background(), targets); err != nil {
			t.Fatal(err)
		}
	}
	if srv.Requests() != 1 {
		t.Fatalf("requests %d", srv.Requests())
	}
}

type plainTripper struct{}

func (plainTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, http.ErrNotSupported
}

// When the default transport is not an *http.Transport the client still builds
// its own. Not parallel: it swaps a process-wide value, and the parallel tests
// only start once the sequential ones are done.
func TestTransit_DefaultTransportNotAStandardOne(t *testing.T) {
	prev := http.DefaultTransport
	http.DefaultTransport = plainTripper{}
	t.Cleanup(func() { http.DefaultTransport = prev })

	ca := sealtest.NewCA(t)
	bao := sealtest.NewTransit(t, ca)
	cfg := transitConfig(t, bao)
	cfg.HTTPClient = nil
	if _, err := transit.New(cfg, transit.WithSigningBundle(ca.SigningBundle)); err != nil {
		t.Fatal(err)
	}
}
