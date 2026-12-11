package unit

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/augment"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/config"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/pades"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/seal"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealing"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealtest"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/transit"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/tsa"
)

// LLD §5.3, SL-OQ-16: verification from archived keys needs no network.
func TestTransit_ArchiveKeySource(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	ca := sealtest.NewCA(t)
	leaf := ca.IssueSealingLeaf(t, &key.PublicKey, sealtest.LeafOptions{})
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	der384, _ := x509.MarshalPKIXPublicKey(&p384.PublicKey)
	id := tenantT.String()
	fsys := fstest.MapFS{
		id + "/1.pem": {Data: pubPEM},
		id + "/2.pem": {Data: leaf.PEM},
		id + "/3.pem": {Data: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der384})},
		id + "/4.pem": {Data: []byte("not pem")},
		id + "/5.pem": {Data: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})},
		id + "/6.pem": {Data: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("junk")})},
		id + "/7.pem": {Data: append(pubPEM, make([]byte, 70<<10)...)},
	}
	src, err := transit.NewArchiveKeySource(fsys)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, v := range []int{1, 2} {
		got, err := src.PublicKey(ctx, tenantT, v)
		if k, ok := got.(*ecdsa.PublicKey); err != nil || !ok || !k.Equal(&key.PublicKey) {
			t.Errorf("version %d: %v %v", v, got, err)
		}
	}
	for name, tc := range map[string]struct {
		tenant  uuid.UUID
		version int
	}{
		"P-384": {tenantT, 3}, "not PEM": {tenantT, 4}, "wrong PEM type": {tenantT, 5}, "bad key bytes": {tenantT, 6},
		"oversized": {tenantT, 7}, "missing version": {tenantT, 9}, "version zero": {tenantT, 0},
		"another tenant": {uuid.New(), 1},
	} {
		if k, err := src.PublicKey(ctx, tc.tenant, tc.version); err == nil || k != nil {
			t.Errorf("%s: %v %v", name, k, err)
		}
	}
	if _, err := transit.NewArchiveKeySource(nil); !errors.Is(err, sealerr.ErrConfig) {
		t.Errorf("nil fs: %v", err)
	}

	// End to end: a record sealed with the live fakes verifies from the archive alone.
	e := newSealEnv(t, sealEnvOpts{})
	rs, err := seal.NewRecordSealer(e.keys, newTSAClient(t, e.tsa, e.ca))
	if err != nil {
		t.Fatal(err)
	}
	sl, err := rs.Record(ctx, tenantT, map[string]any{"a": 1})
	if err != nil {
		t.Fatal(err)
	}
	pub, err := e.keys.PublicKey(ctx, tenantT, sl.KeyVersion)
	if err != nil {
		t.Fatal(err)
	}
	d, _ := x509.MarshalPKIXPublicKey(pub)
	arch, _ := transit.NewArchiveKeySource(fstest.MapFS{
		id + "/" + strconv.Itoa(sl.KeyVersion) + ".pem": {Data: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: d})},
	})
	v, err := seal.NewVerifier(arch, seal.VerifyOptions{
		TSA: map[seal.TSAProfile]seal.TSATrust{seal.TSAPlatform: {Bundle: e.ca.TSABundle, PolicyOIDs: []string{e.tsa.Policy}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Verify(ctx, tenantT, sl); err != nil {
		t.Fatal(err)
	}
	if err := v.Verify(ctx, uuid.New(), sl); sealerr.ReasonOf(err) != sealerr.ReasonKeyUnavailable || !sealerr.IsRetryable(err) {
		t.Fatalf("unknown tenant: %v", err)
	}
}

// Delta #58: a probe is a real timestamp request, so repeated calls within the
// TTL share one, and a caller cannot spend the TSA's quota through a public
// readiness endpoint.
func TestProbe_TSAResultIsReused(t *testing.T) {
	t.Parallel()
	ca := sealtest.NewCA(t)
	srv := sealtest.NewTSA(t, ca)
	targets := sealing.ProbeTargets{TSA: newTSAClient(t, srv, ca), TSACacheTTL: time.Hour}
	ctx := context.Background()

	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := sealing.Probe(ctx, targets); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if n := srv.Requests(); n != 1 {
		t.Fatalf("20 concurrent probes made %d TSA requests, want 1", n)
	}

	// A failure is reused too; a cancelled call is not remembered.
	srv.SetFaults(sealtest.TSAFaults{WrongNonce: true})
	if err := sealing.Probe(ctx, targets); err != nil {
		t.Fatalf("the cached success should hide a fault for the TTL: %v", err)
	}
	fresh := sealing.ProbeTargets{TSA: newTSAClient(t, srv, ca), TSACacheTTL: time.Hour}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	_ = sealing.Probe(cctx, fresh)
	srv.SetFaults(sealtest.TSAFaults{})
	if err := sealing.Probe(ctx, fresh); err != nil {
		t.Fatalf("a cancelled probe must not be cached: %v", err)
	}
}

// LLD §5.9, §20.1: Probe checks each dependency and reports each failure.
func TestProbe(t *testing.T) {
	t.Parallel()
	ca := sealtest.NewCA(t)
	bao := sealtest.NewTransit(t, ca)
	bao.WriteChain(tenantT, 1, sealtest.ChainOptions{})
	srv := sealtest.NewTSA(t, ca)
	keys := newTransit(t, bao, ca)
	stamper := newTSAClient(t, srv, ca)
	ctx := context.Background()
	all := sealing.ProbeTargets{Transit: keys, ProbeTenant: tenantT, TSA: stamper, TSACacheTTL: -1}

	if err := sealing.Probe(ctx, all); err != nil {
		t.Fatal(err)
	}
	if len(bao.SignRequests()) != 0 {
		t.Fatal("the probe signed something")
	}
	if srv.Requests() != 1 {
		t.Fatalf("tsa requests: %d", srv.Requests())
	}

	// Each failure is reported, and one does not hide the other.
	bao.SetFaults(sealtest.TransitFaults{HTTPStatus: http.StatusServiceUnavailable})
	srv.SetFaults(sealtest.TSAFaults{WrongNonce: true})
	err := sealing.Probe(ctx, all)
	if err == nil || !strings.Contains(err.Error(), "probe openbao") || !strings.Contains(err.Error(), "probe tsa") ||
		!errors.Is(err, sealerr.ErrSealingUnavailable) || !errors.Is(err, sealerr.ErrTimestampUnavailable) {
		t.Fatalf("%v", err)
	}
	bao.SetFaults(sealtest.TransitFaults{})
	if err := sealing.Probe(ctx, sealing.ProbeTargets{TSA: stamper, TSACacheTTL: -1}); !errors.Is(err, sealerr.ErrTimestampUnavailable) {
		t.Fatalf("tsa only: %v", err)
	}
	srv.SetFaults(sealtest.TSAFaults{})

	// No chain for the probe tenant: no sealable version.
	if err := sealing.Probe(ctx, sealing.ProbeTargets{Transit: keys, ProbeTenant: uuid.New()}); !errors.Is(err, sealerr.ErrSealingUnavailable) {
		t.Fatalf("unprovisioned probe tenant: %v", err)
	}
	// A zero tenant skips the OpenBao check; nothing left to check is a config error.
	if err := sealing.Probe(ctx, sealing.ProbeTargets{Transit: keys}); !errors.Is(err, sealerr.ErrConfig) {
		t.Fatalf("zero tenant: %v", err)
	}
	if err := sealing.Probe(ctx, sealing.ProbeTargets{}); !errors.Is(err, sealerr.ErrConfig) {
		t.Fatalf("empty: %v", err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := sealing.Probe(cctx, all); err == nil {
		t.Fatal("a cancelled probe succeeded")
	}
}

type env map[string]string

func (e env) lookup(k string) (string, bool) { v, ok := e[k]; return v, ok }

func pemFile(t testing.TB, name string, certs ...*sealtest.Cert) string {
	t.Helper()
	var b []byte
	for _, c := range certs {
		b = append(b, c.PEM...)
	}
	return writeFile(t, name, b)
}

// LLD §12: variables to Config structs, errors name the variable and never its value.
func TestConfig_FromEnv(t *testing.T) {
	t.Parallel()
	e := newSealEnv(t, sealEnvOpts{})
	base := env{
		"OPENBAO_ADDR": e.bao.URL, "TRANSIT_MOUNT": e.bao.Mount, "TRANSIT_SEALING_KEY_TEMPLATE": e.bao.SealingKeyTemplate,
		"TRANSIT_SEALING_CHAIN_PATH_TEMPLATE": e.bao.ChainPathTemplate, "OPENBAO_TOKEN_FILE": writeFile(t, "tok", []byte(sealtest.StaticToken)),
		"OPENBAO_CA_FILE": e.bao.CAFile, "OPENBAO_AUTH_ROLE": "sealing", "TRANSIT_TIMEOUT": "700ms", "TRANSIT_RETRIES": "2",
		"TSA_URL": e.tsa.URL, "TSA_POLICY_OID": e.tsa.Policy, "TSA_TIMEOUT": "1500ms", "TSA_RETRIES": "1", "TSA_MAX_CLOCK_SKEW": "2m",
		"TSA_PREVIOUS_POLICY_OIDS":    "1.3.6.1.4.1.99999.1, 1.3.6.1.4.1.99999.2",
		"TSA_TRUST_BUNDLE_ROOTS_FILE": pemFile(t, "r.pem", e.ca.Root), "TSA_TRUST_BUNDLE_INTERMEDIATES_FILE": pemFile(t, "i.pem", e.ca.TSAIntermediate),
		"SEALING_TRUST_BUNDLE_ROOTS_FILE": pemFile(t, "sr.pem", e.ca.Root), "SEALING_TRUST_BUNDLE_INTERMEDIATES_FILE": pemFile(t, "si.pem", e.ca.SealingIntermediate),
		"AUGMENTER_URL": e.aug.URL, "AUGMENTER_TIMEOUT": "2s", "AUGMENTER_RETRIES": "0",
		"SEALING_SEAL_TIMEOUT": "9s", "SEALING_MAX_PDF_BYTES": "1048576", "SEALING_MAX_MARK_BYTES": "4096", "SEALING_FIELD_LIMIT_BYTES": "64",
		"SEALING_MAX_CONCURRENT_SEALS": "3", "AUGMENTER_MAX_PDF_BYTES": "2097152",
	}
	s, err := config.FromLookup(base.lookup)
	if err != nil {
		t.Fatal(err)
	}
	if s.Transit.Timeout != 700*time.Millisecond || s.Transit.Retries != 2 || s.Transit.AuthRole != "sealing" || s.TSA.Timeout != 1500*time.Millisecond ||
		s.TSA.MaxClockSkew != 2*time.Minute || s.Pades.SealTimeout != 9*time.Second || s.Augment.Retries != 0 || s.Augment.MaxBytes != 2097152 || len(s.PadesOptions) != 4 ||
		len(s.Warnings) != 0 || len(s.Verify.TSA[seal.TSAPlatform].PolicyOIDs) != 3 || s.Verify.TSA[seal.TSAPlatform].PolicyOIDs[0] != e.tsa.Policy ||
		s.Verify.SigningBundle == nil || s.TSATrust[seal.TSAPlatform].Bundle == nil {
		t.Fatalf("%+v", s)
	}

	// The settings build a working library, and a seal verifies with the verifier options.
	keys, err := transit.New(s.Transit, transit.WithSigningBundle(s.Pades.SigningBundle))
	if err != nil {
		t.Fatal(err)
	}
	ac, err := augment.New(s.Augment)
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := pades.New(keys, keys, ac, s.Pades, s.PadesOptions...)
	if err != nil {
		t.Fatal(err)
	}
	got, err := sealer.SealPDF(context.Background(), tenantT, approval(t))
	if err != nil {
		t.Fatal(err)
	}
	v, err := pades.NewVerifier(keys, s.Verify)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.VerifyPDF(context.Background(), tenantT, got.KeyVersion, got.PDF); err != nil {
		t.Fatal(err)
	}

	// The legacy single bundle file is accepted, with a warning.
	legacy := env{}
	for k, v := range base {
		legacy[k] = v
	}
	delete(legacy, "TSA_TRUST_BUNDLE_ROOTS_FILE")
	delete(legacy, "TSA_TRUST_BUNDLE_INTERMEDIATES_FILE")
	legacy["TSA_TRUST_BUNDLE_FILE"] = pemFile(t, "l.pem", e.ca.Root)
	if s, err = config.FromLookup(legacy.lookup); err != nil || len(s.Warnings) != 1 || !strings.Contains(s.Warnings[0], "deprecated") {
		t.Fatalf("legacy: %+v %v", s, err)
	}
	legacy["TSA_TRUST_BUNDLE_ROOTS_FILE"] = base["TSA_TRUST_BUNDLE_ROOTS_FILE"]
	if s, err = config.FromLookup(legacy.lookup); err != nil || len(s.Warnings) != 1 || !strings.Contains(s.Warnings[0], "ignored") {
		t.Fatalf("both: %+v %v", s, err)
	}

	// Refusals name the variable and not the value.
	for name, mod := range map[string]func(env){
		"TSA_TIMEOUT":                     func(m env) { m["TSA_TIMEOUT"] = "SECRETVALUE" },
		"TRANSIT_RETRIES":                 func(m env) { m["TRANSIT_RETRIES"] = "SECRETVALUE" },
		"TSA_MESH_MTLS":                   func(m env) { m["TSA_MESH_MTLS"] = "SECRETVALUE" },
		"AUGMENTER_URL":                   func(m env) { delete(m, "AUGMENTER_URL") },
		"TSA_TRUST_BUNDLE_ROOTS_FILE":     func(m env) { delete(m, "TSA_TRUST_BUNDLE_ROOTS_FILE") },
		"SEALING_TRUST_BUNDLE_ROOTS_FILE": func(m env) { m["SEALING_TRUST_BUNDLE_ROOTS_FILE"] = "/nonexistent/SECRETVALUE.pem" },
		// A missing signing bundle is a startup error, not a silent skip of the signer chain (delta #57).
		"SEALING_TRUST_BUNDLE_ROOTS_FILE is required": func(m env) { delete(m, "SEALING_TRUST_BUNDLE_ROOTS_FILE") },
	} {
		m := env{}
		for k, v := range base {
			m[k] = v
		}
		mod(m)
		_, err := config.FromLookup(m.lookup)
		if !errors.Is(err, sealerr.ErrConfig) || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The explicit opt-out is accepted, with a warning, and reaches both options.
	local := env{}
	for k, v := range base {
		local[k] = v
	}
	delete(local, "SEALING_TRUST_BUNDLE_ROOTS_FILE")
	delete(local, "SEALING_TRUST_BUNDLE_INTERMEDIATES_FILE")
	local["SEALING_ALLOW_NO_SIGNING_BUNDLE"] = "true"
	if s, err = config.FromLookup(local.lookup); err != nil || !s.Pades.AllowNoSigningBundle || !s.Verify.AllowNoSigningBundle || s.Verify.SigningBundle != nil ||
		len(s.Warnings) != 1 || !strings.Contains(s.Warnings[0], "SEALING_ALLOW_NO_SIGNING_BUNDLE") {
		t.Fatalf("opt-out: %+v %v", s, err)
	}
	// Several problems are reported together; an empty variable counts as unset.
	_, err = config.FromLookup(env{"TSA_TIMEOUT": "x", "TRANSIT_RETRIES": "y", "AUGMENTER_URL": " "}.lookup)
	if err == nil || !strings.Contains(err.Error(), "TSA_TIMEOUT") || !strings.Contains(err.Error(), "TRANSIT_RETRIES") || !strings.Contains(err.Error(), "AUGMENTER_URL") {
		t.Fatalf("%v", err)
	}
}

// The unserved constructors the end-to-end stack uses: URLs carry the public
// base, the handlers answer, and a token from the TSA verifies.
func TestSealtest_Unserved(t *testing.T) {
	t.Parallel()
	ca := sealtest.NewCAAt(t, "http://pki.example:8081/")
	if ca.RevocationURL != "http://pki.example:8081" {
		t.Fatal(ca.RevocationURL)
	}
	if len(ca.Root.Cert.IssuingCertificateURL) != 0 && !strings.HasPrefix(ca.TSAIntermediate.Cert.OCSPServer[0], "http://pki.example:8081/") {
		t.Fatal("AIA does not use the public URL")
	}
	rec := httptest.NewRecorder()
	ca.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ocsp/root", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("before NewRevocation: %d", rec.Code)
	}
	sealtest.NewRevocation(t, ca)
	rec = httptest.NewRecorder()
	ca.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ca/root.cer", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("after NewRevocation: %d", rec.Code)
	}
	srv := sealtest.NewTSAUnserved(t, ca)
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)
	c, err := tsa.New(tsa.Config{URL: hs.URL, Bundle: ca.TSABundle, PolicyOID: srv.Policy})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.Stamp(context.Background(), []byte("sig")); err != nil {
		t.Fatal(err)
	}
}
