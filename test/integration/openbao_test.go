//go:build integration

package integration

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/augment"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/pades"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/seal"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealtest"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/transit"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/tsa"
)

// The suite drives a real OpenBao dev server in a container (LLD §14.2) through
// the docker CLI, so it needs no module beyond §3.1. Set SEALING_OPENBAO_IMAGE to
// change the image.

const (
	rootToken = "integration-root-token"
	mount     = "transit-sealing"
	keyTpl    = "tenant-{tenant_id}-sealing"
	chainTpl  = "kv/data/tenants/{tenant_id}/sealing-chain"
)

type bao struct {
	t    *testing.T
	id   string // container id: the only container this test stops
	addr string
	ca   *sealtest.CA
	mu   sync.Mutex
	pems map[uuid.UUID]map[string]string // KV contents we wrote, version -> chain
}

func image() string {
	if v := os.Getenv("SEALING_OPENBAO_IMAGE"); v != "" {
		return v
	}
	return "openbao/openbao:2.7.3"
}

func docker(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("docker", args...).CombinedOutput() //nolint:gosec // test helper running the docker CLI with fixed arguments
	if err != nil {
		t.Skipf("docker %s: %v: %s", args[0], err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out))
}

func startBao(t *testing.T) *bao {
	t.Helper()
	id := docker(t, "run", "-d", "--rm", "-p", "127.0.0.1::8200", "-e", "BAO_DEV_ROOT_TOKEN_ID="+rootToken,
		"-e", "BAO_DEV_LISTEN_ADDRESS=0.0.0.0:8200", image(), "server", "-dev")
	b := &bao{t: t, id: id, ca: sealtest.NewCA(t), pems: map[uuid.UUID]map[string]string{}}
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", id).Run() }) //nolint:gosec // id is the container this test started
	port := docker(t, "port", id, "8200/tcp")
	b.addr = "http://" + strings.TrimSpace(strings.Split(port, "\n")[0])
	if i := strings.Index(b.addr, "0.0.0.0"); i >= 0 {
		b.addr = strings.Replace(b.addr, "0.0.0.0", "127.0.0.1", 1)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		if _, code := b.api(http.MethodGet, "sys/health", nil); code == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("OpenBao did not become ready")
		}
		time.Sleep(200 * time.Millisecond)
	}
	b.must(http.MethodPost, "sys/mounts/"+mount, map[string]any{"type": "transit"})
	b.must(http.MethodPost, "sys/mounts/kv", map[string]any{"type": "kv", "options": map[string]string{"version": "2"}})
	return b
}

func (b *bao) api(method, path string, body any) ([]byte, int) {
	b.t.Helper()
	var r io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		r = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, b.addr+"/v1/"+path, r)
	req.Header.Set("X-Vault-Token", rootToken)
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return nil, 0
	}
	defer func() { _ = resp.Body.Close() }()
	out, _ := io.ReadAll(resp.Body)
	return out, resp.StatusCode
}

func (b *bao) must(method, path string, body any) []byte {
	b.t.Helper()
	out, code := b.api(method, path, body)
	if code < 200 || code > 299 {
		b.t.Fatalf("%s %s: %d %s", method, path, code, out)
	}
	return out
}

func keyName(tenant uuid.UUID) string {
	return strings.ReplaceAll(keyTpl, "{tenant_id}", tenant.String())
}

// newTenant creates the tenant's sealing key (version 1) and returns its id.
func (b *bao) newTenant() uuid.UUID {
	b.t.Helper()
	tenant := uuid.New()
	b.must(http.MethodPost, mount+"/keys/"+keyName(tenant), map[string]any{"type": "ecdsa-p256"})
	return tenant
}

func (b *bao) rotate(tenant uuid.UUID) {
	b.t.Helper()
	b.must(http.MethodPost, mount+"/keys/"+keyName(tenant)+"/rotate", nil)
}

func (b *bao) publicKey(tenant uuid.UUID, version int) *ecdsa.PublicKey {
	b.t.Helper()
	out := b.must(http.MethodGet, mount+"/keys/"+keyName(tenant), nil)
	var resp struct {
		Data struct {
			Keys map[string]struct {
				PublicKey string `json:"public_key"`
			} `json:"keys"`
		} `json:"data"`
	}
	if err := json.Unmarshal(out, &resp); err != nil {
		b.t.Fatal(err)
	}
	blk, _ := pem.Decode([]byte(resp.Data.Keys[strconv.Itoa(version)].PublicKey))
	if blk == nil {
		b.t.Fatalf("no public key for version %d", version)
	}
	k, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		b.t.Fatal(err)
	}
	return k.(*ecdsa.PublicKey)
}

// writeChain issues a certificate for the version's key and stores it in KV v2,
// the way Platform's provisioning does.
func (b *bao) writeChain(tenant uuid.UUID, version int, lo sealtest.LeafOptions) {
	b.t.Helper()
	leaf := b.ca.IssueSealingLeaf(b.t, b.publicKey(tenant, version), lo)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.pems[tenant] == nil {
		b.pems[tenant] = map[string]string{}
	}
	b.pems[tenant][strconv.Itoa(version)] = string(leaf.PEM) + string(b.ca.SealingIntermediate.PEM)
	b.must(http.MethodPost, strings.ReplaceAll(chainTpl, "{tenant_id}", tenant.String()), map[string]any{"data": b.pems[tenant]})
}

type stack struct {
	*bao
	keys   *transit.Client
	tsa    *sealtest.TSA
	stamp  *tsa.Client
	pdf    *pades.PDFSealer
	verify *pades.Verifier
}

func newStack(t *testing.T) *stack {
	t.Helper()
	b := startBao(t)
	srv := sealtest.NewTSA(t, b.ca)
	sealtest.NewRevocation(t, b.ca)
	aug := sealtest.NewAugmenter(t, b.ca)
	tok := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte(rootToken), 0o600); err != nil {
		t.Fatal(err)
	}
	keys, err := transit.New(transit.Config{
		Addr: b.addr, Mount: mount, SealingKeyTemplate: keyTpl, ChainPathTemplate: chainTpl, TokenFile: tok, Timeout: 5 * time.Second,
	}, transit.WithSigningBundle(b.ca.SigningBundle))
	if err != nil {
		t.Fatal(err)
	}
	stamp, err := tsa.New(tsa.Config{URL: srv.URL, Bundle: b.ca.TSABundle, PolicyOID: srv.Policy})
	if err != nil {
		t.Fatal(err)
	}
	ac, err := augment.New(augment.Config{URL: aug.URL})
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := pades.New(keys, keys, ac, pades.Config{TSAURL: srv.URL, TSAPolicyOID: srv.Policy, TSABundle: b.ca.TSABundle, SigningBundle: b.ca.SigningBundle})
	if err != nil {
		t.Fatal(err)
	}
	v, err := pades.NewVerifier(keys, pades.VerifyOptions{
		TSA:           map[seal.TSAProfile]seal.TSATrust{seal.TSAPlatform: {Bundle: b.ca.TSABundle, PolicyOIDs: []string{srv.Policy}}},
		SigningBundle: b.ca.SigningBundle,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &stack{bao: b, keys: keys, tsa: srv, stamp: stamp, pdf: sealer, verify: v}
}

func (s *stack) sealPDF(tenant uuid.UUID) (pades.PDFSealed, error) {
	return s.pdf.SealPDF(context.Background(), tenant, pades.PDFSeal{
		PDF: sealtest.NewPDF(s.t), SignerName: "approver", Location: "dept", Attributes: map[string]string{"k": "v"},
	})
}

func (s *stack) verifyOpts() seal.VerifyOptions {
	return seal.VerifyOptions{TSA: map[seal.TSAProfile]seal.TSATrust{seal.TSAPlatform: {Bundle: s.ca.TSABundle, PolicyOIDs: []string{s.tsa.Policy}}}}
}

// Record seal and verify against a real transit key.
func TestOpenBao_RecordSealAndVerify(t *testing.T) {
	s := newStack(t)
	tenant := s.newTenant()
	s.writeChain(tenant, 1, sealtest.LeafOptions{})
	ctx := context.Background()
	rs, err := seal.NewRecordSealer(s.keys, s.stamp)
	if err != nil {
		t.Fatal(err)
	}
	sl, err := rs.Record(ctx, tenant, map[string]any{"deliverable": 7, "state": "approved"})
	if err != nil {
		t.Fatal(err)
	}
	if sl.KeyVersion != 1 {
		t.Fatalf("version %d", sl.KeyVersion)
	}
	v, err := seal.NewVerifier(s.keys, s.verifyOpts())
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Verify(ctx, tenant, sl); err != nil {
		t.Fatal(err)
	}
	// A changed signature is refused: the verifier does not trust OpenBao's word alone.
	sl.Signature[len(sl.Signature)-1] ^= 1
	if err := v.Verify(ctx, tenant, sl); !errors.Is(err, sealerr.ErrVerification) {
		t.Fatalf("tampered seal: %v", err)
	}
}

// PDF seal (fake augmenter) and VerifyPDF with a real key; certificate states.
func TestOpenBao_PDFSealAndVerify(t *testing.T) {
	s := newStack(t)
	tenant := s.newTenant()
	if _, err := s.sealPDF(tenant); sealerr.ReasonOf(err) != sealerr.ReasonNoChain {
		t.Fatalf("no chain yet: %v", err)
	}
	s.writeChain(tenant, 1, sealtest.LeafOptions{})
	got, err := s.sealPDF(tenant)
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.verify.VerifyPDF(context.Background(), tenant, got.KeyVersion, got.PDF)
	if err != nil || res.Level != pades.LevelBLT || res.SignerName != "approver" {
		t.Fatalf("%+v %v", res, err)
	}

	expired := s.newTenant()
	s.writeChain(expired, 1, sealtest.LeafOptions{NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-24 * time.Hour)})
	if _, err := s.sealPDF(expired); sealerr.ReasonOf(err) != sealerr.ReasonCertExpired || !errors.Is(err, sealerr.ErrSealingUnavailable) {
		t.Fatalf("expired certificate: %v", err)
	}
}

// Rotation: an old seal verifies against its version, a new one uses the new
// version, and before the new chain exists PDF seals keep the previous version.
func TestOpenBao_Rotation(t *testing.T) {
	s := newStack(t)
	tenant := s.newTenant()
	s.writeChain(tenant, 1, sealtest.LeafOptions{})
	ctx := context.Background()
	first, err := s.sealPDF(tenant)
	if err != nil {
		t.Fatal(err)
	}
	rs, _ := seal.NewRecordSealer(s.keys, s.stamp)
	rec1, err := rs.Record(ctx, tenant, map[string]any{"n": 1})
	if err != nil {
		t.Fatal(err)
	}

	s.rotate(tenant) // version 2 is current, no certificate yet
	during, err := s.sealPDF(tenant)
	if err != nil || during.KeyVersion != 1 {
		t.Fatalf("during rotation: %d %v", during.KeyVersion, err)
	}
	s.writeChain(tenant, 2, sealtest.LeafOptions{})
	after, err := s.sealPDF(tenant)
	if err != nil || after.KeyVersion != 2 {
		t.Fatalf("after the chain: %d %v", after.KeyVersion, err)
	}
	rec2, err := rs.Record(ctx, tenant, map[string]any{"n": 2})
	if err != nil || rec2.KeyVersion != 2 {
		t.Fatalf("record after rotation: %+v %v", rec2, err)
	}
	v, _ := seal.NewVerifier(s.keys, s.verifyOpts())
	for _, r := range []seal.Seal{rec1, rec2} {
		if err := v.Verify(ctx, tenant, r); err != nil {
			t.Fatalf("version %d: %v", r.KeyVersion, err)
		}
	}
	for _, p := range []pades.PDFSealed{first, during, after} {
		if _, err := s.verify.VerifyPDF(ctx, tenant, p.KeyVersion, p.PDF); err != nil {
			t.Fatalf("pdf version %d: %v", p.KeyVersion, err)
		}
	}
}

// Outages: OpenBao stopped is retryable and is not a verification failure, and
// the archive key source verifies with OpenBao down.
func TestOpenBao_OutageAndArchive(t *testing.T) {
	s := newStack(t)
	tenant := s.newTenant()
	s.writeChain(tenant, 1, sealtest.LeafOptions{})
	ctx := context.Background()
	rs, _ := seal.NewRecordSealer(s.keys, s.stamp)
	sl, err := rs.Record(ctx, tenant, map[string]any{"n": 1})
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(s.publicKey(tenant, 1))
	archive, err := transit.NewArchiveKeySource(fstest.MapFS{
		tenant.String() + "/1.pem": {Data: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})},
	})
	if err != nil {
		t.Fatal(err)
	}

	docker(t, "stop", "-t", "1", s.id)
	if _, err := rs.Record(ctx, tenant, map[string]any{"n": 2}); !errors.Is(err, sealerr.ErrSealingUnavailable) || !sealerr.IsRetryable(err) {
		t.Fatalf("record during an outage: %v", err)
	}
	if _, err := s.sealPDF(tenant); !errors.Is(err, sealerr.ErrSealingUnavailable) {
		t.Fatalf("pdf during an outage: %v", err)
	}
	live, _ := seal.NewVerifier(s.keys, s.verifyOpts())
	if err := live.Verify(ctx, tenant, sl); sealerr.ReasonOf(err) != sealerr.ReasonKeyUnavailable || !sealerr.IsRetryable(err) {
		t.Fatalf("verify during an outage must be key_unavailable: %v", err)
	}
	offline, _ := seal.NewVerifier(archive, s.verifyOpts())
	if err := offline.Verify(ctx, tenant, sl); err != nil {
		t.Fatalf("offline verification: %v", err)
	}
}
