//go:build e2e

// Package e2e runs the library against the compose stack of docker-compose.yaml at the repository root: a real
// OpenBao, the real platform-pades-augmenter (EU DSS) and the Sigstore timestamp
// authority and the test PKI (LLD §14.2). It is started and stopped by TestMain.
package e2e

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealing"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealtest"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/transit"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/trust"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/tsa"
)

const (
	rootToken = "e2e-root-token" //nolint:gosec // fixed dev token of a throwaway container
	mount     = "transit-sealing"
	keyTpl    = "tenant-{tenant_id}-sealing"
	chainTpl  = "kv/data/tenants/{tenant_id}/sealing-chain"
)

var (
	workDir, project                     string
	baoURL, pkiURL, tsaURL, augURL, augM string
	skipReason                           string
	stack                                *lib
)

type lib struct {
	keys   *transit.Client
	stamp  *tsa.Client
	record *seal.RecordSealer
	pdf    *pades.PDFSealer
	verify *pades.Verifier
	recVer *seal.Verifier
	tsaOID string
}

func TestMain(m *testing.M) {
	code := 1
	defer func() { os.Exit(code) }()
	if err := up(); err != nil {
		if skipReason != "" {
			fmt.Fprintln(os.Stderr, "e2e skipped:", skipReason)
			code = 0
			down()
			return
		}
		fmt.Fprintln(os.Stderr, "e2e setup failed:", err)
		down()
		return
	}
	code = m.Run()
	down()
}

func sh(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...) //nolint:gosec // test harness: fixed commands
	cmd.Env = append(os.Environ(), "E2E_DIR="+workDir, "E2E_PROJECT="+project)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func compose(args ...string) (string, error) {
	return sh("docker", append([]string{"compose", "-f", "../../docker-compose.yaml", "-p", project}, args...)...)
}

func hostPort(service string, port int) (string, error) {
	out, err := compose("port", service, strconv.Itoa(port))
	if err != nil {
		return "", fmt.Errorf("port %s: %w: %s", service, err, out)
	}
	i := strings.LastIndex(out, ":")
	if i < 0 {
		return "", fmt.Errorf("port %s: %q", service, out)
	}
	return "127.0.0.1:" + out[i+1:], nil
}

func up() error {
	if _, err := sh("docker", "info"); err != nil {
		skipReason = "docker is not available"
		return err
	}
	image := os.Getenv("AUGMENTER_IMAGE")
	if image == "" {
		image = "ghcr.io/bcbp-solutions-fzc-llc/platform-pades-augmenter:latest"
	}
	if _, err := sh("docker", "image", "inspect", image); err != nil {
		// Not present locally: pull it (the published image is linux/amd64 only).
		if _, perr := sh("docker", "pull", "--platform", "linux/amd64", image); perr != nil {
			skipReason = "augmenter image " + image + " is not present and could not be pulled (see README.md)"
			return perr
		}
	}
	var err error
	if err = os.MkdirAll(".run", 0o755); err != nil { //nolint:gosec // test scratch directory
		return err
	}
	if workDir, err = os.MkdirTemp(".run", "stack-"); err != nil {
		return err
	}
	workDir, _ = filepath.Abs(workDir)
	// MkdirTemp makes the directory 0700. The containers mount it and the
	// augmenter runs as a non-root user: on Linux (a CI runner) it could not
	// traverse a 0700 directory and failed with "file not readable:
	// /e2e/pki/root.pem". Docker Desktop on macOS hides this.
	if err = os.Chmod(workDir, 0o755); err != nil { //nolint:gosec // throwaway test directory read by containers
		return err
	}
	project = "sealing-e2e-" + strings.ToLower(uuid.NewString()[:8])
	if err = os.Mkdir(filepath.Join(workDir, "pki"), 0o755); err != nil { //nolint:gosec // read by containers
		return err
	}
	arch, _ := sh("docker", "info", "--format", "{{.Architecture}}")
	goarch := map[string]string{"aarch64": "arm64", "arm64": "arm64", "x86_64": "amd64", "amd64": "amd64"}[arch]
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	build := exec.Command("go", "build", "-o", filepath.Join(workDir, "pkisrv"), "./pkisrv") //nolint:gosec // fixed arguments
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+goarch, "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		return fmt.Errorf("build pkisrv: %w: %s", err, out)
	}
	if out, err := compose("up", "-d", "--wait", "--wait-timeout", "120", "pki", "openbao"); err != nil {
		return fmt.Errorf("compose up: %w: %s", err, out)
	}
	if out, err := compose("up", "-d", "augmenter", "tsa"); err != nil {
		return fmt.Errorf("compose up augmenter: %w: %s", err, out)
	}
	for _, p := range []struct {
		dst     *string
		service string
		port    int
		scheme  string
	}{{&baoURL, "openbao", 8200, "http://"}, {&pkiURL, "pki", 8081, "http://"}, {&tsaURL, "tsa", 3000, "http://"}, {&augURL, "augmenter", 8080, "http://"}, {&augM, "augmenter", 9090, "http://"}} {
		hp, err := hostPort(p.service, p.port)
		if err != nil {
			return err
		}
		*p.dst = p.scheme + hp
	}
	if err = waitFor(augM+"/readyz", 90*time.Second); err != nil {
		logs, _ := compose("logs", "--tail", "40", "augmenter")
		return fmt.Errorf("augmenter not ready: %w\n%s", err, logs)
	}
	baoDo(nil, http.MethodPost, "sys/mounts/"+mount, map[string]any{"type": "transit"})
	baoDo(nil, http.MethodPost, "sys/mounts/kv", map[string]any{"type": "kv", "options": map[string]string{"version": "2"}})
	stack, err = newLib()
	return err
}

func down() {
	if project != "" {
		_, _ = compose("down", "-v", "--remove-orphans", "--timeout", "2")
	}
	if workDir != "" {
		_ = os.RemoveAll(workDir)
	}
}

func waitFor(url string, d time.Duration) error {
	deadline := time.Now().Add(d)
	for {
		resp, err := http.Get(url) //nolint:gosec,noctx // local test endpoint
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s did not answer 200 in %s", url, d)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func newLib() (*lib, error) {
	pki := filepath.Join(workDir, "pki")
	tsaBundle, err := trust.LoadBundle(filepath.Join(pki, "root.pem"), filepath.Join(pki, "tsa-intermediate.pem"))
	if err != nil {
		return nil, err
	}
	signing, err := trust.LoadBundle(filepath.Join(pki, "root.pem"), filepath.Join(pki, "sealing-intermediate.pem"))
	if err != nil {
		return nil, err
	}
	oid, err := os.ReadFile(filepath.Join(pki, "policy")) //nolint:gosec // path inside the test work directory
	if err != nil {
		return nil, err
	}
	tok := filepath.Join(workDir, "bao-token")
	if err := os.WriteFile(tok, []byte(rootToken), 0o600); err != nil {
		return nil, err
	}
	keys, err := transit.New(transit.Config{
		Addr: baoURL, Mount: mount, SealingKeyTemplate: keyTpl, ChainPathTemplate: chainTpl, TokenFile: tok, Timeout: 2 * time.Second,
	}, transit.WithSigningBundle(signing))
	if err != nil {
		return nil, err
	}
	stamp, err := tsa.New(tsa.Config{URL: tsaURL + "/api/v1/timestamp", Bundle: tsaBundle, PolicyOID: string(oid), Timeout: 3 * time.Second})
	if err != nil {
		return nil, err
	}
	ac, err := augment.New(augment.Config{URL: augURL + "/v1/extend", Timeout: 3 * time.Second})
	if err != nil {
		return nil, err
	}
	pdf, err := pades.New(keys, keys, ac, pades.Config{TSAURL: tsaURL + "/api/v1/timestamp", TSAPolicyOID: string(oid), TSABundle: tsaBundle, SigningBundle: signing})
	if err != nil {
		return nil, err
	}
	trustTSA := map[seal.TSAProfile]seal.TSATrust{seal.TSAPlatform: {Bundle: tsaBundle, PolicyOIDs: []string{string(oid)}}}
	v, err := pades.NewVerifier(keys, pades.VerifyOptions{TSA: trustTSA, SigningBundle: signing})
	if err != nil {
		return nil, err
	}
	rec, err := seal.NewRecordSealer(keys, stamp)
	if err != nil {
		return nil, err
	}
	rv, err := seal.NewVerifier(keys, seal.VerifyOptions{TSA: trustTSA})
	if err != nil {
		return nil, err
	}
	return &lib{keys: keys, stamp: stamp, record: rec, pdf: pdf, verify: v, recVer: rv, tsaOID: string(oid)}, nil
}

// baoDo calls OpenBao's HTTP API with the root token (the provisioning role).
func baoDo(t *testing.T, method, path string, body any) []byte {
	var r io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		r = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, baoURL+"/v1/"+path, r) //nolint:noctx // local test endpoint
	req.Header.Set("X-Vault-Token", rootToken)
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		if t != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		return nil
	}
	defer func() { _ = resp.Body.Close() }()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode > 299 && t != nil {
		t.Fatalf("%s %s: %d %s", method, path, resp.StatusCode, out)
	}
	return out
}

type tenant struct {
	id     uuid.UUID
	chains map[string]string
	serial map[int]string
}

func keyName(id uuid.UUID) string { return strings.ReplaceAll(keyTpl, "{tenant_id}", id.String()) }

func newTenant(t *testing.T) *tenant {
	t.Helper()
	tn := &tenant{id: uuid.New(), chains: map[string]string{}, serial: map[int]string{}}
	baoDo(t, http.MethodPost, mount+"/keys/"+keyName(tn.id), map[string]any{"type": "ecdsa-p256"})
	return tn
}

func (tn *tenant) rotate(t *testing.T) {
	t.Helper()
	baoDo(t, http.MethodPost, mount+"/keys/"+keyName(tn.id)+"/rotate", nil)
}

func (tn *tenant) publicPEM(t *testing.T, version int) []byte {
	t.Helper()
	var resp struct {
		Data struct {
			Keys map[string]struct {
				PublicKey string `json:"public_key"`
			} `json:"keys"`
		} `json:"data"`
	}
	if err := json.Unmarshal(baoDo(t, http.MethodGet, mount+"/keys/"+keyName(tn.id), nil), &resp); err != nil {
		t.Fatal(err)
	}
	k, ok := resp.Data.Keys[strconv.Itoa(version)]
	if !ok {
		t.Fatalf("no version %d", version)
	}
	return []byte(k.PublicKey)
}

// provision has the test PKI issue a sealing certificate for the key version and
// stores the chain in KV, as Platform's provisioning does.
func (tn *tenant) provision(t *testing.T, version int, expired bool) {
	t.Helper()
	q := ""
	if expired {
		q = "?expired=1"
	}
	resp, err := http.Post(pkiURL+"/issue/sealing"+q, "application/x-pem-file", bytes.NewReader(tn.publicPEM(t, version))) //nolint:noctx // local test endpoint
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	chain, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("issue: %d %s", resp.StatusCode, chain)
	}
	tn.serial[version] = resp.Header.Get("X-Serial")
	tn.chains[strconv.Itoa(version)] = string(chain)
	baoDo(t, http.MethodPost, strings.ReplaceAll(chainTpl, "{tenant_id}", tn.id.String()), map[string]any{"data": tn.chains})
}

func (tn *tenant) revoke(t *testing.T, version int) {
	t.Helper()
	resp, err := http.Post(pkiURL+"/revoke?serial="+tn.serial[version], "text/plain", nil) //nolint:noctx // local test endpoint
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke: %d", resp.StatusCode)
	}
}

func httpGet(t *testing.T, url string) string {
	t.Helper()
	resp, err := http.Get(url) //nolint:gosec,noctx // local test endpoint
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

func sealPDF(t *testing.T, tn *tenant) (pades.PDFSealed, error) {
	t.Helper()
	return stack.pdf.SealPDF(context.Background(), tn.id, pades.PDFSeal{
		PDF: sealtest.NewPDF(t), SignerName: "approver-uuid", Location: "department-uuid",
		Attributes: map[string]string{"role_level": "2"},
	})
}

func wantKind(t *testing.T, err error, kind error, reason string) {
	t.Helper()
	if !errors.Is(err, kind) || sealerr.ReasonOf(err) != reason {
		t.Fatalf("want %v / %q, got %v", kind, reason, err)
	}
}

func pause(t *testing.T, service string) {
	t.Helper()
	if out, err := compose("pause", service); err != nil {
		t.Fatalf("pause %s: %v: %s", service, err, out)
	}
	t.Cleanup(func() { _, _ = compose("unpause", service) })
}

func unpause(t *testing.T, service string) {
	t.Helper()
	if out, err := compose("unpause", service); err != nil {
		t.Fatalf("unpause %s: %v: %s", service, err, out)
	}
}

// A sealed PDF goes through real OpenBao, the real EU DSS augmenter and the
// verifier, and comes out PAdES-B-LT.
func TestE2E_SealPDFThroughRealAugmenter(t *testing.T) {
	tn := newTenant(t)
	tn.provision(t, 1, false)
	got, err := sealPDF(t, tn)
	if err != nil {
		t.Fatal(err)
	}
	if got.Level != pades.LevelBLT || got.KeyVersion != 1 {
		t.Fatalf("%+v", got)
	}
	res, err := stack.verify.VerifyPDF(context.Background(), tn.id, got.KeyVersion, got.PDF)
	if err != nil || res.Level != pades.LevelBLT || res.SignerName != "approver-uuid" || res.Attributes["role_level"] != "2" {
		t.Fatalf("%+v %v", res, err)
	}
	if !bytes.Contains(got.PDF, []byte("/DSS")) || !bytes.Contains(got.PDF, []byte("/VRI")) {
		t.Fatal("no DSS or VRI in the sealed PDF")
	}
	// The extension really came from the augmenter container.
	if m := httpGet(t, augM+"/metrics"); !strings.Contains(m, "platform_pades_augment_") {
		t.Fatal("the augmenter's metrics show no extension")
	}
	// Tampering with the signed revision is caught offline.
	bad := append([]byte(nil), got.PDF...)
	bad[10] ^= 1
	if _, err := stack.verify.VerifyPDF(context.Background(), tn.id, got.KeyVersion, bad); !errors.Is(err, sealerr.ErrVerification) {
		t.Fatalf("tampered PDF: %v", err)
	}
}

func TestE2E_RecordSealAndVerify(t *testing.T) {
	tn := newTenant(t)
	tn.provision(t, 1, false)
	ctx := context.Background()
	sl, err := stack.record.Record(ctx, tn.id, map[string]any{"deliverable": 7, "state": "approved"})
	if err != nil {
		t.Fatal(err)
	}
	if err := stack.recVer.Verify(ctx, tn.id, sl); err != nil {
		t.Fatal(err)
	}
	anchor, err := stack.stamp.Anchor(ctx, bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if err := stack.recVer.VerifyAnchor(ctx, bytes.Repeat([]byte{7}, 32), anchor); err != nil {
		t.Fatal(err)
	}
}

func TestE2E_Rotation(t *testing.T) {
	tn := newTenant(t)
	tn.provision(t, 1, false)
	ctx := context.Background()
	first, err := sealPDF(t, tn)
	if err != nil {
		t.Fatal(err)
	}
	tn.rotate(t) // version 2 is current; its certificate is not written yet
	during, err := sealPDF(t, tn)
	if err != nil || during.KeyVersion != 1 {
		t.Fatalf("during rotation: %d %v", during.KeyVersion, err)
	}
	tn.provision(t, 2, false)
	after, err := sealPDF(t, tn)
	if err != nil || after.KeyVersion != 2 {
		t.Fatalf("after the chain: %d %v", after.KeyVersion, err)
	}
	for _, p := range []pades.PDFSealed{first, during, after} {
		if _, err := stack.verify.VerifyPDF(ctx, tn.id, p.KeyVersion, p.PDF); err != nil {
			t.Fatalf("version %d: %v", p.KeyVersion, err)
		}
	}
}

// Certificate states: expired is refused by the library before signing; revoked
// is found by the real augmenter through the OCSP responder.
func TestE2E_CertificateStates(t *testing.T) {
	expired := newTenant(t)
	expired.provision(t, 1, true)
	got, err := sealPDF(t, expired)
	if got.PDF != nil {
		t.Fatal("output from an expired certificate")
	}
	wantKind(t, err, sealerr.ErrSealingUnavailable, sealerr.ReasonCertExpired)

	revoked := newTenant(t)
	revoked.provision(t, 1, false)
	revoked.revoke(t, 1)
	got, err = sealPDF(t, revoked)
	if got.PDF != nil || got.KeyVersion != 0 {
		t.Fatalf("output for a revoked certificate: %+v", got)
	}
	wantKind(t, err, sealerr.ErrSealingUnavailable, sealerr.ReasonCertRevoked)
}

func TestE2E_Probe(t *testing.T) {
	tn := newTenant(t)
	tn.provision(t, 1, false)
	if err := sealing.Probe(context.Background(), sealing.ProbeTargets{Transit: stack.keys, ProbeTenant: tn.id, TSA: stack.stamp}); err != nil {
		t.Fatal(err)
	}
}

// Outages write nothing, say which dependency failed, and recover.
func TestE2E_Outages(t *testing.T) {
	tn := newTenant(t)
	tn.provision(t, 1, false)

	pause(t, "augmenter")
	got, err := sealPDF(t, tn)
	if got.PDF != nil {
		t.Fatal("output while the augmenter is down")
	}
	if !errors.Is(err, sealerr.ErrRevocationUnavailable) || !sealerr.IsRetryable(err) {
		t.Fatalf("augmenter outage: %v", err)
	}
	unpause(t, "augmenter")
	if _, err := sealPDF(t, tn); err != nil {
		t.Fatalf("after the augmenter returns: %v", err)
	}

	pause(t, "tsa")
	got, err = sealPDF(t, tn)
	if got.PDF != nil || !errors.Is(err, sealerr.ErrTimestampUnavailable) {
		t.Fatalf("TSA outage: %v", err)
	}
	if err := sealing.Probe(context.Background(), sealing.ProbeTargets{TSA: stack.stamp}); !errors.Is(err, sealerr.ErrTimestampUnavailable) {
		t.Fatalf("probe during a TSA outage: %v", err)
	}
	unpause(t, "tsa")

	pause(t, "openbao")
	got, err = sealPDF(t, tn)
	if got.PDF != nil || !errors.Is(err, sealerr.ErrSealingUnavailable) || !sealerr.IsRetryable(err) {
		t.Fatalf("OpenBao outage: %v", err)
	}
	unpause(t, "openbao")
	if _, err := sealPDF(t, tn); err != nil {
		t.Fatalf("after OpenBao returns: %v", err)
	}
}

// Evidence made while everything was up verifies with every service stopped,
// from archived keys alone (§5.3, SL-OQ-16).
func TestE2E_OfflineVerification(t *testing.T) {
	tn := newTenant(t)
	tn.provision(t, 1, false)
	ctx := context.Background()
	pdf, err := sealPDF(t, tn)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := stack.record.Record(ctx, tn.id, map[string]any{"n": 1})
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(tn.publicPEM(t, 1))
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(pub.(*ecdsa.PublicKey))
	archive, err := transit.NewArchiveKeySource(fstest.MapFS{
		tn.id.String() + "/1.pem": {Data: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})},
	})
	if err != nil {
		t.Fatal(err)
	}
	pki := filepath.Join(workDir, "pki")
	tsaBundle, _ := trust.LoadBundle(filepath.Join(pki, "root.pem"), filepath.Join(pki, "tsa-intermediate.pem"))
	signing, _ := trust.LoadBundle(filepath.Join(pki, "root.pem"), filepath.Join(pki, "sealing-intermediate.pem"))
	trustTSA := map[seal.TSAProfile]seal.TSATrust{seal.TSAPlatform: {Bundle: tsaBundle, PolicyOIDs: []string{stack.tsaOID}}}

	for _, s := range []string{"openbao", "augmenter", "pki", "tsa"} {
		pause(t, s)
	}
	pv, err := pades.NewVerifier(archive, pades.VerifyOptions{TSA: trustTSA, SigningBundle: signing})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pv.VerifyPDF(ctx, tn.id, 1, pdf.PDF); err != nil {
		t.Fatalf("offline VerifyPDF: %v", err)
	}
	rv, _ := seal.NewVerifier(archive, seal.VerifyOptions{TSA: trustTSA})
	if err := rv.Verify(ctx, tn.id, rec); err != nil {
		t.Fatalf("offline Verify: %v", err)
	}
	// The live key source cannot verify now, and says so as an outage.
	if err := stack.recVer.Verify(ctx, tn.id, rec); sealerr.ReasonOf(err) != sealerr.ReasonKeyUnavailable || !sealerr.IsRetryable(err) {
		t.Fatalf("live verify during an outage: %v", err)
	}
}

// The augmenter's refusal of a revocation is visible in its own metrics as a failure with code "revoked", not as an
// error: the signal Platform alerts on separately from outages (augmenter LLD §12.2, delta D9).
func TestE2E_AugmenterReportsRevocationAsFailure(t *testing.T) {
	tn := newTenant(t)
	tn.provision(t, 1, false)
	tn.revoke(t, 1)
	if _, err := sealPDF(t, tn); !errors.Is(err, sealerr.ErrSealingUnavailable) {
		t.Fatalf("revoked sealing certificate: %v", err)
	}
	var line string
	for _, l := range strings.Split(httpGet(t, augM+"/metrics"), "\n") {
		if strings.HasPrefix(l, "platform_pades_augment_requests_total{") && strings.Contains(l, `code="revoked"`) {
			line = l
		}
	}
	if line == "" || !strings.Contains(line, `outcome="failure"`) {
		t.Fatalf("no failure/revoked counter on the augmenter: %q", line)
	}
}

// Several tenants seal at once through one augmenter (below its concurrency limit): every result is a verified B-LT.
func TestE2E_ConcurrentSeals(t *testing.T) {
	const n = 6
	tenants := make([]*tenant, n)
	for i := range tenants {
		tenants[i] = newTenant(t)
		tenants[i].provision(t, 1, false)
	}
	type outcome struct {
		sealed pades.PDFSealed
		err    error
	}
	results := make([]outcome, n)
	var wg sync.WaitGroup
	for i := range tenants {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i].sealed, results[i].err = stack.pdf.SealPDF(context.Background(), tenants[i].id, pades.PDFSeal{
				PDF: sealtest.NewPDF(t), SignerName: fmt.Sprintf("approver-%d", i), Location: "department-uuid",
			})
		}()
	}
	wg.Wait()
	for i, r := range results {
		if r.err != nil {
			t.Fatalf("seal %d: %v", i, r.err)
		}
		res, err := stack.verify.VerifyPDF(context.Background(), tenants[i].id, r.sealed.KeyVersion, r.sealed.PDF)
		if err != nil || res.Level != pades.LevelBLT || res.SignerName != fmt.Sprintf("approver-%d", i) {
			t.Fatalf("verify %d: %+v %v", i, res, err)
		}
	}
}

// Tender documents are never written to the augmenter's logs or metrics (augmenter LLD §11): seal a PDF that carries
// a marker string, through success, then a refusal, and look for the marker in everything the container prints.
func TestE2E_AugmenterKeepsDocumentContentOut(t *testing.T) {
	const marker = "TENDER-SECRET-MARKER-7f3a9c-01" // the same length as the text it replaces, so the offsets stay valid
	doc := bytes.Replace(sealtest.NewPDF(t), []byte("platform-sealing test document"), []byte(marker), 1)
	if !bytes.Contains(doc, []byte(marker)) {
		t.Fatal("marker not placed")
	}
	ok := newTenant(t)
	ok.provision(t, 1, false)
	if _, err := stack.pdf.SealPDF(context.Background(), ok.id, pades.PDFSeal{PDF: doc, SignerName: "approver-uuid", Location: "department-uuid"}); err != nil {
		t.Fatal(err)
	}
	bad := newTenant(t)
	bad.provision(t, 1, false)
	bad.revoke(t, 1)
	if _, err := stack.pdf.SealPDF(context.Background(), bad.id, pades.PDFSeal{PDF: doc, SignerName: "approver-uuid", Location: "department-uuid"}); err == nil {
		t.Fatal("expected a refusal")
	}
	logs, err := compose("logs", "--no-color", "augmenter")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(logs, "TENDER-SECRET-MARKER") || strings.Contains(httpGet(t, augM+"/metrics"), "TENDER-SECRET-MARKER") {
		t.Fatal("document content reached the augmenter's logs or metrics")
	}
	if !strings.Contains(logs, "request_id") {
		t.Fatalf("the augmenter logged nothing about the requests (is the check looking at the right container?):\n%s", logs)
	}
}

// bigPDF is NewPDF with one extra unreferenced stream object, about size bytes in all, still a valid single-page file.
func bigPDF(size int) []byte {
	pad := bytes.Repeat([]byte("0123456789abcdef"), (size+15)/16)
	objs := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
		"<< /Length 59 >>\nstream\nBT /F1 18 Tf 72 760 Td (platform-sealing test document) Tj ET\nendstream",
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
		fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(pad), pad),
	}
	var b bytes.Buffer
	b.WriteString("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
	offsets := make([]int, len(objs))
	for i, o := range objs {
		offsets[i] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(objs)+1)
	for _, off := range offsets {
		fmt.Fprintf(&b, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, xref)
	return b.Bytes()
}

// The library accepts up to 64 MiB, the deployed augmenter 20 MiB (docker-compose.yaml, the chart's value). A PDF in
// between is refused by the augmenter with 413 `bad_input`, which §7.5.4 maps to ErrSealingUnavailable
// `augment_invalid`: nothing is returned, and the augmenter is not counted as down. This is why SEALING_MAX_PDF_BYTES
// must not exceed the augmenter's limit (§16 memory note).
func TestE2E_AugmenterSizeLimit(t *testing.T) {
	tn := newTenant(t)
	tn.provision(t, 1, false)
	got, err := stack.pdf.SealPDF(context.Background(), tn.id, pades.PDFSeal{PDF: bigPDF(21 << 20), SignerName: "approver-uuid", Location: "department-uuid"})
	if got.PDF != nil {
		t.Fatal("output for a PDF over the augmenter's limit")
	}
	wantKind(t, err, sealerr.ErrSealingUnavailable, sealerr.ReasonAugmentInvalid)
	// §16: no retry for augment_invalid (the same PDF would be refused again).
	if sealerr.IsRetryable(err) {
		t.Fatal("an augmenter refusal of the PDF must not be retryable")
	}
	// the augmenter is still healthy afterwards
	if _, err := sealPDF(t, tn); err != nil {
		t.Fatalf("after the refusal: %v", err)
	}
}
