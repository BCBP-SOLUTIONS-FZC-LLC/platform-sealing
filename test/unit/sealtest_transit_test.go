package unit

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/core/digest"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealtest"
)

// bao is a minimal client for the fake, written against §7.1 and §7.2 only.
type bao struct {
	t     *testing.T
	f     *sealtest.Transit
	token string
	role  string // the Kubernetes-auth role this client logs in as
}

func newBao(t *testing.T) (*bao, *sealtest.Transit, *sealtest.CA) {
	t.Helper()
	ca := sealtest.NewCA(t)
	f := sealtest.NewTransit(t, ca)
	b := &bao{t: t, f: f, role: f.AuthRole}
	b.login()
	return b, f, ca
}

func (b *bao) do(method, path string, body any) (int, map[string]any) {
	b.t.Helper()
	var rd io.Reader
	if body != nil {
		j, _ := json.Marshal(body)
		rd = bytes.NewReader(j)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, b.f.URL+"/v1/"+path, rd)
	if err != nil {
		b.t.Fatal(err)
	}
	req.Header.Set("X-Vault-Token", b.token)
	resp, err := b.f.HTTPClient.Do(req)
	if err != nil {
		return 0, nil
	}
	defer func() { _ = resp.Body.Close() }()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func (b *bao) login() int {
	b.t.Helper()
	j, _ := json.Marshal(map[string]string{"role": b.role, "jwt": "sa-token"})
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, b.f.URL+"/v1/auth/kubernetes/login", bytes.NewReader(j))
	resp, err := b.f.HTTPClient.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var out struct {
		Auth struct {
			ClientToken   string `json:"client_token"`
			LeaseDuration int    `json:"lease_duration"`
		}
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	b.token = out.Auth.ClientToken
	if resp.StatusCode != 200 {
		return resp.StatusCode
	}
	return out.Auth.LeaseDuration
}

func keyPath(f *sealtest.Transit, tenant uuid.UUID) string {
	return strings.Replace(f.SealingKeyTemplate, "{tenant_id}", tenant.String(), 1)
}

func (b *bao) sign(tenant uuid.UUID, version int, d []byte) (int, map[string]any) {
	body := map[string]any{"input": base64.StdEncoding.EncodeToString(d), "prehashed": true, "hash_algorithm": "sha2-256"}
	if version != 0 {
		body["key_version"] = version
	}
	return b.do(http.MethodPost, b.f.Mount+"/sign/"+keyPath(b.f, tenant), body)
}

func (b *bao) keys(tenant uuid.UUID) (int, map[string]any) {
	return b.do(http.MethodGet, b.f.Mount+"/keys/"+keyPath(b.f, tenant), nil)
}

func (b *bao) chain(tenant uuid.UUID) (int, map[string]any) {
	return b.do(http.MethodGet, strings.Replace(b.f.ChainPathTemplate, "{tenant_id}", tenant.String(), 1), nil)
}

func data(m map[string]any) map[string]any { d, _ := m["data"].(map[string]any); return d }

func TestSealtest_Transit_SignAndKeys(t *testing.T) {
	t.Parallel()
	b, f, _ := newBao(t)
	d := digest.SHA256([]byte("payload"))

	status, out := b.sign(tenantA, 0, d[:])
	if status != 200 {
		t.Fatalf("sign: %d %v", status, out)
	}
	sig, _ := data(out)["signature"].(string)
	rest, ok := strings.CutPrefix(sig, "vault:v1:")
	if !ok || data(out)["key_version"].(float64) != 1 {
		t.Fatalf("signature %q, key_version %v", sig, data(out)["key_version"])
	}
	raw, _ := base64.StdEncoding.DecodeString(rest)
	if !ecdsa.VerifyASN1(f.PublicKey(tenantA, 1), d[:], raw) {
		t.Fatal("signature does not verify with the version's public key")
	}

	status, out = b.keys(tenantA)
	kd := data(out)
	if status != 200 || kd["type"] != "ecdsa-p256" || kd["latest_version"].(float64) != 1 {
		t.Fatalf("keys: %d %v", status, out)
	}
	pubPEM := kd["keys"].(map[string]any)["1"].(map[string]any)["public_key"].(string)
	blk, _ := pem.Decode([]byte(pubPEM))
	pub, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil || !pub.(*ecdsa.PublicKey).Equal(f.PublicKey(tenantA, 1)) {
		t.Fatalf("public key PEM: %v", err)
	}

	// Tenants have separate keys.
	if f.PublicKey(tenantA, 1).Equal(f.PublicKey(uuid.New(), 1)) {
		t.Fatal("tenants share a key")
	}
}

func TestSealtest_Transit_RequestsAreRecorded(t *testing.T) {
	t.Parallel()
	b, f, _ := newBao(t)
	d := digest.SHA256([]byte("only the digest"))
	b.sign(tenantA, 1, d[:])
	reqs := f.SignRequests()
	if len(reqs) != 1 {
		t.Fatalf("%d requests", len(reqs))
	}
	r := reqs[0]
	if r.Tenant != tenantA || len(r.Input) != 32 || !bytes.Equal(r.Input, d[:]) || !r.Prehashed || r.HashAlgorithm != "sha2-256" || r.Version != 1 {
		t.Fatalf("request %+v", r)
	}
	if strings.Join(r.Fields, ",") != "hash_algorithm,input,key_version,prehashed" {
		t.Fatalf("fields %v", r.Fields)
	}
	// Anything but a prehashed SHA-256 digest is refused by the fake.
	status, _ := b.do(http.MethodPost, f.Mount+"/sign/"+keyPath(f, tenantA), map[string]any{"input": "AA==", "hash_algorithm": "sha2-512"})
	if status != 400 {
		t.Fatalf("status %d", status)
	}
	if status, _ := b.sign(tenantA, 9, d[:]); status != 400 {
		t.Fatalf("unknown version: %d", status)
	}
}

func TestSealtest_Transit_Auth(t *testing.T) {
	t.Parallel()
	b, f, _ := newBao(t)
	f.SetLease(90 * time.Second)
	if lease := b.login(); lease != 90 {
		t.Fatalf("lease %d", lease)
	}
	if f.Logins() != 2 {
		t.Fatalf("logins %d", f.Logins())
	}
	d := digest.SHA256([]byte("a"))
	b.token = "forged"
	if status, _ := b.sign(tenantA, 0, d[:]); status != 403 {
		t.Fatalf("forged token: %d", status)
	}
	b.token = sealtest.StaticToken
	if status, _ := b.sign(tenantA, 0, d[:]); status != 200 {
		t.Fatalf("static token: %d", status)
	}
	// A wrong role cannot log in.
	b.role = "other"
	if b.login() != http.StatusForbidden {
		t.Fatal("login with the wrong role succeeded")
	}
}

func TestSealtest_Transit_TLS(t *testing.T) {
	t.Parallel()
	_, f, _ := newBao(t)
	if !strings.HasPrefix(f.URL, "https://") {
		t.Fatalf("URL %s", f.URL)
	}
	if len(f.CAPEM) == 0 || !bytes.Contains(f.CAPEM, []byte("BEGIN CERTIFICATE")) {
		t.Fatal("no CA")
	}
	// A client that does not trust the CA is refused: SL-D-8 pins it.
	resp, err := http.Get(f.URL + "/v1/sys/health") //nolint:noctx,gosec,bodyclose // asserting a TLS failure against a local httptest URL
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("untrusting client connected")
	}
}

func TestSealtest_Transit_Faults(t *testing.T) {
	t.Parallel()
	d := digest.SHA256([]byte("faults"))

	t.Run("unversioned signature", func(t *testing.T) {
		b, f, _ := newBao(t)
		f.SetFaults(sealtest.TransitFaults{UnversionedSignature: true})
		_, out := b.sign(tenantA, 0, d[:])
		if sig := data(out)["signature"].(string); strings.HasPrefix(sig, "vault:v") {
			t.Fatalf("still versioned: %s", sig)
		}
	})
	t.Run("version differs from requested", func(t *testing.T) {
		b, f, _ := newBao(t)
		f.SetFaults(sealtest.TransitFaults{SignatureVersionSkew: 1})
		_, out := b.sign(tenantA, 1, d[:])
		if sig := data(out)["signature"].(string); !strings.HasPrefix(sig, "vault:v2:") {
			t.Fatalf("signature %s", sig)
		}
	})
	t.Run("latest_version zero", func(t *testing.T) {
		b, f, _ := newBao(t)
		f.SetFaults(sealtest.TransitFaults{LatestVersionZero: true})
		if _, out := b.keys(tenantA); data(out)["latest_version"].(float64) != 0 {
			t.Fatal("latest_version not 0")
		}
	})
	t.Run("other key type", func(t *testing.T) {
		b, f, _ := newBao(t)
		f.SetFaults(sealtest.TransitFaults{KeyType: "rsa-2048"})
		if _, out := b.keys(tenantA); data(out)["type"] != "rsa-2048" {
			t.Fatal("type not altered")
		}
	})
	t.Run("403 once then success after re-login", func(t *testing.T) {
		b, f, _ := newBao(t)
		f.SetFaults(sealtest.TransitFaults{Forbidden403Once: true})
		if status, _ := b.sign(tenantA, 0, d[:]); status != 403 {
			t.Fatalf("first call: %d", status)
		}
		// The old token is dead, not just refused once.
		if status, _ := b.sign(tenantA, 0, d[:]); status != 403 {
			t.Fatalf("old token should stay dead: %d", status)
		}
		before := f.Logins()
		b.login()
		if f.Logins() != before+1 {
			t.Fatal("login not counted")
		}
		if status, _ := b.sign(tenantA, 0, d[:]); status != 200 {
			t.Fatalf("after re-login: %d", status)
		}
	})
	t.Run("5xx", func(t *testing.T) {
		b, f, _ := newBao(t)
		f.SetFaults(sealtest.TransitFaults{HTTPStatus: 503})
		if status, _ := b.keys(tenantA); status != 503 {
			t.Fatalf("status %d", status)
		}
	})
	t.Run("dropped connection", func(t *testing.T) {
		b, f, _ := newBao(t)
		f.SetFaults(sealtest.TransitFaults{DropConnections: true})
		if status, _ := b.keys(tenantA); status != 0 {
			t.Fatalf("status %d, want a transport error", status)
		}
	})
}

// §7.2 and §20.4: rotation makes N+1 the latest at once; its chain arrives
// later.
func TestSealtest_Transit_RotationWindow(t *testing.T) {
	t.Parallel()
	b, f, _ := newBao(t)
	f.WriteChain(tenantA, 1, sealtest.ChainOptions{})
	if v := f.Rotate(tenantA); v != 2 {
		t.Fatalf("rotated to %d", v)
	}
	if _, out := b.keys(tenantA); data(out)["latest_version"].(float64) != 2 {
		t.Fatal("latest_version not 2")
	}
	_, out := b.chain(tenantA)
	chains := data(data(out))
	if _, has := chains["1"]; !has {
		t.Fatal("version 1 chain missing")
	}
	if _, has := chains["2"]; has {
		t.Fatal("version 2 has a chain before it was written")
	}
	f.WriteChain(tenantA, 2, sealtest.ChainOptions{})
	_, out = b.chain(tenantA)
	if _, has := data(data(out))["2"]; !has {
		t.Fatal("version 2 chain missing after WriteChain")
	}
	f.ClearChain(tenantA, 2)
	_, out = b.chain(tenantA)
	if _, has := data(data(out))["2"]; has {
		t.Fatal("ClearChain left the chain")
	}
	// A tenant with no chain at all is a 404, not an empty map.
	if status, _ := b.chain(uuid.New()); status != 404 {
		t.Fatalf("no chain: %d", status)
	}
}

func TestSealtest_Transit_Chains(t *testing.T) {
	t.Parallel()
	leafAndRest := func(t *testing.T, value string) (*x509.Certificate, []*x509.Certificate) {
		t.Helper()
		var certs []*x509.Certificate
		rest := []byte(value)
		for {
			var blk *pem.Block
			blk, rest = pem.Decode(rest)
			if blk == nil {
				break
			}
			c, err := x509.ParseCertificate(blk.Bytes)
			if err != nil {
				return nil, nil
			}
			certs = append(certs, c)
		}
		if len(certs) == 0 {
			return nil, nil
		}
		return certs[0], certs[1:]
	}
	stored := func(b *bao, tenant uuid.UUID) string {
		_, out := b.chain(tenant)
		s, _ := data(data(out))["1"].(string)
		return s
	}
	chainsTo := func(ca *sealtest.CA, leaf *x509.Certificate, rest []*x509.Certificate, at time.Time) bool {
		// Path building uses the stored chain plus the bundle's own
		// intermediates; the roots come from the bundle alone.
		inter := x509.NewCertPool()
		for _, c := range rest {
			inter.AddCert(c)
		}
		inter.AddCert(ca.SealingIntermediate.Cert)
		_, err := leaf.Verify(x509.VerifyOptions{Roots: ca.SigningBundle.Roots, Intermediates: inter, CurrentTime: at})
		return err == nil
	}

	t.Run("good", func(t *testing.T) {
		b, f, ca := newBao(t)
		f.WriteChain(tenantA, 1, sealtest.ChainOptions{})
		leaf, rest := leafAndRest(t, stored(b, tenantA))
		if leaf == nil || len(rest) != 1 {
			t.Fatalf("leaf %v rest %d", leaf != nil, len(rest))
		}
		if !leaf.PublicKey.(*ecdsa.PublicKey).Equal(f.PublicKey(tenantA, 1)) {
			t.Fatal("leaf does not certify the version's key")
		}
		if !chainsTo(ca, leaf, rest, time.Now()) {
			t.Fatal("good chain does not verify against the signing bundle")
		}
	})
	t.Run("leaf only", func(t *testing.T) {
		b, f, _ := newBao(t)
		f.WriteChain(tenantA, 1, sealtest.ChainOptions{LeafOnly: true})
		if _, rest := leafAndRest(t, stored(b, tenantA)); len(rest) != 0 {
			t.Fatalf("%d extra certificates", len(rest))
		}
	})
	t.Run("garbage", func(t *testing.T) {
		b, f, _ := newBao(t)
		f.WriteChain(tenantA, 1, sealtest.ChainOptions{Garbage: true})
		if leaf, _ := leafAndRest(t, stored(b, tenantA)); leaf != nil {
			t.Fatal("garbage parsed")
		}
	})
	t.Run("empty value", func(t *testing.T) {
		b, f, _ := newBao(t)
		f.WriteChain(tenantA, 1, sealtest.ChainOptions{EmptyValue: true})
		if s := stored(b, tenantA); s != "" {
			t.Fatalf("value %q", s)
		}
	})
	t.Run("wrong key", func(t *testing.T) {
		b, f, _ := newBao(t)
		f.WriteChain(tenantA, 1, sealtest.ChainOptions{WrongKey: true})
		leaf, _ := leafAndRest(t, stored(b, tenantA))
		if leaf.PublicKey.(*ecdsa.PublicKey).Equal(f.PublicKey(tenantA, 1)) {
			t.Fatal("leaf key matches")
		}
	})
	t.Run("expired", func(t *testing.T) {
		b, f, ca := newBao(t)
		f.WriteChain(tenantA, 1, sealtest.ChainOptions{Expired: true})
		leaf, rest := leafAndRest(t, stored(b, tenantA))
		if !leaf.NotAfter.Before(time.Now()) || chainsTo(ca, leaf, rest, time.Now()) {
			t.Fatal("expired leaf should be expired and fail now")
		}
	})
	t.Run("untrusted", func(t *testing.T) {
		b, f, ca := newBao(t)
		f.WriteChain(tenantA, 1, sealtest.ChainOptions{Untrusted: true})
		leaf, rest := leafAndRest(t, stored(b, tenantA))
		if chainsTo(ca, leaf, rest, time.Now()) {
			t.Fatal("foreign chain verified against the signing bundle")
		}
	})
}

// The fake rejects what a real OpenBao would not serve.
func TestSealtest_Transit_Routing(t *testing.T) {
	t.Parallel()
	b, f, _ := newBao(t)
	if f.Latest(tenantA) != 1 || f.Rotate(tenantA) != 2 || f.Latest(tenantA) != 2 {
		t.Fatal("Latest/Rotate")
	}
	d := digest.SHA256([]byte("r"))
	badKey := f.Mount + "/sign/not-a-tenant-key"
	for name, tc := range map[string]struct {
		method, path string
		body         any
		want         int
	}{
		"sign with a key that is not a tenant key": {http.MethodPost, badKey, map[string]any{"input": "AA=="}, 404},
		"keys of a key that is not a tenant key":   {http.MethodGet, f.Mount + "/keys/nope", nil, 404},
		"chain path of nobody":                     {http.MethodGet, "kv/data/tenants/not-a-uuid/sealing-chain", nil, 404},
		"unknown mount":                            {http.MethodPut, "sys/whatever", nil, 404},
		"bad JSON":                                 {http.MethodPost, f.Mount + "/sign/" + keyPath(f, tenantA), "not-an-object", 400},
	} {
		if status, _ := b.do(tc.method, tc.path, tc.body); status != tc.want {
			t.Errorf("%s: %d, want %d", name, status, tc.want)
		}
	}
	// A path outside /v1/.
	resp, err := f.HTTPClient.Get(f.URL + "/other") //nolint:noctx,gosec // local httptest URL
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Errorf("/other: %d", resp.StatusCode)
	}
	// The latest key signs by default; an older version still signs when asked.
	for _, v := range []int{0, 1, 2} {
		if status, _ := b.sign(tenantA, v, d[:]); status != 200 {
			t.Errorf("version %d: %d", v, status)
		}
	}
}

func TestSealtest_TSA_BadPolicyOIDs(t *testing.T) {
	t.Parallel()
	d := digest.SHA256([]byte("oid"))
	for _, oid := range []string{"1..2", "1.2.", "1.a"} {
		tsa := sealtest.NewTSA(t, sealtest.NewCA(t))
		tsa.Policy = oid
		if s, _, _ := post(t, tsa.URL, d[:]); s != 500 {
			t.Errorf("%q: status %d", oid, s)
		}
	}
	// A faulty policy via the fault switch is refused the same way.
	tsa := sealtest.NewTSA(t, sealtest.NewCA(t))
	tsa.SetFaults(sealtest.TSAFaults{WrongPolicy: "9.x"})
	if s, _, _ := post(t, tsa.URL, d[:]); s != 500 {
		t.Errorf("status %d", s)
	}
}
