package sealtest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

// Defaults of the fake OpenBao, matching the LLD's configuration (§5.3).
const (
	DefaultTransitMount       = "transit-sealing"
	DefaultSealingKeyTemplate = "tenant-{tenant_id}-sealing"
	DefaultChainPathTemplate  = "kv/data/tenants/{tenant_id}/sealing-chain"
	DefaultAuthRole           = "sealing"
	// StaticToken is accepted without a login, for transit.Config.TokenFile
	// (local development only).
	StaticToken = "sealtest-static-token"
)

// TransitFaults are switches that break one rule of the §7.1 parsing. The zero
// value is a well-behaved OpenBao.
type TransitFaults struct {
	UnversionedSignature bool   // signature without the vault:v<N>: prefix
	SignatureVersionSkew int    // prefix version differs from the one used by this amount
	LatestVersionZero    bool   // keys answers latest_version 0
	KeyType              string // keys answers this type instead of ecdsa-p256
	Forbidden403Once     bool   // next data call gets 403 and every token issued so far is revoked
	HTTPStatus           int    // data calls answer this status (5xx for an outage)
	DropConnections      bool   // data calls close the connection without a reply
}

// ChainOptions shapes the chain WriteChain stores for a key version.
type ChainOptions struct {
	Garbage    bool // an unparsable PEM
	WrongKey   bool // the leaf certifies a different key than the version's
	Expired    bool // the leaf has expired
	Untrusted  bool // issued by an unrelated CA, not the one in the signing bundle
	Leaf       LeafOptions
	LeafOnly   bool // no intermediate in the stored chain
	EmptyValue bool // the version key exists with an empty string
}

// SignRequest is what one transit sign call carried. It never holds a token.
type SignRequest struct {
	Tenant        uuid.UUID
	Version       int      // key_version asked for; 0 when absent
	Input         []byte   // the decoded input field
	Prehashed     bool     // the prehashed field
	HashAlgorithm string   // the hash_algorithm field
	Fields        []string // JSON field names present, sorted
}

// Transit is a fake OpenBao for tests (LLD §5.8): Kubernetes-auth login with
// a lease, transit sign and keys (§7.1) and KV v2 chain reads (§7.2), over TLS
// like a real one (SL-D-8). Keys live in memory, one ECDSA P-256 key per
// tenant and version; each version's chain is issued by the CA.
type Transit struct {
	// URL is https://127.0.0.1:port: the transit.Config.Addr.
	URL string
	// CAFile is a PEM file with the server's CA: transit.Config.CAFile.
	CAFile string
	// CAPEM is the same CA as bytes.
	CAPEM []byte
	// HTTPClient trusts the server's CA, for a test that calls it directly.
	HTTPClient *http.Client

	// Configuration the client must be given to match. Change before use.
	Mount, SealingKeyTemplate, ChainPathTemplate, AuthRole string

	// CA issues the chains.
	CA *CA

	mu       sync.Mutex
	faults   TransitFaults
	lease    time.Duration
	tokens   map[string]struct{}
	logins   int
	loginSeq int
	tenants  map[uuid.UUID]*tenantKeys
	signs    []SignRequest
	t        testing.TB
}

type tenantKeys struct {
	keys   []*ecdsa.PrivateKey // index = version-1
	chains map[int]string      // version -> stored PEM value
}

// NewTransit starts the fake on a TLS httptest server closed with the test.
func NewTransit(t testing.TB, ca *CA) *Transit {
	t.Helper()
	f := &Transit{
		Mount: DefaultTransitMount, SealingKeyTemplate: DefaultSealingKeyTemplate,
		ChainPathTemplate: DefaultChainPathTemplate, AuthRole: DefaultAuthRole,
		CA: ca, lease: time.Hour, tokens: map[string]struct{}{}, tenants: map[uuid.UUID]*tenantKeys{}, t: t,
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	f.URL = srv.URL
	f.HTTPClient = srv.Client()
	f.CAPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	f.CAFile = filepath.Join(t.TempDir(), "openbao-ca.pem")
	if err := os.WriteFile(f.CAFile, f.CAPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

// SetFaults replaces the fault switches.
func (f *Transit) SetFaults(x TransitFaults) { f.mu.Lock(); f.faults = x; f.mu.Unlock() }

// SetLease sets the lease the login answers with (default one hour).
func (f *Transit) SetLease(d time.Duration) { f.mu.Lock(); f.lease = d; f.mu.Unlock() }

// Logins is how many Kubernetes-auth logins succeeded.
func (f *Transit) Logins() int { f.mu.Lock(); defer f.mu.Unlock(); return f.logins }

// SignRequests returns every sign call seen, oldest first.
func (f *Transit) SignRequests() []SignRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]SignRequest(nil), f.signs...)
}

// Rotate adds key version N+1 for the tenant and returns N+1, without writing
// its chain: the window between transit rotate and Platform's KV write (§7.2).
func (f *Transit) Rotate(tenant uuid.UUID) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.rotateLocked(tenant)
}

func (f *Transit) rotateLocked(tenant uuid.UUID) int {
	tk := f.tenants[tenant]
	if tk == nil {
		tk = &tenantKeys{chains: map[int]string{}}
		f.tenants[tenant] = tk
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.t.Fatal(err)
	}
	tk.keys = append(tk.keys, key)
	return len(tk.keys)
}

// ensure creates version 1 on first reference to a tenant.
func (f *Transit) ensureLocked(tenant uuid.UUID) *tenantKeys {
	if f.tenants[tenant] == nil {
		f.rotateLocked(tenant)
	}
	return f.tenants[tenant]
}

// Latest returns the tenant's latest key version, creating version 1 if the
// tenant is new.
func (f *Transit) Latest(tenant uuid.UUID) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.ensureLocked(tenant).keys)
}

// PublicKey returns the public key of a version.
func (f *Transit) PublicKey(tenant uuid.UUID, version int) *ecdsa.PublicKey {
	f.mu.Lock()
	defer f.mu.Unlock()
	tk := f.ensureLocked(tenant)
	if version < 1 || version > len(tk.keys) {
		f.t.Fatalf("sealtest: no key version %d", version)
	}
	return &tk.keys[version-1].PublicKey
}

// WriteChain stores a chain for a version, leaf first, as Platform's
// issuance step does. A later call replaces it. Options make it faulty.
func (f *Transit) WriteChain(tenant uuid.UUID, version int, o ChainOptions) {
	f.t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	tk := f.ensureLocked(tenant)
	if version < 1 || version > len(tk.keys) {
		f.t.Fatalf("sealtest: no key version %d", version)
	}
	switch {
	case o.EmptyValue:
		tk.chains[version] = ""
		return
	case o.Garbage:
		tk.chains[version] = "-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydGlmaWNhdGU=\n-----END CERTIFICATE-----\n"
		return
	}
	pub := &tk.keys[version-1].PublicKey
	if o.WrongKey {
		other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			f.t.Fatal(err)
		}
		pub = &other.PublicKey
	}
	ca := f.CA
	if o.Untrusted {
		ca = NewCA(f.t)
	}
	lo := o.Leaf
	if o.Expired {
		lo.NotBefore, lo.NotAfter = time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour)
	}
	leaf := ca.IssueSealingLeaf(f.t, pub, lo)
	value := string(leaf.PEM)
	if !o.LeafOnly {
		value += string(ca.SealingIntermediate.PEM)
	}
	tk.chains[version] = value
}

// ClearChain removes a version's chain.
func (f *Transit) ClearChain(tenant uuid.UUID, version int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.ensureLocked(tenant).chains, version)
}

// --- HTTP ---

func (f *Transit) serve(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/v1/")
	if path == r.URL.Path {
		http.NotFound(w, r)
		return
	}
	if path == "auth/kubernetes/login" && r.Method == http.MethodPost {
		f.login(w, r)
		return
	}

	f.mu.Lock()
	fl := f.faults
	_, valid := f.tokens[r.Header.Get("X-Vault-Token")]
	if r.Header.Get("X-Vault-Token") == StaticToken {
		valid = true
	}
	if fl.Forbidden403Once && valid {
		f.faults.Forbidden403Once = false
		f.tokens = map[string]struct{}{} // the old token is dead: only a re-login helps
		valid = false
	}
	f.mu.Unlock()

	if fl.DropConnections {
		if hj, ok := w.(http.Hijacker); ok {
			if c, _, err := hj.Hijack(); err == nil {
				_ = c.Close()
			}
		}
		return
	}
	if fl.HTTPStatus != 0 {
		w.WriteHeader(fl.HTTPStatus)
		return
	}
	if !valid {
		writeJSON(w, http.StatusForbidden, map[string]any{"errors": []string{"permission denied"}})
		return
	}

	switch {
	case r.Method == http.MethodPost && strings.HasPrefix(path, f.Mount+"/sign/"):
		f.sign(w, r, strings.TrimPrefix(path, f.Mount+"/sign/"), fl)
	case r.Method == http.MethodGet && strings.HasPrefix(path, f.Mount+"/keys/"):
		f.keys(w, strings.TrimPrefix(path, f.Mount+"/keys/"), fl)
	case r.Method == http.MethodGet:
		f.chain(w, path)
	default:
		http.NotFound(w, r)
	}
}

func (f *Transit) login(w http.ResponseWriter, r *http.Request) {
	var body struct{ Role, JWT string }
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil || body.Role != f.AuthRole || body.JWT == "" {
		writeJSON(w, http.StatusForbidden, map[string]any{"errors": []string{"permission denied"}})
		return
	}
	f.mu.Lock()
	f.loginSeq++
	f.logins++
	tok := "sealtest-token-" + strconv.Itoa(f.loginSeq)
	f.tokens[tok] = struct{}{}
	lease := f.lease
	f.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"auth": map[string]any{
		"client_token": tok, "lease_duration": int(lease.Seconds()), "renewable": true,
	}})
}

// tenantOf extracts the tenant from a name built from a template.
func tenantOf(template, name string) (uuid.UUID, bool) {
	pre, post, ok := strings.Cut(template, "{tenant_id}")
	if !ok || !strings.HasPrefix(name, pre) || !strings.HasSuffix(name, post) || len(name) < len(pre)+len(post) {
		return uuid.UUID{}, false
	}
	id, err := uuid.Parse(name[len(pre) : len(name)-len(post)])
	return id, err == nil
}

func (f *Transit) sign(w http.ResponseWriter, r *http.Request, key string, fl TransitFaults) {
	tenant, ok := tenantOf(f.SealingKeyTemplate, key)
	if !ok {
		http.NotFound(w, r)
		return
	}
	var raw map[string]json.RawMessage
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&raw); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"errors": []string{"bad json"}})
		return
	}
	var req SignRequest
	req.Tenant = tenant
	for k := range raw {
		req.Fields = append(req.Fields, k)
	}
	sort.Strings(req.Fields)
	var input string
	_ = json.Unmarshal(raw["input"], &input)
	req.Input, _ = base64.StdEncoding.DecodeString(input)
	_ = json.Unmarshal(raw["prehashed"], &req.Prehashed)
	_ = json.Unmarshal(raw["hash_algorithm"], &req.HashAlgorithm)
	_ = json.Unmarshal(raw["key_version"], &req.Version)

	f.mu.Lock()
	f.signs = append(f.signs, req)
	tk := f.ensureLocked(tenant)
	version := req.Version
	if version == 0 {
		version = len(tk.keys)
	}
	var priv *ecdsa.PrivateKey
	if version >= 1 && version <= len(tk.keys) {
		priv = tk.keys[version-1]
	}
	f.mu.Unlock()

	if priv == nil || !req.Prehashed || req.HashAlgorithm != "sha2-256" || len(req.Input) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"errors": []string{"unsupported sign request"}})
		return
	}
	sig, err := ecdsa.SignASN1(rand.Reader, priv, req.Input)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"errors": []string{"sign"}})
		return
	}
	value := fmt.Sprintf("vault:v%d:%s", version+fl.SignatureVersionSkew, base64.StdEncoding.EncodeToString(sig))
	if fl.UnversionedSignature {
		value = base64.StdEncoding.EncodeToString(sig)
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"signature": value, "key_version": version}})
}

func (f *Transit) keys(w http.ResponseWriter, key string, fl TransitFaults) {
	tenant, ok := tenantOf(f.SealingKeyTemplate, key)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"errors": []string{}})
		return
	}
	f.mu.Lock()
	tk := f.ensureLocked(tenant)
	keys := map[string]any{}
	for i, k := range tk.keys {
		der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
		if err != nil {
			f.mu.Unlock()
			f.t.Fatal(err)
		}
		keys[strconv.Itoa(i+1)] = map[string]any{
			"public_key": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
			"name":       "P-256", "creation_time": time.Now().UTC().Format(time.RFC3339),
		}
	}
	latest, typ := len(tk.keys), "ecdsa-p256"
	f.mu.Unlock()
	if fl.LatestVersionZero {
		latest = 0
	}
	if fl.KeyType != "" {
		typ = fl.KeyType
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"type": typ, "latest_version": latest, "keys": keys}})
}

func (f *Transit) chain(w http.ResponseWriter, path string) {
	tenant, ok := tenantOf(f.ChainPathTemplate, path)
	f.mu.Lock()
	tk := f.tenants[tenant]
	var data map[string]string
	if ok && tk != nil && len(tk.chains) > 0 {
		data = map[string]string{}
		for v, c := range tk.chains {
			data[strconv.Itoa(v)] = c
		}
	}
	f.mu.Unlock()
	if data == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"errors": []string{}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"data": data, "metadata": map[string]any{"version": 1}}})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
