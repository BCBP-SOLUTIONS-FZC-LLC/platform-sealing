package sealtest

import (
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/digitorus/timestamp"
)

// DefaultTSAPolicy is the policy OID a TSA stamps with unless changed.
const DefaultTSAPolicy = "1.3.6.1.4.1.99999.1"

// TSAFaults are switches that make the fake TSA break one refusal rule of
// LLD §7.3. The zero value is a well-behaved TSA.
type TSAFaults struct {
	WrongNonce     bool          // reply carries a different nonce (rule 1)
	WrongImprint   bool          // reply covers other bytes (rule 2)
	WrongPolicy    string        // dotted OID stamped instead of Policy (rule 4)
	Skew           time.Duration // genTime offset from now (rule 3)
	UntrustedChain bool          // sign with a certificate from an unrelated CA
	Leaf           *Cert         // sign with this leaf instead (expired, bad EKU, ...)
	NoCertificate  bool          // do not embed certificates in the token
	HTTPStatus     int           // answer with this status and no body (outage, 5xx)
	RejectStatus   bool          // PKIStatus rejection with HTTP 200
}

// TSA is an RFC 3161 responder for tests (LLD §5.8): a critical timestamping
// EKU, a policy OID and ESSCertIDv2, signed by a CA from NewCA.
type TSA struct {
	// URL is the endpoint to put in tsa.Config.
	URL string
	// Policy is the dotted policy OID it stamps with; set before use.
	Policy string
	// CA is the PKI behind it; Leaf is its signing certificate.
	CA   *CA
	Leaf *Cert

	mu       sync.Mutex
	faults   TSAFaults
	requests int
	foreign  *Cert // signs when UntrustedChain is set: a leaf of an unrelated CA
	// foreignInter is that leaf's intermediate, embedded in the token.
	foreignInter *x509.Certificate
}

// NewTSA starts a fake TSA on an httptest server closed with the test.
func NewTSA(t testing.TB, ca *CA) *TSA {
	t.Helper()
	other := NewCA(t)
	f := &TSA{Policy: DefaultTSAPolicy, CA: ca, Leaf: ca.IssueTSALeaf(t, LeafOptions{}),
		foreign: other.IssueTSALeaf(t, LeafOptions{}), foreignInter: other.TSAIntermediate.Cert}
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	f.URL = srv.URL
	return f
}

// SetFaults replaces the fault switches.
func (f *TSA) SetFaults(x TSAFaults) { f.mu.Lock(); f.faults = x; f.mu.Unlock() }

// Requests is how many requests arrived.
func (f *TSA) Requests() int { f.mu.Lock(); defer f.mu.Unlock(); return f.requests }

// Stamp issues a token over imprint (a SHA-256 digest) as the TSA would, for
// tests that need a token without going through HTTP.
func (f *TSA) Stamp(t testing.TB, imprint []byte) (token []byte, serial string, at time.Time) {
	t.Helper()
	req := timestamp.Request{HashAlgorithm: crypto.SHA256, HashedMessage: imprint}
	resp, err := f.respond(req, TSAFaults{})
	if err != nil {
		t.Fatalf("sealtest: stamp: %v", err)
	}
	return resp.RawToken, resp.SerialNumber.String(), resp.Time
}

func (f *TSA) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests++
	fl := f.faults
	f.mu.Unlock()
	if fl.HTTPStatus != 0 {
		w.WriteHeader(fl.HTTPStatus)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "read", http.StatusBadRequest)
		return
	}
	req, err := timestamp.ParseRequest(body)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if fl.RejectStatus {
		// TimeStampResp { PKIStatusInfo { status rejection(2) } }
		w.Header().Set("Content-Type", "application/timestamp-reply")
		_, _ = w.Write([]byte{0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x02})
		return
	}
	resp, err := f.respond(*req, fl)
	if err != nil {
		http.Error(w, "sign", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/timestamp-reply")
	_, _ = w.Write(resp.raw)
}

type tsaResp struct {
	raw, RawToken []byte
	SerialNumber  *big.Int
	Time          time.Time
}

func (f *TSA) respond(req timestamp.Request, fl TSAFaults) (*tsaResp, error) {
	policy := f.Policy
	if fl.WrongPolicy != "" {
		policy = fl.WrongPolicy
	}
	oid, err := parseOID(policy)
	if err != nil {
		return nil, err
	}
	imprint := req.HashedMessage
	if fl.WrongImprint {
		imprint = append([]byte(nil), imprint...)
		imprint[0] ^= 0xff
	}
	nonce := req.Nonce
	if fl.WrongNonce && nonce != nil {
		nonce = new(big.Int).Add(nonce, big.NewInt(1))
	}
	leaf := f.Leaf
	if fl.Leaf != nil {
		leaf = fl.Leaf
	}
	chain := []*x509.Certificate{f.CA.TSAIntermediate.Cert}
	if fl.UntrustedChain {
		leaf = f.foreign
		chain = []*x509.Certificate{f.foreignInter}
	}
	serialNo := new(big.Int).SetInt64(serial.Add(1))
	ts := timestamp.Timestamp{
		HashAlgorithm: req.HashAlgorithm, HashedMessage: imprint, Nonce: nonce,
		Time: time.Now().Add(fl.Skew).UTC().Truncate(time.Second), Policy: oid, SerialNumber: serialNo,
		AddTSACertificate: !fl.NoCertificate, Certificates: chain,
	}
	raw, err := ts.CreateResponseWithOpts(leaf.Cert, leaf.Key, crypto.SHA256)
	if err != nil {
		return nil, err
	}
	var env struct {
		Status asn1.RawValue
		Token  asn1.RawValue
	}
	if _, err := asn1.Unmarshal(raw, &env); err != nil {
		return nil, err
	}
	// Report what the token says, not what was asked for.
	parsed, err := timestamp.Parse(env.Token.FullBytes)
	if err != nil {
		return nil, err
	}
	return &tsaResp{raw: raw, RawToken: env.Token.FullBytes, SerialNumber: parsed.SerialNumber, Time: parsed.Time}, nil
}

var errBadOID = errors.New("sealtest: invalid policy OID")

func parseOID(s string) (asn1.ObjectIdentifier, error) {
	var out asn1.ObjectIdentifier
	n, have := 0, false
	for _, c := range s + "." {
		if c == '.' {
			if !have {
				return nil, errBadOID
			}
			out = append(out, n)
			n, have = 0, false
			continue
		}
		if c < '0' || c > '9' {
			return nil, errBadOID
		}
		n, have = n*10+int(c-'0'), true
	}
	return out, nil
}
