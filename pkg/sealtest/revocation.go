package sealtest

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- the SHA-1 fault and the RFC 6960 CertID hash need it
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
)

// RevocationFaults are switches for the evidence rules of LLD §7.5.1 and
// §7.5.3. The zero value is a well-behaved responder.
type RevocationFaults struct {
	UnknownAll       bool          // every OCSP answer is "unknown"
	ProducedAtOffset time.Duration // added to producedAt: negative makes it stale (before T)
	SHA1Signed       bool          // OCSP responses signed with ecdsa-with-SHA1
	Delegated        bool          // answer with a delegated responder certificate (OCSPSigning, ocsp-nocheck)
	OCSPStatus       int           // OCSP endpoint answers this HTTP status (outage)
	CRLStatus        int           // CRL endpoint answers this HTTP status (outage)
	CRLStale         bool          // the CRL's nextUpdate has passed
	GarbageOCSP      bool          // OCSP answers 200 with bytes that are not a response
	GarbageCRL       bool          // the CRL endpoint answers 200 with bytes that are not a CRL
}

type revoked struct {
	at     time.Time
	reason int
}

// Revocation serves OCSP responses, the Root CRL and issuer certificates for a
// CA from NewCA, at the AIA and CDP URLs already in its certificates
// (LLD §5.8). Safe for concurrent use.
type Revocation struct {
	CA *CA

	t         testing.TB
	mu        sync.Mutex
	faults    RevocationFaults
	revoked   map[string]revoked // by issuer name + "/" + serial
	unknown   map[string]bool
	ocspCalls int
	crlCalls  int
	delegated map[string]*Cert
	crlNumber int64
}

// NewRevocation installs the revocation endpoints on ca.RevocationURL.
func NewRevocation(t testing.TB, ca *CA) *Revocation {
	t.Helper()
	r := &Revocation{CA: ca, t: t, revoked: map[string]revoked{}, unknown: map[string]bool{}, delegated: map[string]*Cert{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/ocsp/", r.serveOCSP)
	mux.HandleFunc("/crl/root.crl", r.serveCRL)
	mux.HandleFunc("/ca/", r.serveCA)
	ca.handler.Store(http.Handler(mux))
	return r
}

// SetFaults replaces the fault switches.
func (r *Revocation) SetFaults(f RevocationFaults) { r.mu.Lock(); r.faults = f; r.mu.Unlock() }

// OCSPRequests and CRLRequests count the requests served.
func (r *Revocation) OCSPRequests() int { r.mu.Lock(); defer r.mu.Unlock(); return r.ocspCalls }

// CRLRequests counts the CRL requests served.
func (r *Revocation) CRLRequests() int { r.mu.Lock(); defer r.mu.Unlock(); return r.crlCalls }

// Revoke marks a certificate revoked from at, with a CRL reason code
// (1 = keyCompromise, 5 = cessationOfOperation, ...). OCSP answers "revoked";
// a revoked intermediate also appears in the Root CRL.
func (r *Revocation) Revoke(c *Cert, at time.Time, reason int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.revoked[r.key(c.Cert)] = revoked{at: at.UTC(), reason: reason}
}

// MarkUnknown makes OCSP answer "unknown" for one certificate.
func (r *Revocation) MarkUnknown(c *Cert) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.unknown[r.key(c.Cert)] = true
}

func (r *Revocation) key(c *x509.Certificate) string {
	return string(c.RawIssuer) + "/" + c.SerialNumber.String()
}

// issuerByName maps the path segment of an AIA URL to its issuing certificate.
func (r *Revocation) issuerByName(name string) *Cert {
	switch name {
	case "root":
		return r.CA.Root
	case "tsa":
		return r.CA.TSAIntermediate
	case "sealing":
		return r.CA.SealingIntermediate
	}
	return nil
}

func (r *Revocation) serveCA(w http.ResponseWriter, req *http.Request) {
	name := strings.TrimSuffix(strings.TrimPrefix(req.URL.Path, "/ca/"), ".cer")
	c := r.issuerByName(name)
	if c == nil {
		http.NotFound(w, req)
		return
	}
	w.Header().Set("Content-Type", "application/pkix-cert")
	_, _ = w.Write(c.Cert.Raw)
}

func (r *Revocation) serveCRL(w http.ResponseWriter, _ *http.Request) {
	r.mu.Lock()
	r.crlCalls++
	f := r.faults
	r.crlNumber++
	num := r.crlNumber
	var entries []x509.RevocationListEntry
	for k, v := range r.revoked {
		issuer, serial, _ := strings.Cut(k, "/")
		if issuer != string(r.CA.Root.Cert.RawSubject) {
			continue
		}
		n, _ := new(big.Int).SetString(serial, 10)
		entries = append(entries, x509.RevocationListEntry{SerialNumber: n, RevocationTime: v.at, ReasonCode: v.reason})
	}
	r.mu.Unlock()
	if f.CRLStatus != 0 {
		w.WriteHeader(f.CRLStatus)
		return
	}
	if f.GarbageCRL {
		_, _ = w.Write([]byte("not a crl"))
		return
	}
	now := time.Now().UTC()
	next := now.Add(24 * time.Hour)
	if f.CRLStale {
		now, next = now.Add(-48*time.Hour), now.Add(-24*time.Hour)
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(num), ThisUpdate: now, NextUpdate: next, RevokedCertificateEntries: entries,
	}, r.CA.Root.Cert, r.CA.Root.Key)
	if err != nil {
		http.Error(w, "crl", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/pkix-crl")
	_, _ = w.Write(der)
}

func (r *Revocation) serveOCSP(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	r.ocspCalls++
	f := r.faults
	r.mu.Unlock()
	if f.OCSPStatus != 0 {
		w.WriteHeader(f.OCSPStatus)
		return
	}
	if f.GarbageOCSP {
		_, _ = w.Write([]byte("not an ocsp response"))
		return
	}
	// /ocsp/<issuer> with a POSTed request, or /ocsp/<issuer>/<base64 request>.
	rest := strings.TrimPrefix(req.URL.Path, "/ocsp/")
	name, b64, _ := strings.Cut(rest, "/")
	issuer := r.issuerByName(name)
	if issuer == nil {
		http.NotFound(w, req)
		return
	}
	var body []byte
	if req.Method == http.MethodPost {
		body, _ = io.ReadAll(io.LimitReader(req.Body, 1<<16))
	} else if b64 != "" {
		body, _ = base64.StdEncoding.DecodeString(b64)
	}
	parsed, err := ocsp.ParseRequest(body)
	if err != nil {
		w.Header().Set("Content-Type", "application/ocsp-response")
		_, _ = w.Write(ocsp.MalformedRequestErrorResponse)
		return
	}
	out, err := r.answer(issuer, parsed.SerialNumber, f)
	if err != nil {
		http.Error(w, "ocsp", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/ocsp-response")
	_, _ = w.Write(out)
}

// --- BasicOCSPResponse, encoded by hand: x/crypto's CreateResponse fixes
// producedAt to the current minute, so it cannot make a stale response, and it
// would make a fresh one fail "producedAt >= T" for a T later in the minute.

type ocspCertID struct {
	HashAlgorithm pkix.AlgorithmIdentifier
	NameHash      []byte
	IssuerKeyHash []byte
	Serial        *big.Int
}

type ocspSingle struct {
	CertID     ocspCertID
	Status     asn1.RawValue
	ThisUpdate time.Time `asn1:"generalized"`
	NextUpdate time.Time `asn1:"generalized,explicit,tag:0,optional"`
}

type ocspRevokedInfo struct {
	At     time.Time       `asn1:"generalized"`
	Reason asn1.Enumerated `asn1:"explicit,tag:0,optional"`
}

type ocspTBS struct {
	Version     int           `asn1:"optional,explicit,default:0,tag:0"`
	ResponderID asn1.RawValue // byName [1]
	ProducedAt  time.Time     `asn1:"generalized"`
	Responses   []ocspSingle
}

type ocspBasic struct {
	TBS       asn1.RawValue
	SigAlg    pkix.AlgorithmIdentifier
	Signature asn1.BitString
	Certs     []asn1.RawValue `asn1:"explicit,tag:0,optional"`
}

var (
	oidSHA1             = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidECDSAWithSHA1    = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 1}
	oidECDSAWithSHA256  = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidOCSPBasic        = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1}
	oidOCSPSigning      = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 9}
	oidOCSPNoCheck      = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 5}
	oidExtendedKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 37}
)

func (r *Revocation) answer(issuer *Cert, serial *big.Int, f RevocationFaults) ([]byte, error) {
	r.mu.Lock()
	k := string(issuer.Cert.RawSubject) + "/" + serial.String()
	rv, isRevoked := r.revoked[k]
	isUnknown := r.unknown[k] || f.UnknownAll
	r.mu.Unlock()

	var status asn1.RawValue
	switch {
	case isUnknown:
		status = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2}
	case isRevoked:
		info, err := asn1.Marshal(ocspRevokedInfo{At: rv.at, Reason: asn1.Enumerated(rv.reason)})
		if err != nil {
			return nil, err
		}
		// certStatus [1] IMPLICIT RevokedInfo: the tag replaces the SEQUENCE
		// header, so keep only the contents.
		var seq asn1.RawValue
		if _, err := asn1.Unmarshal(info, &seq); err != nil {
			return nil, err
		}
		status = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: seq.Bytes}
	default:
		status = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0}
	}

	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(issuer.Cert.RawSubjectPublicKeyInfo, &spki); err != nil {
		return nil, err
	}
	nameHash, keyHash := sha1.Sum(issuer.Cert.RawSubject), sha1.Sum(spki.PublicKey.RightAlign()) // #nosec G401 -- RFC 6960 CertID
	produced := time.Now().UTC().Add(f.ProducedAtOffset).Truncate(time.Second)
	signer, signerCert := issuer, (*Cert)(nil)
	if f.Delegated {
		signerCert = r.delegate(issuer)
		signer = signerCert
	}
	tbs, err := asn1.Marshal(ocspTBS{
		ResponderID: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: signer.Cert.RawSubject},
		ProducedAt:  produced,
		Responses: []ocspSingle{{
			CertID: ocspCertID{
				HashAlgorithm: pkix.AlgorithmIdentifier{Algorithm: oidSHA1, Parameters: asn1.NullRawValue},
				NameHash:      nameHash[:], IssuerKeyHash: keyHash[:], Serial: serial,
			},
			Status: status, ThisUpdate: produced, NextUpdate: produced.Add(24 * time.Hour),
		}},
	})
	if err != nil {
		return nil, err
	}

	alg, sum := oidECDSAWithSHA256, sha256.Sum256(tbs)
	digest := sum[:]
	if f.SHA1Signed {
		s1 := sha1.Sum(tbs) // #nosec G401 -- deliberate: the SHA-1 fault
		alg, digest = oidECDSAWithSHA1, s1[:]
	}
	sig, err := ecdsa.SignASN1(rand.Reader, signer.Key, digest)
	if err != nil {
		return nil, err
	}
	basic := ocspBasic{
		TBS: asn1.RawValue{FullBytes: tbs}, SigAlg: pkix.AlgorithmIdentifier{Algorithm: alg},
		Signature: asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)},
	}
	if signerCert != nil {
		basic.Certs = []asn1.RawValue{{FullBytes: signerCert.Cert.Raw}}
	}
	basicDER, err := asn1.Marshal(basic)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(struct {
		Status asn1.Enumerated
		Bytes  struct {
			Type     asn1.ObjectIdentifier
			Response []byte
		} `asn1:"explicit,tag:0"`
	}{Status: 0, Bytes: struct {
		Type     asn1.ObjectIdentifier
		Response []byte
	}{oidOCSPBasic, basicDER}})
}

// delegate returns issuer's delegated OCSP responder certificate, issued on
// first use: id-kp-OCSPSigning and id-pkix-ocsp-nocheck (RFC 6960 §4.2.2.2).
func (r *Revocation) delegate(issuer *Cert) *Cert {
	r.mu.Lock()
	defer r.mu.Unlock()
	name := string(issuer.Cert.RawSubject)
	if c, ok := r.delegated[name]; ok {
		return c
	}
	eku, _ := asn1.Marshal([]asn1.ObjectIdentifier{oidOCSPSigning})
	ext := []pkix.Extension{
		{Id: oidExtendedKeyUsage, Value: eku},
		{Id: oidOCSPNoCheck, Value: []byte{0x05, 0x00}},
	}
	c := mustCert(r.t, "Test OCSP Responder", issuer, false, LeafOptions{}, nil, ext, certURLs{})
	r.delegated[name] = c
	return c
}
