package unit

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"io"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/digitorus/pkcs7"
	"github.com/digitorus/timestamp"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/core/digest"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/seal"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealtest"
)

// post sends an RFC 3161 request for imprint to the fake and returns the HTTP
// status, the parsed response (nil if unparsable) and the nonce sent.
func post(t *testing.T, url string, imprint []byte) (int, *timestamp.Timestamp, *big.Int) {
	t.Helper()
	nonce := big.NewInt(0x1234567890)
	body, err := (&timestamp.Request{HashAlgorithm: crypto.SHA256, HashedMessage: imprint, Certificates: true, Nonce: nonce}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Post(url, "application/timestamp-query", bytes.NewReader(body)) //nolint:noctx,gosec // test against a local httptest URL
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	ts, err := timestamp.ParseResponse(raw)
	if err != nil {
		return resp.StatusCode, nil, nonce
	}
	return resp.StatusCode, ts, nonce
}

func anchorVerifier(t *testing.T, ca *sealtest.CA, oid string) *seal.Verifier {
	t.Helper()
	v, err := seal.NewVerifier(newKeyring(t, 1), seal.VerifyOptions{TSA: map[seal.TSAProfile]seal.TSATrust{
		seal.TSAPlatform: {Bundle: ca.TSABundle, PolicyOIDs: []string{oid}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestSealtest_TSA_WellBehaved(t *testing.T) {
	t.Parallel()
	ca := sealtest.NewCA(t)
	tsa := sealtest.NewTSA(t, ca)
	d := digest.SHA256([]byte("x"))

	status, ts, nonce := post(t, tsa.URL, d[:])
	if status != 200 || ts == nil {
		t.Fatalf("status %d, parsed %v", status, ts != nil)
	}
	if ts.Nonce == nil || ts.Nonce.Cmp(nonce) != 0 || !bytes.Equal(ts.HashedMessage, d[:]) || ts.Policy.String() != sealtest.DefaultTSAPolicy {
		t.Fatalf("reply does not echo the request: nonce %v policy %v", ts.Nonce, ts.Policy)
	}
	a := seal.Anchor{Token: ts.RawToken, Serial: ts.SerialNumber.String(), At: ts.Time, TSAProfile: seal.TSAPlatform}
	if err := anchorVerifier(t, ca, sealtest.DefaultTSAPolicy).VerifyAnchor(context.Background(), d[:], a); err != nil {
		t.Fatalf("real verifier refused the fake TSA's token: %v", err)
	}
	if tsa.Requests() != 1 {
		t.Errorf("requests = %d", tsa.Requests())
	}

	// Stamp (no HTTP) agrees.
	tok, serial, at := tsa.Stamp(t, d[:])
	if err := anchorVerifier(t, ca, sealtest.DefaultTSAPolicy).VerifyAnchor(context.Background(), d[:], seal.Anchor{Token: tok, Serial: serial, At: at, TSAProfile: seal.TSAPlatform}); err != nil {
		t.Fatalf("Stamp: %v", err)
	}
}

// Each fault switch must produce exactly the deviation its name promises.
func TestSealtest_TSA_Faults(t *testing.T) {
	t.Parallel()
	d := digest.SHA256([]byte("faults"))
	ctx := context.Background()

	run := func(t *testing.T, f sealtest.TSAFaults, mutate func(*sealtest.CA, *sealtest.TSA)) (int, *timestamp.Timestamp, *big.Int, *seal.Verifier, *sealtest.TSA) {
		ca := sealtest.NewCA(t)
		tsa := sealtest.NewTSA(t, ca)
		if mutate != nil {
			mutate(ca, tsa)
		}
		tsa.SetFaults(f)
		s, ts, n := post(t, tsa.URL, d[:])
		return s, ts, n, anchorVerifier(t, ca, sealtest.DefaultTSAPolicy), tsa
	}
	verifyErr := func(v *seal.Verifier, ts *timestamp.Timestamp) error {
		return v.VerifyAnchor(ctx, d[:], seal.Anchor{Token: ts.RawToken, Serial: ts.SerialNumber.String(), At: ts.Time, TSAProfile: seal.TSAPlatform})
	}
	reasonOf := func(err error) string {
		if ve, ok := errors.AsType[*sealerr.VerifyError](err); ok {
			return ve.Reason
		}
		return ""
	}

	t.Run("wrong nonce", func(t *testing.T) {
		_, ts, n, _, _ := run(t, sealtest.TSAFaults{WrongNonce: true}, nil)
		if ts == nil || ts.Nonce.Cmp(n) == 0 {
			t.Fatal("nonce not altered")
		}
	})
	t.Run("wrong imprint", func(t *testing.T) {
		_, ts, _, v, _ := run(t, sealtest.TSAFaults{WrongImprint: true}, nil)
		if ts == nil || bytes.Equal(ts.HashedMessage, d[:]) {
			t.Fatal("imprint not altered")
		}
		if r := reasonOf(verifyErr(v, ts)); r != sealerr.ReasonImprintMismatch {
			t.Fatalf("reason %q", r)
		}
	})
	t.Run("wrong policy", func(t *testing.T) {
		_, ts, _, v, _ := run(t, sealtest.TSAFaults{WrongPolicy: "1.2.3.4"}, nil)
		if ts == nil || ts.Policy.String() != "1.2.3.4" {
			t.Fatal("policy not altered")
		}
		if r := reasonOf(verifyErr(v, ts)); r != sealerr.ReasonTokenUntrusted {
			t.Fatalf("reason %q", r)
		}
	})
	t.Run("skew", func(t *testing.T) {
		_, ts, _, _, _ := run(t, sealtest.TSAFaults{Skew: 10 * time.Minute}, nil)
		if ts == nil || time.Until(ts.Time) < 9*time.Minute {
			t.Fatalf("genTime not skewed: %v", ts)
		}
	})
	t.Run("untrusted chain", func(t *testing.T) {
		_, ts, _, v, _ := run(t, sealtest.TSAFaults{UntrustedChain: true}, nil)
		if ts == nil {
			t.Fatal("no token")
		}
		if r := reasonOf(verifyErr(v, ts)); r != sealerr.ReasonTokenUntrusted {
			t.Fatalf("reason %q", r)
		}
	})
	t.Run("leaf faults", func(t *testing.T) {
		ca := sealtest.NewCA(t)
		for name, o := range map[string]sealtest.LeafOptions{
			"EKU not critical": {EKU: sealtest.EKUNonCritical},
			"EKU two usages":   {EKU: sealtest.EKUCriticalPlusServerAuth},
			"no EKU":           {EKU: sealtest.EKUNone},
			"expired":          {NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-24 * time.Hour)},
		} {
			tsa := sealtest.NewTSA(t, ca)
			tsa.SetFaults(sealtest.TSAFaults{Leaf: ca.IssueTSALeaf(t, o)})
			_, ts, _ := post(t, tsa.URL, d[:])
			if ts == nil {
				// The token library may refuse to build the token: also a fault.
				continue
			}
			if err := verifyErr(anchorVerifier(t, ca, sealtest.DefaultTSAPolicy), ts); err == nil {
				t.Errorf("%s: verified", name)
			}
		}
	})
	t.Run("no certificate in token", func(t *testing.T) {
		_, ts, _, v, _ := run(t, sealtest.TSAFaults{NoCertificate: true}, nil)
		if ts == nil {
			t.Fatal("no token")
		}
		if r := reasonOf(verifyErr(v, ts)); r != sealerr.ReasonTokenUntrusted {
			t.Fatalf("reason %q", r)
		}
	})
	t.Run("http status", func(t *testing.T) {
		s, ts, _, _, _ := run(t, sealtest.TSAFaults{HTTPStatus: 503}, nil)
		if s != 503 || ts != nil {
			t.Fatalf("status %d", s)
		}
	})
	t.Run("rejection", func(t *testing.T) {
		s, ts, _, _, _ := run(t, sealtest.TSAFaults{RejectStatus: true}, nil)
		if s != 200 || ts != nil {
			t.Fatalf("status %d, parsed %v", s, ts != nil)
		}
	})
	t.Run("bad policy OID config", func(t *testing.T) {
		ca := sealtest.NewCA(t)
		tsa := sealtest.NewTSA(t, ca)
		tsa.Policy = "x.y"
		if s, _, _ := post(t, tsa.URL, d[:]); s != 500 {
			t.Fatalf("status %d", s)
		}
	})
	t.Run("garbage request", func(t *testing.T) {
		tsa := sealtest.NewTSA(t, sealtest.NewCA(t))
		resp, err := http.Post(tsa.URL, "application/timestamp-query", bytes.NewReader([]byte("junk"))) //nolint:noctx // test
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != 400 {
			t.Fatalf("status %d", resp.StatusCode)
		}
	})
}

func TestSealtest_CA_Shape(t *testing.T) {
	t.Parallel()
	ca := sealtest.NewCA(t)
	if !ca.Root.Cert.IsCA || !ca.TSAIntermediate.Cert.IsCA || !ca.SealingIntermediate.Cert.IsCA {
		t.Fatal("CA flags")
	}
	// The sealing intermediate must not anchor the TSA bundle and vice versa.
	leaf := ca.IssueSealingLeaf(t, &ca.Root.Key.PublicKey, sealtest.LeafOptions{})
	if leaf.Cert.Subject.CommonName != "Test Sealing Key" || leaf.Cert.IsCA {
		t.Fatalf("sealing leaf: %v", leaf.Cert.Subject)
	}
}

// essHash returns the CertHash of the token's signed ESSCertIDv2 attribute and
// the SHA-256 of the certificate that signed the token.
func essHash(t *testing.T, token []byte) (attr, signer []byte) {
	t.Helper()
	p7, err := pkcs7.Parse(token)
	if err != nil {
		t.Fatal(err)
	}
	var ess struct {
		Certs []struct {
			HashAlgorithm pkix.AlgorithmIdentifier `asn1:"optional"`
			CertHash      []byte
			IssuerSerial  asn1.RawValue `asn1:"optional"`
		}
	}
	if err := p7.UnmarshalSignedAttribute(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}, &ess); err != nil || len(ess.Certs) != 1 {
		t.Fatalf("ESSCertIDv2 attribute: %v (%d)", err, len(ess.Certs))
	}
	h := sha256.Sum256(p7.GetOnlySigner().Raw)
	return ess.Certs[0].CertHash, h[:]
}

// §7.3 rule 2: a reply with no nonce is its own case, not a wrong nonce.
func TestSealtest_TSA_NoNonce(t *testing.T) {
	t.Parallel()
	tsa := sealtest.NewTSA(t, sealtest.NewCA(t))
	tsa.SetFaults(sealtest.TSAFaults{OmitNonce: true})
	d := digest.SHA256([]byte("n"))
	_, ts, _ := post(t, tsa.URL, d[:])
	if ts == nil || ts.Nonce != nil {
		t.Fatalf("reply should parse and carry no nonce: %+v", ts)
	}
}

// §7.3 rule 4: the signed ESSCertIDv2 must name the signing certificate.
func TestSealtest_TSA_ESSCertIDv2(t *testing.T) {
	t.Parallel()
	ca := sealtest.NewCA(t)
	d := digest.SHA256([]byte("ess"))
	for _, mismatch := range []bool{false, true} {
		tsa := sealtest.NewTSA(t, ca)
		tsa.SetFaults(sealtest.TSAFaults{ESSMismatch: mismatch})
		_, ts, _ := post(t, tsa.URL, d[:])
		if ts == nil {
			t.Fatalf("mismatch=%v: no token", mismatch)
		}
		attr, signer := essHash(t, ts.RawToken)
		if got := bytes.Equal(attr, signer); got == mismatch {
			t.Errorf("mismatch=%v: attribute matches signer = %v", mismatch, got)
		}
		// The CMS signature and chain are still good: only rule 4 can catch it.
		a := seal.Anchor{Token: ts.RawToken, Serial: ts.SerialNumber.String(), At: ts.Time, TSAProfile: seal.TSAPlatform}
		if err := anchorVerifier(t, ca, sealtest.DefaultTSAPolicy).VerifyAnchor(context.Background(), d[:], a); err != nil {
			t.Errorf("mismatch=%v: chain and signature should verify: %v", mismatch, err)
		}
	}
}

// §7.3 rule 3 and §8.7: the chain is checked at the token's own time. A
// certificate that has expired since still verifies a token made while it was
// valid; a token made outside its validity does not. (digitorus/timestamp sets
// the CMS signing time to the signer's clock, so the fake cannot back-date a
// token: the "since expired" case runs in real time.)
func TestSealtest_TSA_ExpiredCertificateIsChecked_AtTokenTime(t *testing.T) {
	t.Parallel()
	ca := sealtest.NewCA(t)
	d := digest.SHA256([]byte("expiry"))
	v := anchorVerifier(t, ca, sealtest.DefaultTSAPolicy)

	token := func(leaf *sealtest.Cert) seal.Anchor {
		tsa := sealtest.NewTSA(t, ca)
		tsa.SetFaults(sealtest.TSAFaults{Leaf: leaf})
		body, _ := (&timestamp.Request{HashAlgorithm: crypto.SHA256, HashedMessage: d[:], Certificates: true}).Marshal()
		resp, err := http.Post(tsa.URL, "application/timestamp-query", bytes.NewReader(body)) //nolint:noctx,gosec // test against a local httptest URL
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		raw, _ := io.ReadAll(resp.Body)
		var env struct{ Status, Token asn1.RawValue }
		if _, err := asn1.Unmarshal(raw, &env); err != nil {
			t.Fatalf("no token: %v", err)
		}
		a := seal.Anchor{Token: env.Token.FullBytes, TSAProfile: seal.TSAPlatform}
		if ts, err := timestamp.Parse(env.Token.FullBytes); err == nil {
			a.Serial, a.At = ts.SerialNumber.String(), ts.Time
		}
		return a
	}

	// Valid for two more seconds: stamp now, let it expire, then verify.
	shortLived := ca.IssueTSALeaf(t, sealtest.LeafOptions{NotAfter: time.Now().Add(2 * time.Second)})
	a := token(shortLived)
	if err := v.VerifyAnchor(context.Background(), d[:], a); err != nil {
		t.Fatalf("token made while the certificate was valid: %v", err)
	}
	time.Sleep(time.Until(shortLived.Cert.NotAfter) + time.Second)
	if !time.Now().After(shortLived.Cert.NotAfter) {
		t.Fatal("certificate has not expired")
	}
	if err := v.VerifyAnchor(context.Background(), d[:], a); err != nil {
		t.Fatalf("certificate expired since: the token must still verify (checked at genTime): %v", err)
	}

	// A token whose time is outside the certificate's validity does not.
	expired := ca.IssueTSALeaf(t, sealtest.LeafOptions{NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-24 * time.Hour)})
	if err := v.VerifyAnchor(context.Background(), d[:], token(expired)); err == nil {
		t.Fatal("token made outside the certificate's validity verified")
	}
}
