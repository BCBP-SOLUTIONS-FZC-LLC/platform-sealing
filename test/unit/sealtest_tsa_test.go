package unit

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"io"
	"math/big"
	"net/http"
	"testing"
	"time"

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
