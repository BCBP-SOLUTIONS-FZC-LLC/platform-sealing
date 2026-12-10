package unit

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"io"
	"net/http"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealtest"
)

func get(t *testing.T, url string) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

// ocspFor asks the fake the way an OCSP client does, from the AIA URL in the
// certificate itself, and parses the answer with x/crypto/ocsp.
func ocspFor(t *testing.T, leaf, issuer *x509.Certificate, post bool) (*ocsp.Response, error) {
	t.Helper()
	if len(leaf.OCSPServer) != 1 {
		t.Fatalf("certificate has no AIA OCSP URL: %v", leaf.OCSPServer)
	}
	body, err := ocsp.CreateRequest(leaf, issuer, nil)
	if err != nil {
		t.Fatal(err)
	}
	var data []byte
	if post {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, leaf.OCSPServer[0], bytes.NewReader(body))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		data, _ = io.ReadAll(resp.Body)
	} else {
		_, data = get(t, leaf.OCSPServer[0]+"/"+base64.StdEncoding.EncodeToString(body))
	}
	return ocsp.ParseResponse(data, issuer)
}

func TestSealtest_CA_CarriesAIAandCDP(t *testing.T) {
	t.Parallel()
	ca := sealtest.NewCA(t)
	tsaLeaf := ca.IssueTSALeaf(t, sealtest.LeafOptions{})
	sealLeaf := ca.IssueSealingLeaf(t, &ca.Root.Key.PublicKey, sealtest.LeafOptions{})

	if len(ca.Root.Cert.OCSPServer) != 0 || len(ca.Root.Cert.CRLDistributionPoints) != 0 {
		t.Error("the root needs no revocation URLs")
	}
	for _, c := range []*sealtest.Cert{ca.TSAIntermediate, ca.SealingIntermediate} {
		if len(c.Cert.CRLDistributionPoints) != 1 || len(c.Cert.OCSPServer) != 1 || len(c.Cert.IssuingCertificateURL) != 1 {
			t.Errorf("%s: CDP %v AIA %v %v", c.Cert.Subject.CommonName, c.Cert.CRLDistributionPoints, c.Cert.OCSPServer, c.Cert.IssuingCertificateURL)
		}
	}
	// Leaves get OCSP and no CRL: no fallback from OCSP to CRL (§7.5.1 rule 4).
	for _, c := range []*sealtest.Cert{tsaLeaf, sealLeaf} {
		if len(c.Cert.OCSPServer) != 1 || len(c.Cert.CRLDistributionPoints) != 0 {
			t.Errorf("%s: OCSP %v CDP %v", c.Cert.Subject.CommonName, c.Cert.OCSPServer, c.Cert.CRLDistributionPoints)
		}
	}
	// NewCA alone works: the endpoint answers 503 until NewRevocation.
	if status, _ := get(t, ca.RevocationURL+"/crl/root.crl"); status != 503 {
		t.Fatalf("before NewRevocation: %d", status)
	}
	sealtest.NewRevocation(t, ca)
	if status, _ := get(t, ca.RevocationURL+"/crl/root.crl"); status != 200 {
		t.Fatalf("after NewRevocation: %d", status)
	}
}

func TestSealtest_Revocation_OCSP(t *testing.T) {
	t.Parallel()
	ca := sealtest.NewCA(t)
	rev := sealtest.NewRevocation(t, ca)
	leaf := ca.IssueTSALeaf(t, sealtest.LeafOptions{})

	t.Run("good, both transports", func(t *testing.T) {
		for _, post := range []bool{true, false} {
			r, err := ocspFor(t, leaf.Cert, ca.TSAIntermediate.Cert, post)
			if err != nil {
				t.Fatal(err)
			}
			if r.Status != ocsp.Good || r.SerialNumber.Cmp(leaf.Cert.SerialNumber) != 0 {
				t.Fatalf("status %d serial %v", r.Status, r.SerialNumber)
			}
			// producedAt is the current second, not the minute: a fresh answer
			// is never earlier than a token made just before it (§7.5.1 rule 1).
			if d := time.Since(r.ProducedAt); d < 0 || d > 5*time.Second {
				t.Errorf("producedAt %v", r.ProducedAt)
			}
		}
		if rev.OCSPRequests() != 2 {
			t.Errorf("requests %d", rev.OCSPRequests())
		}
	})
	t.Run("revoked with time and reason", func(t *testing.T) {
		other := ca.IssueTSALeaf(t, sealtest.LeafOptions{})
		at := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
		rev.Revoke(other, at, ocsp.KeyCompromise)
		r, err := ocspFor(t, other.Cert, ca.TSAIntermediate.Cert, true)
		if err != nil {
			t.Fatal(err)
		}
		if r.Status != ocsp.Revoked || !r.RevokedAt.Equal(at) || r.RevocationReason != ocsp.KeyCompromise {
			t.Fatalf("%d %v %d", r.Status, r.RevokedAt, r.RevocationReason)
		}
	})
	t.Run("unknown", func(t *testing.T) {
		other := ca.IssueTSALeaf(t, sealtest.LeafOptions{})
		rev.MarkUnknown(other)
		if r, err := ocspFor(t, other.Cert, ca.TSAIntermediate.Cert, true); err != nil || r.Status != ocsp.Unknown {
			t.Fatalf("%v %v", r, err)
		}
		rev.SetFaults(sealtest.RevocationFaults{UnknownAll: true})
		defer rev.SetFaults(sealtest.RevocationFaults{})
		if r, err := ocspFor(t, leaf.Cert, ca.TSAIntermediate.Cert, true); err != nil || r.Status != ocsp.Unknown {
			t.Fatalf("UnknownAll: %v %v", r, err)
		}
	})
	t.Run("stale producedAt", func(t *testing.T) {
		rev.SetFaults(sealtest.RevocationFaults{ProducedAtOffset: -time.Hour})
		defer rev.SetFaults(sealtest.RevocationFaults{})
		r, err := ocspFor(t, leaf.Cert, ca.TSAIntermediate.Cert, true)
		if err != nil {
			t.Fatal(err)
		}
		if time.Since(r.ProducedAt) < 59*time.Minute {
			t.Fatalf("producedAt %v is not stale", r.ProducedAt)
		}
	})
	t.Run("SHA-1 signed", func(t *testing.T) {
		rev.SetFaults(sealtest.RevocationFaults{SHA1Signed: true})
		defer rev.SetFaults(sealtest.RevocationFaults{})
		// x/crypto still verifies it and reports the algorithm: rejecting
		// SHA-1 is the caller's rule (§7.5.1, §7.5.3 rule 5).
		r, err := ocspFor(t, leaf.Cert, ca.TSAIntermediate.Cert, true)
		if err != nil {
			t.Fatal(err)
		}
		if r.SignatureAlgorithm != x509.ECDSAWithSHA1 {
			t.Fatalf("signature algorithm %v", r.SignatureAlgorithm)
		}
	})
	t.Run("delegated responder", func(t *testing.T) {
		rev.SetFaults(sealtest.RevocationFaults{Delegated: true})
		defer rev.SetFaults(sealtest.RevocationFaults{})
		for i := 0; i < 2; i++ { // the second call reuses the responder certificate
			r, err := ocspFor(t, leaf.Cert, ca.TSAIntermediate.Cert, true)
			if err != nil {
				t.Fatal(err)
			}
			if r.Certificate == nil || r.Certificate.Subject.CommonName != "Test OCSP Responder" {
				t.Fatal("no delegated responder certificate in the response")
			}
			if len(r.Certificate.ExtKeyUsage) != 1 || r.Certificate.ExtKeyUsage[0] != x509.ExtKeyUsageOCSPSigning {
				t.Fatalf("EKU %v", r.Certificate.ExtKeyUsage)
			}
			nocheck := false
			for _, e := range r.Certificate.Extensions {
				nocheck = nocheck || e.Id.String() == "1.3.6.1.5.5.7.48.1.5"
			}
			if !nocheck {
				t.Fatal("responder certificate lacks id-pkix-ocsp-nocheck")
			}
		}
	})
	t.Run("outage and bad requests", func(t *testing.T) {
		rev.SetFaults(sealtest.RevocationFaults{OCSPStatus: 503})
		if status, _ := get(t, leaf.Cert.OCSPServer[0]+"/AAAA"); status != 503 {
			t.Fatalf("outage: %d", status)
		}
		rev.SetFaults(sealtest.RevocationFaults{})
		if _, err := ocspFor(t, leaf.Cert, ca.TSAIntermediate.Cert, true); err != nil {
			t.Fatal(err)
		}
		// Garbage is a malformed-request answer, not a signed one.
		_, data := get(t, ca.RevocationURL+"/ocsp/tsa/AAAA")
		if r, err := ocsp.ParseResponse(data, ca.TSAIntermediate.Cert); err == nil {
			t.Fatalf("garbage request answered: %v", r)
		}
		if status, _ := get(t, ca.RevocationURL+"/ocsp/nobody/AAAA"); status != 404 {
			t.Fatalf("unknown issuer: %d", status)
		}
	})
}

func TestSealtest_Revocation_CRL(t *testing.T) {
	t.Parallel()
	ca := sealtest.NewCA(t)
	rev := sealtest.NewRevocation(t, ca)
	crlURL := ca.TSAIntermediate.Cert.CRLDistributionPoints[0]

	fetch := func() *x509.RevocationList {
		status, der := get(t, crlURL)
		if status != 200 {
			t.Fatalf("status %d", status)
		}
		crl, err := x509.ParseRevocationList(der)
		if err != nil {
			t.Fatal(err)
		}
		if err := crl.CheckSignatureFrom(ca.Root.Cert); err != nil {
			t.Fatalf("not signed by the Root: %v", err)
		}
		return crl
	}

	crl := fetch()
	if len(crl.RevokedCertificateEntries) != 0 || !crl.NextUpdate.After(time.Now()) {
		t.Fatalf("fresh CRL: %d entries, nextUpdate %v", len(crl.RevokedCertificateEntries), crl.NextUpdate)
	}
	first := crl.Number

	at := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	rev.Revoke(ca.SealingIntermediate, at, ocsp.CessationOfOperation)
	// A revoked leaf is not on the Root's CRL: the Root only revokes its own.
	rev.Revoke(ca.IssueTSALeaf(t, sealtest.LeafOptions{}), at, ocsp.KeyCompromise)
	crl = fetch()
	if len(crl.RevokedCertificateEntries) != 1 {
		t.Fatalf("%d entries", len(crl.RevokedCertificateEntries))
	}
	e := crl.RevokedCertificateEntries[0]
	if e.SerialNumber.Cmp(ca.SealingIntermediate.Cert.SerialNumber) != 0 || !e.RevocationTime.Equal(at) || e.ReasonCode != ocsp.CessationOfOperation {
		t.Fatalf("entry %+v", e)
	}
	if crl.Number.Cmp(first) <= 0 {
		t.Error("CRL number did not advance")
	}

	rev.SetFaults(sealtest.RevocationFaults{CRLStale: true})
	if stale := fetch(); !stale.NextUpdate.Before(time.Now()) {
		t.Errorf("stale CRL nextUpdate %v", stale.NextUpdate)
	}
	rev.SetFaults(sealtest.RevocationFaults{CRLStatus: 500})
	if status, _ := get(t, crlURL); status != 500 || rev.CRLRequests() < 4 {
		t.Errorf("outage status %d, requests %d", status, rev.CRLRequests())
	}
}

func TestSealtest_Revocation_IssuerCertificates(t *testing.T) {
	t.Parallel()
	ca := sealtest.NewCA(t)
	sealtest.NewRevocation(t, ca)
	leaf := ca.IssueSealingLeaf(t, &ca.Root.Key.PublicKey, sealtest.LeafOptions{})

	// AIA caIssuers lets a client fetch the issuer: the leaf's is the sealing
	// intermediate, the intermediate's is the root.
	for _, tc := range []struct {
		from *x509.Certificate
		want *x509.Certificate
	}{{leaf.Cert, ca.SealingIntermediate.Cert}, {ca.SealingIntermediate.Cert, ca.Root.Cert}} {
		status, der := get(t, tc.from.IssuingCertificateURL[0])
		if status != 200 || !bytes.Equal(der, tc.want.Raw) {
			t.Fatalf("issuer of %s: status %d", tc.from.Subject.CommonName, status)
		}
	}
	if status, _ := get(t, ca.RevocationURL+"/ca/nobody.cer"); status != 404 {
		t.Fatalf("unknown issuer: %d", status)
	}
}
