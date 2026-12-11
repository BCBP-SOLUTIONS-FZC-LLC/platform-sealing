package pdf

import (
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/core/verify"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
)

// Trust is one chain's anchors and chain elements (LLD §4.4).
type Trust struct {
	Roots, Intermediates *x509.CertPool
}

// LongTerm is the input of the PAdES-B-LT validation of LLD §7.5.3.
type LongTerm struct {
	// T is the signature time: the genTime of the verified signature
	// timestamp. Every check is made at T, never at the current time.
	T time.Time
	// Signer and TSA are the leaf certificates of the two chains.
	Signer, TSA *x509.Certificate
	// SignerTrust is the signing bundle. When nil (local environments only,
	// §8.6 step 6) the signer chain cannot be built and is not checked.
	SignerTrust *Trust
	// TSATrust is the timestamp bundle.
	TSATrust Trust
	// Embedded are the certificates of the CMS and the token: candidates for
	// path building, never anchors.
	Embedded []*x509.Certificate
	// DSS is the verified content of the one update (CheckRevisions).
	DSS *DSS
}

// CheckLongTerm applies LLD §7.5.3 rules 2 to 5 offline: both chains build at
// T to their bundle's roots from the embedded certificates, the DSS
// certificates and the bundle's intermediates (DSS certificates are never
// anchors), and every non-root certificate has acceptable revocation evidence
// from its issuer in the DSS:
//
//   - OCSP: signed by the issuer or by a delegated responder it issued with
//     id-kp-OCSPSigning, valid at producedAt; not SHA-1; producedAt at or after
//     T and inside the certificate's own validity; status good (OCSP is
//     required for the leaves);
//   - CRL (intermediates only): signed by the issuer, not SHA-1, with
//     thisUpdate <= T < nextUpdate or thisUpdate >= T, and the serial not
//     listed.
//
// A certificate revoked at or before T, or revoked for keyCompromise or
// cACompromise at any time, is cert_revoked. Missing, stale or unusable
// evidence is revocation_missing. A chain that does not build is cert_untrusted
// (signer) or token_untrusted (TSA). The error is a *sealerr.VerifyError.
func CheckLongTerm(lt LongTerm) error {
	candidates := append([]*x509.Certificate(nil), lt.Embedded...)
	for _, der := range lt.DSS.Certs {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return &sealerr.VerifyError{Reason: sealerr.ReasonSignatureInvalid, Err: fmt.Errorf("DSS certificate: %w", err)}
		}
		candidates = append(candidates, c)
	}
	if lt.SignerTrust != nil {
		if err := verify.CheckSealingLeaf(lt.Signer); err != nil {
			return &sealerr.VerifyError{Reason: sealerr.ReasonCertUntrusted, Err: err}
		}
		if err := lt.checkChain(lt.Signer, *lt.SignerTrust, candidates, sealerr.ReasonCertUntrusted); err != nil {
			return err
		}
	}
	return lt.checkChain(lt.TSA, lt.TSATrust, candidates, sealerr.ReasonTokenUntrusted)
}

func (lt LongTerm) checkChain(leaf *x509.Certificate, tr Trust, candidates []*x509.Certificate, untrusted string) error {
	inter := x509.NewCertPool()
	if tr.Intermediates != nil {
		inter = tr.Intermediates.Clone()
	}
	for _, c := range candidates {
		inter.AddCert(c)
	}
	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots: tr.Roots, Intermediates: inter, CurrentTime: lt.T, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return &sealerr.VerifyError{Reason: untrusted, Err: err}
	}
	var first error
	for _, chain := range chains {
		err := lt.checkRevocation(chain)
		if err == nil {
			return nil
		}
		if first == nil {
			first = err
		}
	}
	return first
}

func (lt LongTerm) checkRevocation(chain []*x509.Certificate) error {
	for i := 0; i+1 < len(chain); i++ { // the root needs no evidence
		if err := lt.evidenceFor(chain[i], chain[i+1], i == 0); err != nil {
			return err
		}
	}
	return nil
}

var errNoEvidence = errors.New("no acceptable revocation evidence in the DSS")

func (lt LongTerm) evidenceFor(cert, issuer *x509.Certificate, leaf bool) error {
	var revoked, good bool
	failed := func(at time.Time, reason int) bool {
		return reason == ocsp.KeyCompromise || reason == ocsp.CACompromise || !at.After(lt.T)
	}

	for _, raw := range lt.DSS.OCSPs {
		r, err := ocsp.ParseResponseForCert(raw, cert, issuer)
		if err != nil || sha1Signed(r.SignatureAlgorithm) {
			continue
		}
		if r.Certificate != nil && !validResponder(r.Certificate, r.ProducedAt) {
			continue
		}
		if r.ProducedAt.Before(lt.T.Add(-ocspSlack)) || r.ProducedAt.Before(cert.NotBefore) || r.ProducedAt.After(cert.NotAfter) {
			continue
		}
		switch r.Status {
		case ocsp.Good:
			good = true
		case ocsp.Revoked:
			if failed(r.RevokedAt, r.RevocationReason) {
				revoked = true
			} else {
				good = true // revoked after T: the certificate was valid at T
			}
		}
	}
	if !leaf { // CRLs are accepted for intermediates only
		for _, raw := range lt.DSS.CRLs {
			crl, err := x509.ParseRevocationList(raw)
			if err != nil || sha1Signed(crl.SignatureAlgorithm) || crl.CheckSignatureFrom(issuer) != nil {
				continue
			}
			current := !crl.ThisUpdate.After(lt.T) && !crl.NextUpdate.IsZero() && lt.T.Before(crl.NextUpdate)
			if !current && crl.ThisUpdate.Before(lt.T) {
				continue
			}
			// Listed with a revocation after T and no compromise reason, or
			// not listed at all, shows the certificate was fine at T.
			failsAtT := false
			for _, e := range crl.RevokedCertificateEntries {
				if e.SerialNumber.Cmp(cert.SerialNumber) == 0 && failed(e.RevocationTime, e.ReasonCode) {
					failsAtT = true
				}
			}
			revoked = revoked || failsAtT
			good = good || !failsAtT
		}
	}
	switch {
	case revoked:
		return &sealerr.VerifyError{Reason: sealerr.ReasonCertRevoked, Err: fmt.Errorf("certificate %q", cert.Subject.CommonName)}
	case !good:
		return &sealerr.VerifyError{Reason: sealerr.ReasonRevocationMissing, Err: fmt.Errorf("%w: %q", errNoEvidence, cert.Subject.CommonName)}
	}
	return nil
}

// validResponder: a delegated responder certificate carries id-kp-OCSPSigning
// and is valid when it signed (LLD §7.5.1 rule 1). That the issuer issued it
// was already checked by ParseResponseForCert.
func validResponder(c *x509.Certificate, at time.Time) bool {
	if at.Before(c.NotBefore) || at.After(c.NotAfter) {
		return false
	}
	for _, u := range c.ExtKeyUsage {
		if u == x509.ExtKeyUsageOCSPSigning {
			return true
		}
	}
	return false
}

// sha1Signed reports the weak signature algorithms evidence must not use
// (§7.5.3 rule 5): SHA-1, and MD2 and MD5, which are weaker still.
// ocspSlack is how far before T a response's producedAt may lie (LLD §7.5.1
// rule 1, delta #31): EU DSS's responder truncates producedAt to the minute.
const ocspSlack = 60 * time.Second

func sha1Signed(a x509.SignatureAlgorithm) bool {
	return a == x509.SHA1WithRSA || a == x509.ECDSAWithSHA1 || a == x509.DSAWithSHA1 ||
		a == x509.MD2WithRSA || a == x509.MD5WithRSA
}

// CheckSignerChain builds the signer's chain at t from the embedded
// certificates and the bundle (LLD §8.6 step 6), without revocation evidence:
// the check for a B-T PDF accepted through AcceptBT. A failure is cert_untrusted.
func CheckSignerChain(signer *x509.Certificate, tr Trust, embedded []*x509.Certificate, t time.Time) error {
	if err := verify.CheckSealingLeaf(signer); err != nil {
		return &sealerr.VerifyError{Reason: sealerr.ReasonCertUntrusted, Err: err}
	}
	inter := x509.NewCertPool()
	if tr.Intermediates != nil {
		inter = tr.Intermediates.Clone()
	}
	for _, c := range embedded {
		inter.AddCert(c)
	}
	if _, err := signer.Verify(x509.VerifyOptions{
		Roots: tr.Roots, Intermediates: inter, CurrentTime: t, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return &sealerr.VerifyError{Reason: sealerr.ReasonCertUntrusted, Err: err}
	}
	return nil
}
