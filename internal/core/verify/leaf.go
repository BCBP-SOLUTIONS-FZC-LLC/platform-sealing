package verify

import (
	"crypto/x509"
	"errors"
)

// ErrLeaf is a sealing certificate that must not sign records or documents.
var ErrLeaf = errors.New("sealing certificate is not fit to sign")

// CheckSealingLeaf is the usage check of a sealing (signer) certificate, on top
// of the chain building the callers do: it is not a CA, and when it carries a
// key-usage extension that extension allows digital signatures (digitalSignature
// or contentCommitment). A certificate with no key-usage extension is accepted,
// as RFC 5280 treats it as unrestricted.
//
// Its extended key usage must not be only a purpose that is not signing a
// document: serverAuth, codeSigning, timeStamping and OCSPSigning, alone or
// together, refuse the certificate (delta #58). An unknown or signing-like
// purpose, such as emailProtection or clientAuth, is accepted, because the
// platform PKI's profile is not ours to narrow and a stricter rule could refuse
// stored evidence.
func CheckSealingLeaf(c *x509.Certificate) error {
	switch {
	case c == nil:
		return errors.Join(ErrLeaf, errors.New("no certificate"))
	case c.IsCA:
		return errors.Join(ErrLeaf, errors.New("it is a CA certificate"))
	case c.KeyUsage != 0 && c.KeyUsage&(x509.KeyUsageDigitalSignature|x509.KeyUsageContentCommitment) == 0:
		return errors.Join(ErrLeaf, errors.New("its key usage does not allow signatures"))
	case onlyNonSigningPurposes(c):
		return errors.Join(ErrLeaf, errors.New("its extended key usage is for another purpose"))
	}
	return nil
}

// onlyNonSigningPurposes reports whether c states extended key usages and every
// one of them is a purpose other than signing.
func onlyNonSigningPurposes(c *x509.Certificate) bool {
	if len(c.ExtKeyUsage) == 0 || len(c.UnknownExtKeyUsage) != 0 {
		return false
	}
	for _, u := range c.ExtKeyUsage {
		switch u {
		case x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageCodeSigning, x509.ExtKeyUsageTimeStamping, x509.ExtKeyUsageOCSPSigning:
		default:
			return false
		}
	}
	return true
}
