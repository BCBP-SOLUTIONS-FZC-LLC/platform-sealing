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
func CheckSealingLeaf(c *x509.Certificate) error {
	switch {
	case c == nil:
		return errors.Join(ErrLeaf, errors.New("no certificate"))
	case c.IsCA:
		return errors.Join(ErrLeaf, errors.New("it is a CA certificate"))
	case c.KeyUsage != 0 && c.KeyUsage&(x509.KeyUsageDigitalSignature|x509.KeyUsageContentCommitment) == 0:
		return errors.Join(ErrLeaf, errors.New("its key usage does not allow signatures"))
	}
	return nil
}
