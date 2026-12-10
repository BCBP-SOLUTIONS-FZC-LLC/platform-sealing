package verify

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"errors"
)

// ErrSignature: the key is not an ECDSA P-256 public key, or the signature
// does not verify over the digest. pkg/seal maps it to signature_invalid.
var ErrSignature = errors.New("verify: signature invalid")

// Signature verifies an ASN.1 DER ECDSA signature over a SHA-256 digest with
// an ECDSA P-256 public key (LLD §1.8 SL-D-5, §8.4 step 2). Any other key type
// or curve is refused.
func Signature(pub crypto.PublicKey, digest, sig []byte) error {
	k, ok := pub.(*ecdsa.PublicKey)
	if !ok || k.Curve != elliptic.P256() {
		return ErrSignature
	}
	if !ecdsa.VerifyASN1(k, digest, sig) {
		return ErrSignature
	}
	return nil
}
