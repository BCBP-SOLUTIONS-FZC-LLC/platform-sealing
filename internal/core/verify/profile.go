package verify

import (
	"crypto/sha1" //nolint:gosec // ESSCertID (RFC 2634) names the certificate by SHA-1; this is an identifier match, not a signature
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"time"

	"github.com/digitorus/pkcs7"
)

// ErrProfile: a token that verified fails the request-time profile of LLD §7.3
// rule 4: wrong policy OID, an ESSCertID that does not name the signing
// certificate, or a genTime outside the allowed skew.
var ErrProfile = errors.New("verify: token profile")

var (
	oidSigningCertificate   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 12}
	oidSigningCertificateV2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}

	oidSHA256 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
)

// CheckProfile applies rule 4 of LLD §7.3 to a token that CheckToken accepted:
//
//   - its policy OID equals policy, the one requested;
//   - its signed ESSCertIDv2 (RFC 5816) or ESSCertID attribute names the
//     certificate that signed it (without this a token could be re-signed
//     under another certificate of the same chain);
//   - its genTime is within maxSkew of now. This is a request-time rule: a
//     verifier later does not apply it.
//
// Every failure wraps ErrProfile.
func CheckProfile(raw []byte, tok Token, policy asn1.ObjectIdentifier, now time.Time, maxSkew time.Duration) error {
	if !tok.Policy.Equal(policy) {
		return fmt.Errorf("%w: policy OID %s, wanted %s", ErrProfile, tok.Policy, policy)
	}
	if d := now.Sub(tok.Time); d > maxSkew || d < -maxSkew {
		return fmt.Errorf("%w: genTime %s from the local clock is outside the %s skew", ErrProfile, d.Round(time.Second), maxSkew)
	}
	if tok.Signer == nil {
		return fmt.Errorf("%w: no signing certificate", ErrProfile)
	}
	p7, err := pkcs7.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrProfile, err)
	}
	return checkESS(p7, tok.Signer.Raw)
}

type essCertID struct {
	HashAlgorithm pkix.AlgorithmIdentifier `asn1:"optional"`
	CertHash      []byte
	IssuerSerial  asn1.RawValue `asn1:"optional"`
}

type signingCertificate struct {
	Certs []essCertID
	// policies are not used
	Policies asn1.RawValue `asn1:"optional"`
}

// checkESS requires a signed signing-certificate attribute whose first
// certificate identifier is the hash of the signer's DER certificate. v2 names
// its hash algorithm (SHA-256 by default); v1 is SHA-1 by definition.
func checkESS(p7 *pkcs7.PKCS7, signerDER []byte) error {
	var v2 signingCertificate
	if err := p7.UnmarshalSignedAttribute(oidSigningCertificateV2, &v2); err == nil {
		if len(v2.Certs) == 0 {
			return fmt.Errorf("%w: ESSCertIDv2 names no certificate", ErrProfile)
		}
		id := v2.Certs[0]
		sum, err := essHash(id.HashAlgorithm.Algorithm, signerDER)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrProfile, err)
		}
		if subtle.ConstantTimeCompare(id.CertHash, sum) != 1 {
			return fmt.Errorf("%w: ESSCertIDv2 does not name the signing certificate", ErrProfile)
		}
		return nil
	}
	var v1 signingCertificate
	if err := p7.UnmarshalSignedAttribute(oidSigningCertificate, &v1); err == nil {
		if len(v1.Certs) == 0 {
			return fmt.Errorf("%w: ESSCertID names no certificate", ErrProfile)
		}
		sum := sha1.Sum(signerDER) //nolint:gosec // see the import
		if subtle.ConstantTimeCompare(v1.Certs[0].CertHash, sum[:]) != 1 {
			return fmt.Errorf("%w: ESSCertID does not name the signing certificate", ErrProfile)
		}
		return nil
	}
	return fmt.Errorf("%w: the token has no signed signing-certificate attribute", ErrProfile)
}

// essHash hashes der with the algorithm an ESSCertIDv2 names; an absent
// algorithm (an empty OID) is SHA-256, the RFC 5816 default.
func essHash(alg asn1.ObjectIdentifier, der []byte) ([]byte, error) {
	switch {
	case len(alg) == 0, alg.Equal(oidSHA256):
		s := sha256.Sum256(der)
		return s[:], nil
	case alg.Equal(oidSHA384):
		s := sha512.Sum384(der)
		return s[:], nil
	case alg.Equal(oidSHA512):
		s := sha512.Sum512(der)
		return s[:], nil
	}
	return nil, fmt.Errorf("ESSCertIDv2 hash algorithm %s is not supported", alg)
}
