package pdf

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"

	"github.com/digitorus/pkcs7"
)

// Errors of the CMS signature (LLD §8.6 steps 4 and 7).
var (
	// ErrCMS: the signature container is malformed, has not exactly one signer
	// or one timestamp token, uses a digest other than SHA-256, or its
	// signature does not verify. Callers map it to signature_invalid.
	ErrCMS = errors.New("pdf: CMS signature invalid")
	// ErrDigest: the signed message digest differs from the covered bytes:
	// the document was altered after signing. Callers map it to hash_mismatch.
	ErrDigest = errors.New("pdf: covered bytes do not match the signed digest")
	// ErrToken is carried (with ErrCMS) when the signer does not hold exactly one
	// signature time-stamp token. A seal maps it to a timestamp failure.
	ErrToken = errors.New("pdf: not exactly one signature time-stamp token")
)

var oidTimestampToken = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 14}

// CMS is the verified content of a PAdES signature.
type CMS struct {
	// Signer is the leaf certificate; Certs are all embedded certificates.
	Signer *x509.Certificate
	Certs  []*x509.Certificate
	// SignatureValue is the signature bytes; the timestamp imprint covers
	// their SHA-256.
	SignatureValue []byte
	// Token is the DER signature time-stamp token (unsigned attribute).
	Token []byte
}

// VerifyCMS verifies the detached CMS signature in contents (the padded
// /Contents value) over covered, SHA-256 only, with exactly one signer and
// exactly one signature time-stamp token (LLD §8.6 steps 4 and 7). It does not
// judge the certificates: chain, key binding and token trust are the caller's.
func VerifyCMS(contents, covered []byte) (*CMS, error) {
	var der asn1.RawValue
	if _, err := asn1.Unmarshal(contents, &der); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCMS, err)
	}
	p7, err := pkcs7.Parse(der.FullBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCMS, err)
	}
	if len(p7.Signers) != 1 {
		return nil, fmt.Errorf("%w: %d signers", ErrCMS, len(p7.Signers))
	}
	si := p7.Signers[0]
	if !si.DigestAlgorithm.Algorithm.Equal(pkcs7.OIDDigestAlgorithmSHA256) {
		return nil, fmt.Errorf("%w: digest algorithm %s is not SHA-256", ErrCMS, si.DigestAlgorithm.Algorithm)
	}
	signer := p7.GetOnlySigner()
	if signer == nil {
		return nil, fmt.Errorf("%w: no single signer certificate", ErrCMS)
	}
	p7.Content = covered
	if err := p7.Verify(); err != nil {
		var mm *pkcs7.MessageDigestMismatchError
		if errors.As(err, &mm) {
			return nil, ErrDigest
		}
		return nil, fmt.Errorf("%w: %w", ErrCMS, err)
	}

	var token []byte
	n := 0
	for _, at := range si.UnauthenticatedAttributes {
		if at.Type.Equal(oidTimestampToken) {
			n++
			token = at.Value.Bytes
		}
	}
	if n != 1 {
		return nil, fmt.Errorf("%w: %w: %d found", ErrCMS, ErrToken, n)
	}
	var tok asn1.RawValue
	if rest, err := asn1.Unmarshal(token, &tok); err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("%w: %w: bad encoding", ErrCMS, ErrToken)
	}
	return &CMS{Signer: signer, Certs: p7.Certificates, SignatureValue: si.EncryptedDigest, Token: tok.FullBytes}, nil
}
