package verify

import (
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"time"

	"github.com/digitorus/pkcs7"
	"github.com/digitorus/timestamp"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/core/digest"
)

// Sentinel errors. internal/core imports no pkg/*, so pkg/seal maps these to
// sealerr reasons: ErrImprint to imprint_mismatch, ErrUntrusted to
// token_untrusted.
var (
	// ErrImprint: the token's message imprint is not the expected SHA-256 digest.
	ErrImprint = errors.New("verify: token imprint mismatch")
	// ErrUntrusted: the token does not parse, is unsigned, does not chain to the
	// bundle at its own time, lacks the critical timestamping EKU, or carries a
	// policy OID that is not accepted.
	ErrUntrusted = errors.New("verify: token untrusted")
	// ErrPolicy is carried together with ErrUntrusted when the only fault is a
	// policy OID that is not accepted, so a seal can report it as a refused
	// reply (LLD §7.3 rule 4) and not as an untrusted chain.
	ErrPolicy = errors.New("verify: token policy not accepted")
)

// TokenTrust is what is needed to trust one TSA profile's tokens (LLD §4.4,
// §5.4). Roots are trust anchors; Intermediates are chain elements only.
type TokenTrust struct {
	Roots         *x509.CertPool
	Intermediates *x509.CertPool
	PolicyOIDs    []asn1.ObjectIdentifier // accepted policy OIDs, at least one
}

// NewTokenTrust builds a TokenTrust from a bundle's pools and the accepted
// policy OIDs in dotted form. It refuses a missing roots pool, an empty OID
// list and any OID that does not parse (LLD §5.4, §17.2); callers wrap the
// error as sealerr.ErrConfig.
func NewTokenTrust(roots, intermediates *x509.CertPool, policyOIDs []string) (TokenTrust, error) {
	if roots == nil {
		return TokenTrust{}, errors.New("no trust bundle roots")
	}
	if len(policyOIDs) == 0 {
		return TokenTrust{}, errors.New("no policy OID")
	}
	oids := make([]asn1.ObjectIdentifier, 0, len(policyOIDs))
	for _, s := range policyOIDs {
		oid, err := ParseOID(s)
		if err != nil {
			return TokenTrust{}, err
		}
		oids = append(oids, oid)
	}
	return TokenTrust{Roots: roots, Intermediates: intermediates, PolicyOIDs: oids}, nil
}

// Token is what a verified RFC 3161 token proves.
type Token struct {
	Time   time.Time // genTime, authoritative
	Serial *big.Int
	Policy asn1.ObjectIdentifier
	// Signer is the TSA certificate that signed the token; Certs are all the
	// certificates the token embeds (candidates for path building only).
	Signer *x509.Certificate
	Certs  []*x509.Certificate
}

var (
	oidExtKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 37}
)

// CheckToken verifies a DER RFC 3161 token against wantImprint, the expected
// SHA-256 message imprint, and the profile's trust (LLD §8.4 step 3, §8.7):
//
//   - the token parses, embeds its certificates and its CMS signature is valid
//     (a token without certificates carries nothing to verify and is refused);
//   - hash algorithm is SHA-256 and the imprint equals wantImprint, in
//     constant time (ErrImprint);
//   - the signing certificate chains through the bundle's intermediates to a
//     bundle root, at the token's own genTime, with the timestamping EKU;
//   - that certificate's extended key usage is critical and holds only
//     id-kp-timeStamping (RFC 3161 §2.3, SL-D-1);
//   - the policy OID is in PolicyOIDs.
//
// Everything except the imprint is ErrUntrusted. The genTime skew rule is not
// applied: it is a request-time rule (§7.3).
func CheckToken(raw, wantImprint []byte, tt TokenTrust) (Token, error) {
	if tt.Roots == nil || len(tt.PolicyOIDs) == 0 {
		return Token{}, fmt.Errorf("%w: no trust configured", ErrUntrusted)
	}
	ts, err := timestamp.Parse(raw)
	if err != nil {
		return Token{}, fmt.Errorf("%w: parse: %w", ErrUntrusted, err)
	}
	if !ts.AddTSACertificate || len(ts.Certificates) == 0 {
		return Token{}, fmt.Errorf("%w: token carries no certificate", ErrUntrusted)
	}

	// The imprint comes first (§8.4: imprint_mismatch before token_untrusted).
	if ts.HashAlgorithm != crypto.SHA256 || !digest.Equal(ts.HashedMessage, wantImprint) {
		return Token{}, ErrImprint
	}

	p7, err := pkcs7.Parse(raw)
	if err != nil {
		return Token{}, fmt.Errorf("%w: parse cms: %w", ErrUntrusted, err)
	}
	signer := p7.GetOnlySigner()
	if signer == nil {
		return Token{}, fmt.Errorf("%w: not exactly one signer", ErrUntrusted)
	}
	if err := checkTimestampingEKU(signer); err != nil {
		return Token{}, err
	}
	inters := tt.Intermediates
	if inters == nil {
		inters = x509.NewCertPool()
	}
	if _, err := signer.Verify(x509.VerifyOptions{
		Roots:         tt.Roots,
		Intermediates: inters, // the bundle's only: embedded certs never extend trust
		CurrentTime:   ts.Time,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	}); err != nil {
		return Token{}, fmt.Errorf("%w: chain: %w", ErrUntrusted, err)
	}
	if !policyAccepted(ts.Policy, tt.PolicyOIDs) {
		return Token{}, fmt.Errorf("%w: %w: policy OID %s not accepted", ErrUntrusted, ErrPolicy, ts.Policy)
	}
	return Token{Time: ts.Time, Serial: ts.SerialNumber, Policy: ts.Policy, Signer: signer, Certs: ts.Certificates}, nil
}

// checkTimestampingEKU requires the extended key usage extension to be
// critical and to hold id-kp-timeStamping and nothing else.
func checkTimestampingEKU(c *x509.Certificate) error {
	var found bool
	for _, e := range c.Extensions {
		if e.Id.Equal(oidExtKeyUsage) {
			found = true
			if !e.Critical {
				return fmt.Errorf("%w: TSA certificate EKU is not critical", ErrUntrusted)
			}
		}
	}
	if !found {
		return fmt.Errorf("%w: TSA certificate has no EKU", ErrUntrusted)
	}
	if len(c.ExtKeyUsage) != 1 || c.ExtKeyUsage[0] != x509.ExtKeyUsageTimeStamping || len(c.UnknownExtKeyUsage) != 0 {
		return fmt.Errorf("%w: TSA certificate EKU is not timeStamping only", ErrUntrusted)
	}
	return nil
}

func policyAccepted(got asn1.ObjectIdentifier, accepted []asn1.ObjectIdentifier) bool {
	for _, a := range accepted {
		if got.Equal(a) {
			return true
		}
	}
	return false
}

// ParseOID parses a dotted object identifier such as "1.3.6.1.4.1.99999.1".
// It needs at least two arcs, the first 0 to 2, and refuses empty arcs, signs,
// and anything that is not decimal.
func ParseOID(s string) (asn1.ObjectIdentifier, error) {
	parts := strings.Split(strings.TrimSpace(s), ".")
	if len(parts) < 2 {
		return nil, fmt.Errorf("invalid OID %q: need at least two arcs", s)
	}
	oid := make(asn1.ObjectIdentifier, len(parts))
	for i, p := range parts {
		if p == "" || strings.TrimLeft(p, "0123456789") != "" {
			return nil, fmt.Errorf("invalid OID %q: arc %d is not a decimal number", s, i)
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, fmt.Errorf("invalid OID %q: arc %d: %w", s, i, err)
		}
		oid[i] = n
	}
	if oid[0] > 2 || (oid[0] < 2 && oid[1] >= 40) {
		return nil, fmt.Errorf("invalid OID %q: first arcs out of range", s)
	}
	return oid, nil
}
