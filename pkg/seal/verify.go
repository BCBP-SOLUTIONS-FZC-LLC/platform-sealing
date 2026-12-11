package seal

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/adapter/metrics"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/core/digest"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/core/verify"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/trust"
)

// TSATrust is everything a verifier needs to trust one TSA profile's tokens
// (LLD §5.4). A profile cannot be configured with a bundle and no policy OID,
// or the reverse.
type TSATrust struct {
	// Bundle is the timestamp bundle (§4.4).
	Bundle *trust.Bundle
	// PolicyOIDs are the accepted TSA policy OIDs in dotted form, at least
	// one (§7.3 rule 4). Older OIDs stay listed for the retention period so
	// evidence stamped under them still verifies; sealing uses exactly one.
	PolicyOIDs []string
}

// VerifyOptions configures a Verifier.
type VerifyOptions struct {
	// TSA maps each TSA profile to its trust. v0: exactly one entry, TSAPlatform.
	TSA map[TSAProfile]TSATrust
}

// Verifier checks seals and anchors offline against the recorded key
// version's public key and the trust bundles (LLD §8.4, §8.7). It holds no
// signing capability. Safe for concurrent use.
type Verifier struct {
	keys PublicKeySource
	tsa  map[TSAProfile]verify.TokenTrust
	opts options
}

// NewVerifier returns a Verifier. It returns sealerr.ErrConfig if the key
// source is nil, if o.TSA is empty, if any entry has a nil Bundle (or a Bundle
// without roots) or an empty PolicyOIDs, or if any OID does not parse as an
// ASN.1 object identifier (LLD §5.4, §17.2).
func NewVerifier(k PublicKeySource, o VerifyOptions, opts ...Option) (*Verifier, error) {
	if k == nil {
		return nil, configErr(errors.New("seal: nil PublicKeySource"))
	}
	if len(o.TSA) == 0 {
		return nil, configErr(errors.New("seal: VerifyOptions.TSA is empty"))
	}
	tsa := make(map[TSAProfile]verify.TokenTrust, len(o.TSA))
	for profile, t := range o.TSA {
		if t.Bundle == nil {
			return nil, configErr(fmt.Errorf("seal: TSA profile %q has no trust bundle", profile))
		}
		tt, err := verify.NewTokenTrust(t.Bundle.Roots, t.Bundle.Intermediates, t.PolicyOIDs)
		if err != nil {
			return nil, configErr(fmt.Errorf("seal: TSA profile %q: %w", profile, err))
		}
		tsa[profile] = tt
	}
	return &Verifier{keys: k, tsa: tsa, opts: newOptions(opts)}, nil
}

// Verify checks a record seal (LLD §8.4):
//
//  0. Version 1 and a TSA entry for the seal's profile, else ErrInvalidInput.
//  1. SHA-256(Canonical) equals Hash, in constant time (hash_mismatch).
//  2. The public key of KeyVersion verifies Signature over the digest; an
//     unreachable key service is key_unavailable, an outage rather than
//     tampering; a key that is not ECDSA P-256 or a bad signature is
//     signature_invalid.
//  3. The token's imprint is SHA-256(Signature) (imprint_mismatch), and it
//     chains to the profile's bundle at its own time with the critical
//     timestamping EKU and an accepted policy OID (token_untrusted).
//
// A failure is a *sealerr.VerifyError. The genTime skew rule is not applied.
func (v *Verifier) Verify(ctx context.Context, tenant uuid.UUID, s Seal) (err error) {
	ctx, call := metrics.Start(ctx, "verify")
	defer func() { call.End(err) }()
	return v.verify(ctx, tenant, s)
}

func (v *Verifier) verify(ctx context.Context, tenant uuid.UUID, s Seal) error {
	if s.Version != SealVersion {
		return sealerr.New(sealerr.ErrInvalidInput, sealerr.ReasonInvalidInput, fmt.Errorf("seal: unknown seal version %d", s.Version))
	}
	tt, ok := v.tsa[s.TSAProfile]
	if !ok {
		return sealerr.New(sealerr.ErrInvalidInput, sealerr.ReasonInvalidInput, fmt.Errorf("seal: no trust configured for TSA profile %q", s.TSAProfile))
	}

	sum := digest.SHA256(s.Canonical)
	if !digest.EqualHex(s.Hash, sum[:]) {
		return &sealerr.VerifyError{Reason: sealerr.ReasonHashMismatch}
	}

	metrics.KeyVersion(ctx, s.KeyVersion)
	pub, err := v.keys.PublicKey(ctx, tenant, s.KeyVersion)
	if err != nil {
		return &sealerr.VerifyError{Reason: sealerr.ReasonKeyUnavailable, Err: err}
	}
	if err := verify.Signature(pub, sum[:], s.Signature); err != nil {
		return &sealerr.VerifyError{Reason: sealerr.ReasonSignatureInvalid, Err: err}
	}

	imprint := digest.SHA256(s.Signature)
	if _, err := verify.CheckToken(s.Token, imprint[:], tt); err != nil {
		return tokenError(err)
	}
	return nil
}

// VerifyAnchor checks a standalone timestamp over digest (LLD §8.7): a 32-byte
// digest (ErrInvalidInput), a TSA entry for the anchor's profile
// (ErrInvalidInput), a token whose imprint equals digest (imprint_mismatch),
// whose serial and genTime equal a.Serial and a.At, and whose chain, EKU and
// policy OID pass at the token's time (token_untrusted). It needs no key
// source and no network.
func (v *Verifier) VerifyAnchor(ctx context.Context, digestBytes []byte, a Anchor) (err error) {
	_, call := metrics.Start(ctx, "verify_anchor")
	defer func() { call.End(err) }()
	return v.verifyAnchor(digestBytes, a)
}

func (v *Verifier) verifyAnchor(digestBytes []byte, a Anchor) error {
	if len(digestBytes) != digest.Size {
		return sealerr.New(sealerr.ErrInvalidInput, sealerr.ReasonInvalidInput, fmt.Errorf("seal: anchor digest must be %d bytes, got %d", digest.Size, len(digestBytes)))
	}
	tt, ok := v.tsa[a.TSAProfile]
	if !ok {
		return sealerr.New(sealerr.ErrInvalidInput, sealerr.ReasonInvalidInput, fmt.Errorf("seal: no trust configured for TSA profile %q", a.TSAProfile))
	}
	tok, err := verify.CheckToken(a.Token, digestBytes, tt)
	if err != nil {
		return tokenError(err)
	}
	if tok.Serial == nil || tok.Serial.String() != a.Serial {
		return &sealerr.VerifyError{Reason: sealerr.ReasonTokenUntrusted, Err: errors.New("anchor serial does not match the token")}
	}
	if !tok.Time.Equal(a.At) {
		return &sealerr.VerifyError{Reason: sealerr.ReasonTokenUntrusted, Err: errors.New("anchor time does not match the token genTime")}
	}
	return nil
}

// tokenError maps a core token error to its VerifyError reason.
func tokenError(err error) error {
	if errors.Is(err, verify.ErrImprint) {
		return &sealerr.VerifyError{Reason: sealerr.ReasonImprintMismatch, Err: err}
	}
	return &sealerr.VerifyError{Reason: sealerr.ReasonTokenUntrusted, Err: err}
}

func configErr(cause error) error {
	return sealerr.New(sealerr.ErrConfig, "", cause)
}
