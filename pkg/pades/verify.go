package pades

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/google/uuid"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/adapter/metrics"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/adapter/pdf"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/core/verify"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/seal"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/trust"
)

// Level is the PAdES baseline level of a PDF.
type Level string

const (
	// LevelBT is a signature with a signature timestamp and no DSS.
	LevelBT Level = "B-T"
	// LevelBLT is the only level SealPDF produces (SL-D-6).
	LevelBLT Level = "B-LT"
)

// VerifyOptions configures a Verifier (LLD §5.5).
type VerifyOptions struct {
	// TSA maps each TSA profile to its trust; same type and constructor rules
	// as seal.VerifyOptions (§5.4).
	TSA map[seal.TSAProfile]seal.TSATrust
	// SigningBundle anchors the signer chain (§8.6 step 6). It is required
	// unless AllowNoSigningBundle is set.
	SigningBundle *trust.Bundle
	// AllowNoSigningBundle lets NewVerifier accept a nil SigningBundle, in which
	// case the signer chain and its revocation are not checked. For local
	// development only (delta #57).
	AllowNoSigningBundle bool
	// AcceptBT accepts a PDF with no DSS (pre-SL-D-6 development evidence).
	AcceptBT bool
}

// VerifyResult is what a verified PDF proves (LLD §5.5, §8.6 step 9).
type VerifyResult struct {
	KeyVersion  int // the version the caller passed in
	SignerName  string
	Location    string
	Reason      string
	Attributes  map[string]string // parsed from Contact
	TimestampAt time.Time         // the embedded token's genTime
	TSAProfile  seal.TSAProfile
	Level       Level
	ValidatedAt time.Time // T, the time chains and revocation were validated at
}

// Verifier verifies sealed PDFs offline. Safe for concurrent use.
type Verifier struct {
	keys seal.PublicKeySource
	tsa  map[seal.TSAProfile]verify.TokenTrust
	sign *pdf.Trust
	bt   bool
	opts options
}

// NewVerifier returns a Verifier. It returns sealerr.ErrConfig for a nil key
// source, an empty TSA map, an entry with a nil bundle, no policy OID or an
// unparsable one, a signing bundle without roots, and a missing signing bundle
// unless AllowNoSigningBundle is set (LLD §5.4, §17.2, delta #57).
func NewVerifier(k seal.PublicKeySource, o VerifyOptions, opts ...Option) (*Verifier, error) {
	cfg := func(err error) error { return sealerr.New(sealerr.ErrConfig, "", err) }
	if k == nil {
		return nil, cfg(errors.New("pades: nil PublicKeySource"))
	}
	if len(o.TSA) == 0 {
		return nil, cfg(errors.New("pades: VerifyOptions.TSA is empty"))
	}
	tsa := make(map[seal.TSAProfile]verify.TokenTrust, len(o.TSA))
	for profile, t := range o.TSA {
		if t.Bundle == nil {
			return nil, cfg(fmt.Errorf("pades: TSA profile %q has no trust bundle", profile))
		}
		tt, err := verify.NewTokenTrust(t.Bundle.Roots, t.Bundle.Intermediates, t.PolicyOIDs)
		if err != nil {
			return nil, cfg(fmt.Errorf("pades: TSA profile %q: %w", profile, err))
		}
		tsa[profile] = tt
	}
	v := &Verifier{keys: k, tsa: tsa, bt: o.AcceptBT, opts: newOptions(opts)}
	if o.SigningBundle != nil {
		if o.SigningBundle.Roots == nil {
			return nil, cfg(errors.New("pades: signing bundle has no roots"))
		}
		v.sign = &pdf.Trust{Roots: o.SigningBundle.Roots, Intermediates: o.SigningBundle.Intermediates}
	} else if !o.AllowNoSigningBundle {
		return nil, cfg(errors.New("pades: a signing bundle is required (AllowNoSigningBundle is for local development only)"))
	}
	return v, nil
}

func invalid(err error) error {
	return sealerr.New(sealerr.ErrInvalidInput, sealerr.ReasonInvalidInput, err)
}

func bad(reason string, err error) error { return &sealerr.VerifyError{Reason: reason, Err: err} }

// VerifyPDF verifies a sealed PDF against the tenant's public key for
// keyVersion and the trust bundles, with no network call (LLD §8.6):
//
//  1. a PDF over WithMaxPDFSize, or one that does not parse, is ErrInvalidInput;
//  2. exactly one signature, whose /ByteRange covers the signed revision;
//  3. after it, nothing or exactly one DSS-only update (§7.5.3 rule 1); without
//     a DSS the PDF is B-T and refused unless AcceptBT is set;
//  4. the CMS signature over the covered bytes, SHA-256 only (hash_mismatch if
//     the document changed, else signature_invalid);
//  5. the leaf's public key equals the tenant key (signature_invalid); an
//     unreachable key source is key_unavailable;
//  6. the signing chain at the token's genTime (cert_untrusted);
//  7. one timestamp token over SHA-256 of the signature value, chaining to the
//     profile's bundle with the critical EKU and an accepted policy OID
//     (imprint_mismatch, token_untrusted);
//  8. the LT rules of §7.5.3 at T (cert_revoked, revocation_missing).
//
// Every failure is a *sealerr.VerifyError except an unparsable or oversized
// PDF.
func (v *Verifier) VerifyPDF(ctx context.Context, tenant uuid.UUID, keyVersion int, in []byte) (res VerifyResult, err error) {
	ctx, call := metrics.Start(ctx, "verify_pdf")
	defer func() { call.End(err) }()
	return v.verifyPDF(ctx, tenant, keyVersion, in)
}

func (v *Verifier) verifyPDF(ctx context.Context, tenant uuid.UUID, keyVersion int, in []byte) (res VerifyResult, err error) {
	defer func() {
		if r := recover(); r != nil {
			res, err = VerifyResult{}, invalid(fmt.Errorf("pades: parser panic: %v", r))
		}
	}()
	if len(in) > v.opts.maxPDF {
		return VerifyResult{}, invalid(fmt.Errorf("pades: PDF is %d bytes, over the %d limit", len(in), v.opts.maxPDF))
	}

	// Steps 2 and 3.
	sig, err := pdf.ReadSignature(in)
	switch {
	case errors.Is(err, pdf.ErrSignatures), errors.Is(err, pdf.ErrCoverage):
		return VerifyResult{}, bad(sealerr.ReasonSignatureInvalid, err)
	case err != nil:
		return VerifyResult{}, invalid(err)
	}
	dss, err := pdf.CheckRevisions(in, sig.SignedEnd, v.opts.maxDSS)
	if err != nil {
		return VerifyResult{}, bad(sealerr.ReasonSignatureInvalid, err)
	}
	if dss == nil && !v.bt {
		return VerifyResult{}, bad(sealerr.ReasonSignatureInvalid, errors.New("pades: no DSS: a B-T PDF is not accepted"))
	}

	// Step 4.
	cms, err := pdf.VerifyCMS(sig.Contents, sig.Covered)
	switch {
	case errors.Is(err, pdf.ErrDigest):
		return VerifyResult{}, bad(sealerr.ReasonHashMismatch, err)
	case err != nil:
		return VerifyResult{}, bad(sealerr.ReasonSignatureInvalid, err)
	}

	// Step 5.
	metrics.KeyVersion(ctx, keyVersion)
	pub, err := v.keys.PublicKey(ctx, tenant, keyVersion)
	if err != nil {
		return VerifyResult{}, bad(sealerr.ReasonKeyUnavailable, err)
	}
	want, ok := pub.(*ecdsa.PublicKey)
	have, ok2 := cms.Signer.PublicKey.(*ecdsa.PublicKey)
	if !ok || !ok2 || want.Curve != elliptic.P256() || !want.Equal(have) {
		return VerifyResult{}, bad(sealerr.ReasonSignatureInvalid, errors.New("pades: the signer certificate does not certify the tenant key"))
	}

	// Step 7 comes before 6: the chain is checked at the token's genTime.
	imprint := sha256.Sum256(cms.SignatureValue)
	profile, tok, err := v.checkToken(cms.Token, imprint[:])
	if err != nil {
		return VerifyResult{}, err
	}

	embedded := append(append([]*x509.Certificate(nil), cms.Certs...), tok.Certs...)
	// Steps 6 and 8.
	switch {
	case dss != nil:
		lt := pdf.LongTerm{
			T: tok.Time, Signer: cms.Signer, SignerTrust: v.sign, TSA: tok.Signer,
			TSATrust: pdfTrust(v.tsa[profile]), Embedded: embedded, DSS: dss,
		}
		if err := pdf.CheckLongTerm(lt); err != nil {
			return VerifyResult{}, err
		}
	case v.sign != nil:
		if err := pdf.CheckSignerChain(cms.Signer, *v.sign, embedded, tok.Time); err != nil {
			return VerifyResult{}, err
		}
	}

	// Step 9.
	for _, f := range []string{sig.Name, sig.Location, sig.Reason} {
		if len(f) > v.opts.fieldLimit {
			return VerifyResult{}, invalid(fmt.Errorf("pades: a signature field is %d bytes, over the %d limit", len(f), v.opts.fieldLimit))
		}
	}
	attrs := map[string]string{}
	if sig.Contact != "" {
		if err := json.Unmarshal([]byte(sig.Contact), &attrs); err != nil {
			return VerifyResult{}, invalid(fmt.Errorf("pades: Contact is not a JSON object of strings: %w", err))
		}
	}
	level := LevelBLT
	if dss == nil {
		level = LevelBT
	}
	return VerifyResult{
		KeyVersion: keyVersion, SignerName: sig.Name, Location: sig.Location, Reason: sig.Reason,
		Attributes: attrs, TimestampAt: tok.Time, TSAProfile: profile, Level: level, ValidatedAt: tok.Time,
	}, nil
}

// checkToken verifies the token against each configured profile, in a fixed
// order, and returns the first that accepts it. If none does, it returns the
// first profile's error.
func (v *Verifier) checkToken(token, imprint []byte) (seal.TSAProfile, verify.Token, error) {
	profiles := make([]string, 0, len(v.tsa))
	for p := range v.tsa {
		profiles = append(profiles, string(p))
	}
	sort.Strings(profiles)
	var first error
	for _, name := range profiles {
		p := seal.TSAProfile(name)
		tok, err := verify.CheckToken(token, imprint, v.tsa[p])
		if err == nil {
			return p, tok, nil
		}
		if first == nil {
			reason := sealerr.ReasonTokenUntrusted
			if errors.Is(err, verify.ErrImprint) {
				reason = sealerr.ReasonImprintMismatch
			}
			first = bad(reason, err)
		}
	}
	return "", verify.Token{}, first
}

func pdfTrust(t verify.TokenTrust) pdf.Trust {
	return pdf.Trust{Roots: t.Roots, Intermediates: t.Intermediates}
}
