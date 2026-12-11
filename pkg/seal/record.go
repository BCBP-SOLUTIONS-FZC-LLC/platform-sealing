package seal

import (
	"context"
	"encoding/hex"
	"errors"

	"github.com/google/uuid"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/adapter/metrics"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/core/digest"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/core/verify"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
)

// RecordSealer seals records: it signs the canonical form with the tenant's
// sealing key and timestamps the signature (LLD §8.1). Safe for concurrent
// use.
type RecordSealer struct {
	signer  Signer
	stamper Stamper
	opts    options
}

// NewRecordSealer returns a RecordSealer. A nil signer or stamper is
// sealerr.ErrConfig; the constructor never panics (LLD §5.1).
func NewRecordSealer(s Signer, t Stamper, opts ...Option) (*RecordSealer, error) {
	if s == nil {
		return nil, sealerr.New(sealerr.ErrConfig, "", errors.New("seal: nil Signer"))
	}
	if t == nil {
		return nil, sealerr.New(sealerr.ErrConfig, "", errors.New("seal: nil Stamper"))
	}
	return &RecordSealer{signer: s, stamper: t, opts: newOptions(opts)}, nil
}

// Record seals v for tenant (LLD §8.1):
//
//  1. serialise v canonically (ErrInvalidInput on a marshal error or an
//     integer outside ±2^53);
//  2. compute the SHA-256 digest and set SealedAt from the clock, in UTC;
//  3. sign the digest with CurrentVersion (or, with WithChainSource, the
//     sealable version) and record the version that signed; the signature must
//     verify under the key service's public key (ErrSealingUnavailable on
//     failure);
//  4. timestamp the signature, not the record (ErrTimestampUnavailable on
//     failure).
//
// Any failure returns an error and the zero Seal (SL-INV-2): a record is
// either signed and timestamped or not sealed at all, and the adopter must
// write nothing.
func (r *RecordSealer) Record(ctx context.Context, tenant uuid.UUID, v any) (s Seal, err error) {
	ctx, call := metrics.Start(ctx, "record")
	defer func() { call.End(err) }()
	return r.record(ctx, tenant, v)
}

func (r *RecordSealer) record(ctx context.Context, tenant uuid.UUID, v any) (Seal, error) {
	canonical, err := Canonical(v)
	if err != nil {
		return Seal{}, err
	}
	sum := digest.SHA256(canonical)
	at := r.opts.clock.Now().UTC()

	want := CurrentVersion
	if r.opts.chains != nil {
		v, err := r.opts.chains.SealableVersion(ctx, tenant)
		if err != nil {
			return Seal{}, classify(ctx, err, sealerr.ErrSealingUnavailable, sealerr.ReasonKeyService)
		}
		want = v
	}
	sig, version, err := r.signer.Sign(ctx, tenant, want, sum[:])
	if err != nil {
		return Seal{}, classify(ctx, err, sealerr.ErrSealingUnavailable, sealerr.ReasonKeyService)
	}
	// An unversioned or empty signature cannot be verified later (§17.1), and a
	// version other than the pinned one has no certificate we checked.
	if version < 1 || len(sig) == 0 || (want != CurrentVersion && version != want) {
		return Seal{}, sealerr.New(sealerr.ErrSealingUnavailable, sealerr.ReasonKeyService,
			errors.New("seal: key service returned an empty, unversioned or wrongly versioned signature"))
	}
	// The key service is not trusted to have signed correctly: a signature that
	// does not verify under its own public key is refused now, not found later.
	pub, err := r.signer.PublicKey(ctx, tenant, version)
	if err != nil {
		return Seal{}, classify(ctx, err, sealerr.ErrSealingUnavailable, sealerr.ReasonKeyService)
	}
	if err := verify.Signature(pub, sum[:], sig); err != nil {
		return Seal{}, sealerr.New(sealerr.ErrSealingUnavailable, sealerr.ReasonKeyService,
			errors.New("seal: the key service's signature does not verify under its public key"))
	}

	metrics.KeyVersion(ctx, version)
	token, _, err := r.stamper.Stamp(ctx, sig)
	if err != nil {
		return Seal{}, classify(ctx, err, sealerr.ErrTimestampUnavailable, sealerr.ReasonTimestampUnreachable)
	}
	if len(token) == 0 {
		return Seal{}, sealerr.New(sealerr.ErrTimestampUnavailable, sealerr.ReasonTimestampRefused,
			errors.New("seal: timestamp service returned no token"))
	}

	return Seal{
		Version:    SealVersion,
		Canonical:  canonical,
		Hash:       hex.EncodeToString(sum[:]),
		Signature:  sig,
		KeyVersion: version,
		Token:      token,
		TSAProfile: TSAPlatform,
		SealedAt:   at,
	}, nil
}

// classify makes err carry a sealerr kind. An error that already carries one
// (the default adapters return them) passes through unchanged. Otherwise it is
// wrapped as kind with reason, or with timeout or canceled when the context
// ended the call; ctx.Err() stays in the chain (LLD §5.1, §9).
func classify(ctx context.Context, err error, kind error, reason string) error {
	if hasKind(err) {
		return err
	}
	if cerr := ctx.Err(); cerr != nil {
		reason = sealerr.ReasonCanceled
		if errors.Is(cerr, context.DeadlineExceeded) {
			reason = sealerr.ReasonTimeout
		}
		return sealerr.New(kind, reason, errors.Join(err, cerr))
	}
	return sealerr.New(kind, reason, err)
}

func hasKind(err error) bool {
	for _, k := range []error{
		sealerr.ErrSealingUnavailable, sealerr.ErrTimestampUnavailable, sealerr.ErrRevocationUnavailable,
		sealerr.ErrInvalidInput, sealerr.ErrVerification, sealerr.ErrConfig,
	} {
		if errors.Is(err, k) {
			return true
		}
	}
	return false
}
