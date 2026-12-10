package seal

import (
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/core/canonical"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
)

// Canonical returns v as RFC 8785 canonical JSON: HTML escaping off, trailing
// newline trimmed, and integers outside ±2^53 refused (LLD §4.1, §5.4). It is
// the Tender Service's sealing.Canonical, generalised.
//
// A value that cannot be marshalled, or that holds an integer outside ±2^53,
// returns an error matching sealerr.ErrInvalidInput. Adopters send large
// identifiers as strings and truncate times to their storage precision before
// sealing so the bytes are reproducible.
func Canonical(v any) ([]byte, error) {
	out, err := canonical.Canonical(v)
	if err != nil {
		// internal/core/canonical returns only ErrInvalid-wrapped errors.
		return nil, sealerr.New(sealerr.ErrInvalidInput, sealerr.ReasonInvalidInput, err)
	}
	return out, nil
}
