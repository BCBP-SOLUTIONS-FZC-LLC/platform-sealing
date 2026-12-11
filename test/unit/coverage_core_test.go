package unit

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/core/verify"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealtest"
)

// CheckToken refuses a trust value with no roots or no policy OID, and an
// intermediates pool that is nil means "no intermediates", not "any": the chain
// of a TSA that needs one then fails closed.
func TestCheckToken_TrustShapes(t *testing.T) {
	t.Parallel()
	ca := sealtest.NewCA(t)
	f := sealtest.NewTSA(t, ca)
	c := newTSAClient(t, f, ca)
	sig := []byte("a signature value")
	token, _, err := c.Stamp(context.Background(), sig)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(sig)

	if _, err := verify.CheckToken(token, sum[:], verify.TokenTrust{}); !errors.Is(err, verify.ErrUntrusted) {
		t.Errorf("no trust configured: %v", err)
	}
	tt, err := verify.NewTokenTrust(ca.TSABundle.Roots, nil, []string{f.Policy})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verify.CheckToken(token, sum[:], tt); !errors.Is(err, verify.ErrUntrusted) {
		t.Errorf("a TSA chain that needs an intermediate, with none configured: %v", err)
	}
}
