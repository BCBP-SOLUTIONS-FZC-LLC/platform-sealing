package unit

import (
	"crypto/x509"
	"errors"
	"testing"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/core/verify"
)

// A sealing certificate must not be a CA and, when it states a key usage, must
// allow signatures. No key-usage extension is accepted (RFC 5280).
func TestCheckSealingLeaf(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		c  *x509.Certificate
		ok bool
	}{
		"nil":                    {nil, false},
		"a CA":                   {&x509.Certificate{IsCA: true, KeyUsage: x509.KeyUsageDigitalSignature}, false},
		"encipherment only":      {&x509.Certificate{KeyUsage: x509.KeyUsageKeyEncipherment}, false},
		"digital signature":      {&x509.Certificate{KeyUsage: x509.KeyUsageDigitalSignature}, true},
		"content commitment":     {&x509.Certificate{KeyUsage: x509.KeyUsageContentCommitment}, true},
		"no key usage extension": {&x509.Certificate{}, true},
	} {
		err := verify.CheckSealingLeaf(tc.c)
		if (err == nil) != tc.ok || (err != nil && !errors.Is(err, verify.ErrLeaf)) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
