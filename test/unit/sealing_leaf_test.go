package unit

import (
	"crypto/x509"
	"encoding/asn1"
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
		// Delta #58: only purposes other than signing are refused.
		"server auth only":                  {&x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, false},
		"time stamping only":                {&x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping}}, false},
		"server auth and code signing":      {&x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageCodeSigning}}, false},
		"email protection":                  {&x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection}}, true},
		"client auth":                       {&x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, true},
		"any":                               {&x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}, true},
		"server auth with an unknown usage": {&x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, UnknownExtKeyUsage: []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 36}}}, true},
	} {
		err := verify.CheckSealingLeaf(tc.c)
		if (err == nil) != tc.ok || (err != nil && !errors.Is(err, verify.ErrLeaf)) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
