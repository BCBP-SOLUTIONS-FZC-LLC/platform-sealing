package unit

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // ESSCertID v1 is SHA-1 by definition
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/digitorus/pkcs7"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/core/verify"
)

// LLD §7.3 rule 4: the profile check on tokens whose signing-certificate
// attribute takes each form (ESSCertIDv2 with each hash, v1, absent, wrong).
func TestTSA_ProfileESSForms(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "tsa"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	policy := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}
	now := time.Now()
	tok := verify.Token{Policy: policy, Time: now, Signer: cert}

	type idv2 struct {
		Alg  pkix.AlgorithmIdentifier `asn1:"optional"`
		Hash []byte
	}
	type idv1 struct{ Hash []byte }
	type sc2 struct{ Certs []idv2 }
	type sc1 struct{ Certs []idv1 }
	s256, s384, s512, s1 := sha256.Sum256(der), sha512.Sum384(der), sha512.Sum512(der), sha1.Sum(der) //nolint:gosec
	oidV1, oidV2 := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 12}, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}
	alg := func(o ...int) pkix.AlgorithmIdentifier {
		return pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier(o)}
	}
	bad := make([]byte, 32)

	for name, tc := range map[string]struct {
		oid   asn1.ObjectIdentifier
		value any // nil: no attribute
		ok    bool
	}{
		"v2 SHA-256":             {oidV2, sc2{[]idv2{{alg(2, 16, 840, 1, 101, 3, 4, 2, 1), s256[:]}}}, true},
		"v2 default algorithm":   {oidV2, sc2{[]idv2{{pkix.AlgorithmIdentifier{}, s256[:]}}}, true},
		"v2 SHA-384":             {oidV2, sc2{[]idv2{{alg(2, 16, 840, 1, 101, 3, 4, 2, 2), s384[:]}}}, true},
		"v2 SHA-512":             {oidV2, sc2{[]idv2{{alg(2, 16, 840, 1, 101, 3, 4, 2, 3), s512[:]}}}, true},
		"v2 unsupported hash":    {oidV2, sc2{[]idv2{{alg(1, 3, 14, 3, 2, 26), s1[:]}}}, false},
		"v2 another certificate": {oidV2, sc2{[]idv2{{alg(2, 16, 840, 1, 101, 3, 4, 2, 1), bad}}}, false},
		"v2 names none":          {oidV2, sc2{}, false},
		"v1":                     {oidV1, sc1{[]idv1{{s1[:]}}}, true},
		"v1 another certificate": {oidV1, sc1{[]idv1{{bad[:20]}}}, false},
		"v1 names none":          {oidV1, sc1{}, false},
		"no signing certificate": {nil, nil, false},
	} {
		sd, err := pkcs7.NewSignedData([]byte("tstinfo"))
		if err != nil {
			t.Fatal(err)
		}
		cfg := pkcs7.SignerInfoConfig{}
		if tc.value != nil {
			cfg.ExtraSignedAttributes = []pkcs7.Attribute{{Type: tc.oid, Value: tc.value}}
		}
		if err := sd.AddSigner(cert, key, cfg); err != nil {
			t.Fatal(err)
		}
		raw, err := sd.Finish()
		if err != nil {
			t.Fatal(err)
		}
		err = verify.CheckProfile(raw, tok, policy, now, time.Minute)
		if tc.ok != (err == nil) || (err != nil && !errors.Is(err, verify.ErrProfile)) {
			t.Errorf("%s: %v", name, err)
		}
	}

	// The checks before the attribute.
	sd, _ := pkcs7.NewSignedData([]byte("x"))
	_ = sd.AddSigner(cert, key, pkcs7.SignerInfoConfig{})
	raw, _ := sd.Finish()
	other := asn1.ObjectIdentifier{1, 2, 3}
	noSigner := tok
	noSigner.Signer = nil
	for name, err := range map[string]error{
		"another policy":    verify.CheckProfile(raw, tok, other, now, time.Minute),
		"genTime ahead":     verify.CheckProfile(raw, tok, policy, now.Add(-time.Hour), time.Minute),
		"genTime behind":    verify.CheckProfile(raw, tok, policy, now.Add(time.Hour), time.Minute),
		"no signer":         verify.CheckProfile(raw, noSigner, policy, now, time.Minute),
		"not a CMS message": verify.CheckProfile([]byte("junk"), tok, policy, now, time.Minute),
	} {
		if !errors.Is(err, verify.ErrProfile) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
