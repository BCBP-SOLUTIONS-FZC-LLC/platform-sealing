package unit

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/core/digest"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/seal"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
)

// keyring is a Signer and PublicKeySource with real ECDSA P-256 keys per
// version.
type keyring struct {
	keys   map[int]*ecdsa.PrivateKey
	latest int
	pubErr error // returned by PublicKey when set
}

func newKeyring(t *testing.T, versions int) *keyring {
	t.Helper()
	k := &keyring{keys: map[int]*ecdsa.PrivateKey{}, latest: versions}
	for v := 1; v <= versions; v++ {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		k.keys[v] = key
	}
	return k
}

func (k *keyring) Sign(_ context.Context, _ uuid.UUID, v int, d []byte) ([]byte, int, error) {
	if v == seal.CurrentVersion {
		v = k.latest
	}
	sig, err := ecdsa.SignASN1(rand.Reader, k.keys[v], d)
	return sig, v, err
}
func (k *keyring) LatestVersion(context.Context, uuid.UUID) (int, error) { return k.latest, nil }
func (k *keyring) PublicKey(_ context.Context, _ uuid.UUID, v int) (crypto.PublicKey, error) {
	if k.pubErr != nil {
		return nil, k.pubErr
	}
	key, ok := k.keys[v]
	if !ok {
		return nil, errors.New("no such key version")
	}
	return &key.PublicKey, nil
}

// fixtureStamper is a seal.Stamper backed by the TSA fixture.
type fixtureStamper struct {
	t    *testing.T
	f    *tsaFixture
	spec tokenSpec
}

func (s fixtureStamper) Stamp(_ context.Context, sig []byte) ([]byte, time.Time, error) {
	d := digest.SHA256(sig)
	tok, _, at := s.f.stamp(s.t, d[:], s.spec)
	return tok, at, nil
}
func (s fixtureStamper) Anchor(context.Context, []byte) (seal.Anchor, error) {
	return seal.Anchor{}, errors.New("unused")
}

func newVerifier(t *testing.T, k seal.PublicKeySource, f *tsaFixture, oids ...string) *seal.Verifier {
	t.Helper()
	if len(oids) == 0 {
		oids = []string{policyNow}
	}
	v, err := seal.NewVerifier(k, f.options(oids...))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// sealRecord seals a value with the keyring and a token made from spec.
func sealRecord(t *testing.T, k *keyring, f *tsaFixture, spec tokenSpec) seal.Seal {
	t.Helper()
	r, err := seal.NewRecordSealer(k, fixtureStamper{t, f, spec})
	if err != nil {
		t.Fatal(err)
	}
	s, err := r.Record(context.Background(), tenantA, map[string]any{"deliverable": 7, "state": "approved"})
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	return s
}

func wantVerifyReason(t *testing.T, err error, reason string) {
	t.Helper()
	if !errors.Is(err, sealerr.ErrVerification) {
		t.Fatalf("want ErrVerification (%s), got %v", reason, err)
	}
	ve, ok := errors.AsType[*sealerr.VerifyError](err)
	if !ok || ve.Reason != reason {
		t.Fatalf("want reason %q, got %v", reason, err)
	}
}

func TestVerify_RoundTrip(t *testing.T) {
	t.Parallel()
	k, f := newKeyring(t, 1), newTSAFixture(t)
	s := sealRecord(t, k, f, tokenSpec{})
	v := newVerifier(t, k, f)
	if err := v.Verify(context.Background(), tenantA, s); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	// Through the stored JSON form: what an adopter persists and reads back.
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	back, err := seal.ParseSeal(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Verify(context.Background(), tenantA, back); err != nil {
		t.Fatalf("Verify after JSON round trip: %v", err)
	}
}

// Rotation: an old seal still verifies against its recorded version.
func TestVerify_UsesRecordedKeyVersion(t *testing.T) {
	t.Parallel()
	k, f := newKeyring(t, 1), newTSAFixture(t)
	old := sealRecord(t, k, f, tokenSpec{})
	// Rotate: a second key version appears and becomes current.
	k2 := newKeyring(t, 2)
	k2.keys[1] = k.keys[1]
	newer := sealRecord(t, k2, f, tokenSpec{})
	if old.KeyVersion != 1 || newer.KeyVersion != 2 {
		t.Fatalf("versions %d/%d", old.KeyVersion, newer.KeyVersion)
	}
	v := newVerifier(t, k2, f)
	for _, s := range []seal.Seal{old, newer} {
		if err := v.Verify(context.Background(), tenantA, s); err != nil {
			t.Errorf("version %d: %v", s.KeyVersion, err)
		}
	}
	// A seal verified against the wrong version's key fails.
	swapped := old
	swapped.KeyVersion = 2
	wantVerifyReason(t, v.Verify(context.Background(), tenantA, swapped), sealerr.ReasonSignatureInvalid)
}

func TestVerify_Refusals(t *testing.T) {
	t.Parallel()
	k, f := newKeyring(t, 1), newTSAFixture(t)
	good := sealRecord(t, k, f, tokenSpec{})
	v := newVerifier(t, k, f)
	ctx := context.Background()

	t.Run("unknown version", func(t *testing.T) {
		s := good
		s.Version = 2
		if err := v.Verify(ctx, tenantA, s); !errors.Is(err, sealerr.ErrInvalidInput) {
			t.Fatalf("got %v", err)
		}
		s.Version = 0
		if err := v.Verify(ctx, tenantA, s); !errors.Is(err, sealerr.ErrInvalidInput) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("unknown TSA profile", func(t *testing.T) {
		s := good
		s.TSAProfile = "public"
		if err := v.Verify(ctx, tenantA, s); !errors.Is(err, sealerr.ErrInvalidInput) {
			t.Fatalf("got %v", err)
		}
		s.TSAProfile = ""
		if err := v.Verify(ctx, tenantA, s); !errors.Is(err, sealerr.ErrInvalidInput) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("canonical altered", func(t *testing.T) {
		s := good
		s.Canonical = []byte(strings.Replace(string(s.Canonical), "approved", "rejected", 1))
		wantVerifyReason(t, v.Verify(ctx, tenantA, s), sealerr.ReasonHashMismatch)
	})
	t.Run("hash altered or not hex", func(t *testing.T) {
		for _, h := range []string{strings.Repeat("0", 64), "zz", "", good.Hash[:62]} {
			s := good
			s.Hash = h
			wantVerifyReason(t, v.Verify(ctx, tenantA, s), sealerr.ReasonHashMismatch)
		}
	})
	t.Run("signature altered", func(t *testing.T) {
		s := good
		s.Signature = append([]byte(nil), s.Signature...)
		s.Signature[len(s.Signature)-1] ^= 0xff
		wantVerifyReason(t, v.Verify(ctx, tenantA, s), sealerr.ReasonSignatureInvalid)
		s.Signature = nil
		wantVerifyReason(t, v.Verify(ctx, tenantA, s), sealerr.ReasonSignatureInvalid)
	})
	t.Run("signed by another key", func(t *testing.T) {
		other := newKeyring(t, 1)
		s := sealRecord(t, other, f, tokenSpec{})
		wantVerifyReason(t, v.Verify(ctx, tenantA, s), sealerr.ReasonSignatureInvalid)
	})
	t.Run("signature replaced: token no longer covers it", func(t *testing.T) {
		// A valid signature over the same digest, but not the one stamped.
		d := digest.SHA256(good.Canonical)
		sig2, err := ecdsa.SignASN1(rand.Reader, k.keys[1], d[:])
		if err != nil {
			t.Fatal(err)
		}
		s := good
		s.Signature = sig2
		wantVerifyReason(t, v.Verify(ctx, tenantA, s), sealerr.ReasonImprintMismatch)
	})
}

func TestVerify_KeyTypeRefused(t *testing.T) {
	t.Parallel()
	f := newTSAFixture(t)
	k := newKeyring(t, 1)
	good := sealRecord(t, k, f, tokenSpec{})

	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	for name, pub := range map[string]crypto.PublicKey{
		"P-384": &p384.PublicKey, "RSA": &rsaKey.PublicKey, "not a key": "x", "ecdsa value not pointer": p384.PublicKey,
	} {
		v := newVerifier(t, staticKey{pub}, f)
		wantVerifyReason(t, v.Verify(context.Background(), tenantA, good), sealerr.ReasonSignatureInvalid)
		_ = name
	}
}

type staticKey struct{ pub crypto.PublicKey }

func (s staticKey) PublicKey(context.Context, uuid.UUID, int) (crypto.PublicKey, error) {
	return s.pub, nil
}

// TestVerify_KeyOutageIsNotTamper: an unreachable key service is
// key_unavailable (retryable), never signature_invalid.
func TestVerify_KeyOutageIsNotTamper(t *testing.T) {
	t.Parallel()
	k, f := newKeyring(t, 1), newTSAFixture(t)
	good := sealRecord(t, k, f, tokenSpec{})
	k.pubErr = errors.New("openbao: connection refused")
	err := newVerifier(t, k, f).Verify(context.Background(), tenantA, good)
	wantVerifyReason(t, err, sealerr.ReasonKeyUnavailable)
	if !sealerr.IsRetryable(err) || !strings.Contains(err.Error(), "connection refused") {
		t.Errorf("outage should be retryable and keep its cause: %v", err)
	}

	// A version whose public key no longer exists is the same reason.
	k.pubErr = nil
	missing := good
	missing.KeyVersion = 9
	wantVerifyReason(t, newVerifier(t, k, f).Verify(context.Background(), tenantA, missing), sealerr.ReasonKeyUnavailable)
}

func TestVerify_TokenRules(t *testing.T) {
	t.Parallel()
	k, f := newKeyring(t, 1), newTSAFixture(t)
	ctx := context.Background()

	otherRoot := newTestCert(t, "Other Root", nil, true)
	otherInter := newTestCert(t, "Other Intermediate", otherRoot, true)
	foreignLeaf := newTSALeaf(t, otherInter, "Foreign TSA", ekuCritical, time.Time{}, time.Time{})
	nonCritical := newTSALeaf(t, f.inter, "TSA non-critical", ekuNonCritical, time.Time{}, time.Time{})
	twoUsages := newTSALeaf(t, f.inter, "TSA two usages", ekuCriticalPlusServer, time.Time{}, time.Time{})
	noEKU := newTSALeaf(t, f.inter, "TSA no eku", ekuNone, time.Time{}, time.Time{})
	expired := newTSALeaf(t, f.inter, "TSA expired", ekuCritical, time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))
	notYet := newTSALeaf(t, f.inter, "TSA future", ekuCritical, time.Now().Add(24*time.Hour), time.Now().Add(48*time.Hour))

	tests := []struct {
		name   string
		spec   tokenSpec
		oids   []string
		reason string // "" = must verify
	}{
		{"good", tokenSpec{}, []string{policyNow}, ""},
		{"previous policy OID still verifies", tokenSpec{policy: policyOld}, []string{policyNow, policyOld}, ""},
		{"policy not in the accepted list", tokenSpec{policy: policyOld}, []string{policyNow}, sealerr.ReasonTokenUntrusted},
		{"policy list is exact, not a prefix", tokenSpec{policy: policyNow + ".5"}, []string{policyNow}, sealerr.ReasonTokenUntrusted},
		{"foreign CA", tokenSpec{signer: foreignLeaf, chain: otherInter}, []string{policyNow}, sealerr.ReasonTokenUntrusted},
		{"EKU not critical", tokenSpec{signer: nonCritical}, []string{policyNow}, sealerr.ReasonTokenUntrusted},
		{"EKU with another usage", tokenSpec{signer: twoUsages}, []string{policyNow}, sealerr.ReasonTokenUntrusted},
		{"no EKU", tokenSpec{signer: noEKU}, []string{policyNow}, sealerr.ReasonTokenUntrusted},
		// pkcs7 itself refuses a signing time outside the certificate's
		// validity, so these fail at parse; either way they are untrusted.
		{"certificate expired", tokenSpec{signer: expired}, []string{policyNow}, sealerr.ReasonTokenUntrusted},
		{"certificate not yet valid", tokenSpec{signer: notYet}, []string{policyNow}, sealerr.ReasonTokenUntrusted},
		// The chain is checked at the token's own genTime, not at the local
		// clock: a genTime outside the leaf's validity fails even though the
		// leaf is valid now.
		{"genTime before the certificate was valid", tokenSpec{at: time.Now().Add(-36 * time.Hour).UTC().Truncate(time.Second)}, []string{policyNow}, sealerr.ReasonTokenUntrusted},
		{"genTime after the certificate expires", tokenSpec{at: time.Now().Add(48 * time.Hour).UTC().Truncate(time.Second)}, []string{policyNow}, sealerr.ReasonTokenUntrusted},
		{"token carries no certificate", tokenSpec{noCerts: true}, []string{policyNow}, sealerr.ReasonTokenUntrusted},
		{"SHA-512 imprint", tokenSpec{hash: crypto.SHA512}, []string{policyNow}, sealerr.ReasonImprintMismatch},
		// No skew rule at verification (§8.4): a genTime that is merely far
		// from the local clock, but inside the certificate's validity, verifies.
		{"genTime far from the local clock but inside validity", tokenSpec{at: time.Now().Add(-30 * time.Minute).UTC().Truncate(time.Second)}, []string{policyNow}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := sealRecord(t, k, f, tc.spec)
			err := newVerifier(t, k, f, tc.oids...).Verify(ctx, tenantA, s)
			if tc.reason == "" {
				if err != nil {
					t.Fatalf("want ok, got %v", err)
				}
				return
			}
			wantVerifyReason(t, err, tc.reason)
		})
	}

	t.Run("garbage and empty tokens", func(t *testing.T) {
		t.Parallel()
		good := sealRecord(t, k, f, tokenSpec{})
		v := newVerifier(t, k, f)
		for name, tok := range map[string][]byte{"empty": nil, "garbage": []byte("not a token"), "truncated": good.Token[:len(good.Token)/2]} {
			s := good
			s.Token = tok
			if err := v.Verify(ctx, tenantA, s); !errors.Is(err, sealerr.ErrVerification) {
				t.Errorf("%s: got %v", name, err)
			} else {
				wantVerifyReason(t, err, sealerr.ReasonTokenUntrusted)
			}
		}
		// Flipping a byte of the signed TSTInfo (its message imprint) must not
		// verify: the CMS signature covers it.
		imprint := digest.SHA256(good.Signature)
		s := good
		s.Token = append([]byte(nil), good.Token...)
		i := bytes.Index(s.Token, imprint[:])
		if i < 0 {
			t.Fatal("imprint not found in token")
		}
		s.Token[i] ^= 0x01
		wantVerifyReason(t, v.Verify(ctx, tenantA, s), sealerr.ReasonTokenUntrusted)
	})

	t.Run("an intermediate alone does not anchor a token", func(t *testing.T) {
		t.Parallel()
		// Bundle: unrelated root, real TSA intermediate as an intermediate.
		// The chain reaches the intermediate and must stop (§4.4).
		b := newTSAFixture(t)
		b.bundle = bundleOf(t, otherRoot, f.inter)
		s := sealRecord(t, k, f, tokenSpec{})
		wantVerifyReason(t, newVerifier(t, k, b).Verify(ctx, tenantA, s), sealerr.ReasonTokenUntrusted)
	})
}

func TestNewVerifier_ConfigRefusals(t *testing.T) {
	t.Parallel()
	f := newTSAFixture(t)
	k := newKeyring(t, 1)
	ok := seal.TSATrust{Bundle: f.bundle, PolicyOIDs: []string{policyNow}}

	tests := []struct {
		name string
		k    seal.PublicKeySource
		o    seal.VerifyOptions
	}{
		{"nil key source", nil, f.options(policyNow)},
		{"nil map", k, seal.VerifyOptions{}},
		{"empty map", k, seal.VerifyOptions{TSA: map[seal.TSAProfile]seal.TSATrust{}}},
		{"nil bundle", k, seal.VerifyOptions{TSA: map[seal.TSAProfile]seal.TSATrust{seal.TSAPlatform: {PolicyOIDs: []string{policyNow}}}}},
		{"bundle without roots", k, seal.VerifyOptions{TSA: map[seal.TSAProfile]seal.TSATrust{seal.TSAPlatform: {Bundle: bundleWithoutRoots(), PolicyOIDs: []string{policyNow}}}}},
		{"no policy OIDs", k, seal.VerifyOptions{TSA: map[seal.TSAProfile]seal.TSATrust{seal.TSAPlatform: {Bundle: f.bundle}}}},
		{"empty policy OIDs", k, seal.VerifyOptions{TSA: map[seal.TSAProfile]seal.TSATrust{seal.TSAPlatform: {Bundle: f.bundle, PolicyOIDs: []string{}}}}},
		{"second profile is bad", k, seal.VerifyOptions{TSA: map[seal.TSAProfile]seal.TSATrust{seal.TSAPlatform: ok, "public": {Bundle: f.bundle}}}},
	}
	for _, bad := range []string{"", "abc", "1", "3.1", "1.40", "1..2", "-1.2", "1.2.", ".1.2", "1.2.x", "1. 2", "1.99999999999999999999999.3"} {
		tests = append(tests, struct {
			name string
			k    seal.PublicKeySource
			o    seal.VerifyOptions
		}{"unparsable OID " + bad, k, f.options(policyNow, bad)})
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			v, err := seal.NewVerifier(tc.k, tc.o)
			if !errors.Is(err, sealerr.ErrConfig) {
				t.Fatalf("want ErrConfig, got %v", err)
			}
			if v != nil {
				t.Fatal("returned a verifier with an error")
			}
		})
	}

	t.Run("valid shapes", func(t *testing.T) {
		t.Parallel()
		for _, oids := range [][]string{{policyNow}, {policyNow, policyOld}, {" 2.5.29.37 "}, {"0.39", "1.2.840.113549"}} {
			if _, err := seal.NewVerifier(k, f.options(oids...)); err != nil {
				t.Errorf("%v: %v", oids, err)
			}
		}
	})

	t.Run("options are copied", func(t *testing.T) {
		t.Parallel()
		o := f.options(policyNow)
		v, err := seal.NewVerifier(k, o)
		if err != nil {
			t.Fatal(err)
		}
		s := sealRecord(t, k, f, tokenSpec{})
		delete(o.TSA, seal.TSAPlatform) // the caller mutates its map afterwards
		if err := v.Verify(context.Background(), tenantA, s); err != nil {
			t.Fatalf("Verify after caller mutated its options: %v", err)
		}
	})
}

func TestVerifyAnchor(t *testing.T) {
	t.Parallel()
	f := newTSAFixture(t)
	k := newKeyring(t, 1)
	v := newVerifier(t, k, f, policyNow, policyOld)
	ctx := context.Background()

	d := digest.SHA256([]byte("tenant checkpoint"))
	tok, serial, at := f.stamp(t, d[:], tokenSpec{})
	good := seal.Anchor{Token: tok, Serial: serial, At: at, TSAProfile: seal.TSAPlatform}

	if err := v.VerifyAnchor(ctx, d[:], good); err != nil {
		t.Fatalf("VerifyAnchor: %v", err)
	}
	// Previous policy OID verifies too.
	tokOld, serialOld, atOld := f.stamp(t, d[:], tokenSpec{policy: policyOld})
	if err := v.VerifyAnchor(ctx, d[:], seal.Anchor{Token: tokOld, Serial: serialOld, At: atOld, TSAProfile: seal.TSAPlatform}); err != nil {
		t.Fatalf("previous policy: %v", err)
	}

	t.Run("digest length", func(t *testing.T) {
		for _, n := range []int{0, 31, 33, 64} {
			if err := v.VerifyAnchor(ctx, make([]byte, n), good); !errors.Is(err, sealerr.ErrInvalidInput) {
				t.Errorf("len %d: %v", n, err)
			}
		}
	})
	t.Run("unknown profile", func(t *testing.T) {
		a := good
		a.TSAProfile = "public"
		if err := v.VerifyAnchor(ctx, d[:], a); !errors.Is(err, sealerr.ErrInvalidInput) {
			t.Errorf("got %v", err)
		}
	})
	t.Run("other digest", func(t *testing.T) {
		other := digest.SHA256([]byte("something else"))
		wantVerifyReason(t, v.VerifyAnchor(ctx, other[:], good), sealerr.ReasonImprintMismatch)
	})
	t.Run("serial mismatch", func(t *testing.T) {
		a := good
		a.Serial = serial + "1"
		wantVerifyReason(t, v.VerifyAnchor(ctx, d[:], a), sealerr.ReasonTokenUntrusted)
		a.Serial = ""
		wantVerifyReason(t, v.VerifyAnchor(ctx, d[:], a), sealerr.ReasonTokenUntrusted)
	})
	t.Run("genTime mismatch", func(t *testing.T) {
		a := good
		a.At = at.Add(time.Second)
		wantVerifyReason(t, v.VerifyAnchor(ctx, d[:], a), sealerr.ReasonTokenUntrusted)
	})
	t.Run("untrusted token", func(t *testing.T) {
		foreign := newTSAFixture(t)
		ftok, fserial, fat := foreign.stamp(t, d[:], tokenSpec{})
		wantVerifyReason(t, v.VerifyAnchor(ctx, d[:], seal.Anchor{Token: ftok, Serial: fserial, At: fat, TSAProfile: seal.TSAPlatform}), sealerr.ReasonTokenUntrusted)
		wantVerifyReason(t, v.VerifyAnchor(ctx, d[:], seal.Anchor{TSAProfile: seal.TSAPlatform}), sealerr.ReasonTokenUntrusted)
	})
	t.Run("wrong policy", func(t *testing.T) {
		wtok, wserial, wat := f.stamp(t, d[:], tokenSpec{policy: "1.2.3.4"})
		wantVerifyReason(t, v.VerifyAnchor(ctx, d[:], seal.Anchor{Token: wtok, Serial: wserial, At: wat, TSAProfile: seal.TSAPlatform}), sealerr.ReasonTokenUntrusted)
	})
}
