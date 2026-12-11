package unit

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/digitorus/pdfsign"
	"github.com/google/uuid"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/pades"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/seal"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealtest"
)

// sealed is a B-LT PDF with the pieces a verifier test needs.
type sealed struct {
	*bt
	lt []byte
}

func newSealed(t *testing.T, faults sealtest.AugmenterFaults) *sealed {
	t.Helper()
	f := newBT(t)
	f.aug.SetFaults(faults)
	status, out, _ := extend(t, f.aug.URL, f.pdf)
	if status != 200 {
		t.Fatalf("augmenter: %d %.200s", status, out)
	}
	return &sealed{bt: f, lt: out}
}

func (s *sealed) verifier(t *testing.T, mut func(*pades.VerifyOptions), keys seal.PublicKeySource) *pades.Verifier {
	t.Helper()
	o := pades.VerifyOptions{
		TSA:           map[seal.TSAProfile]seal.TSATrust{seal.TSAPlatform: {Bundle: s.ca.TSABundle, PolicyOIDs: []string{sealtest.DefaultTSAPolicy}}},
		SigningBundle: s.ca.SigningBundle,
	}
	if mut != nil {
		mut(&o)
	}
	if keys == nil {
		keys = staticKey{&s.key.PublicKey}
	}
	v, err := pades.NewVerifier(keys, o)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func (s *sealed) verify(t *testing.T, v *pades.Verifier, in []byte) (pades.VerifyResult, error) {
	t.Helper()
	return v.VerifyPDF(context.Background(), tenantA, 3, in)
}

func TestPades_VerifyPDF_Good(t *testing.T) {
	t.Parallel()
	s := newSealed(t, sealtest.AugmenterFaults{})
	res, err := s.verify(t, s.verifier(t, nil, nil), s.lt)
	if err != nil {
		t.Fatal(err)
	}
	if res.KeyVersion != 3 || res.SignerName != "tenant" || res.Location != "dept" || res.Reason != "approved" {
		t.Errorf("%+v", res)
	}
	if res.Attributes["deliverable"] != "7" || res.Attributes["role"] != "2" || len(res.Attributes) != 2 {
		t.Errorf("attributes %v", res.Attributes)
	}
	if res.Level != pades.LevelBLT || res.TSAProfile != seal.TSAPlatform || res.TimestampAt.IsZero() || !res.ValidatedAt.Equal(res.TimestampAt) {
		t.Errorf("%+v", res)
	}
	if d := time.Since(res.TimestampAt); d < 0 || d > time.Minute {
		t.Errorf("TimestampAt %v", res.TimestampAt)
	}

	t.Run("without a signing bundle", func(t *testing.T) {
		v := s.verifier(t, func(o *pades.VerifyOptions) { o.SigningBundle, o.AllowNoSigningBundle = nil, true }, nil)
		if _, err := s.verify(t, v, s.lt); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("concurrent use", func(t *testing.T) {
		v := s.verifier(t, nil, nil)
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := s.verify(t, v, s.lt); err != nil {
					t.Error(err)
				}
			}()
		}
		wg.Wait()
	})
}

func TestPades_NewVerifier_ConfigRefusals(t *testing.T) {
	t.Parallel()
	s := newSealed(t, sealtest.AugmenterFaults{})
	good := seal.TSATrust{Bundle: s.ca.TSABundle, PolicyOIDs: []string{sealtest.DefaultTSAPolicy}}
	one := func(tr seal.TSATrust) map[seal.TSAProfile]seal.TSATrust {
		return map[seal.TSAProfile]seal.TSATrust{seal.TSAPlatform: tr}
	}
	keys := staticKey{&s.key.PublicKey}
	sb := s.ca.SigningBundle
	for name, tc := range map[string]struct {
		k seal.PublicKeySource
		o pades.VerifyOptions
	}{
		"nil key source":      {nil, pades.VerifyOptions{TSA: one(good), SigningBundle: sb}},
		"empty TSA":           {keys, pades.VerifyOptions{SigningBundle: sb}},
		"nil bundle":          {keys, pades.VerifyOptions{TSA: one(seal.TSATrust{PolicyOIDs: good.PolicyOIDs}), SigningBundle: sb}},
		"no policy OIDs":      {keys, pades.VerifyOptions{TSA: one(seal.TSATrust{Bundle: s.ca.TSABundle}), SigningBundle: sb}},
		"unparsable OID":      {keys, pades.VerifyOptions{TSA: one(seal.TSATrust{Bundle: s.ca.TSABundle, PolicyOIDs: []string{"1..2"}}), SigningBundle: sb}},
		"signing bundle bare": {keys, pades.VerifyOptions{TSA: one(good), SigningBundle: bundleWithoutRoots()}},
		// A missing signing bundle is refused unless the caller opts out; nothing infers it (delta #57).
		"no signing bundle": {keys, pades.VerifyOptions{TSA: one(good)}},
	} {
		v, err := pades.NewVerifier(tc.k, tc.o)
		if !errors.Is(err, sealerr.ErrConfig) || v != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPades_VerifyPDF_Refusals(t *testing.T) {
	t.Parallel()
	s := newSealed(t, sealtest.AugmenterFaults{})
	v := s.verifier(t, nil, nil)

	type tc struct {
		name    string
		in      func() []byte
		v       *pades.Verifier
		reason  string // VerifyError reason; "" with invalid = ErrInvalidInput
		invalid bool
	}
	tamper := func(old, new string) func() []byte {
		return func() []byte {
			if !bytes.Contains(s.lt, []byte(old)) {
				t.Fatalf("%q not in the PDF", old)
			}
			return bytes.Replace(s.lt, []byte(old), []byte(new), 1)
		}
	}
	other := newSealed(t, sealtest.AugmenterFaults{}) // another key and CA
	foreignTSA := s.verifier(t, func(o *pades.VerifyOptions) {
		o.TSA = map[seal.TSAProfile]seal.TSATrust{seal.TSAPlatform: {Bundle: other.ca.TSABundle, PolicyOIDs: []string{sealtest.DefaultTSAPolicy}}}
	}, nil)
	foreignSigning := s.verifier(t, func(o *pades.VerifyOptions) { o.SigningBundle = other.ca.SigningBundle }, nil)
	wrongPolicy := s.verifier(t, func(o *pades.VerifyOptions) {
		o.TSA = map[seal.TSAProfile]seal.TSATrust{seal.TSAPlatform: {Bundle: s.ca.TSABundle, PolicyOIDs: []string{"1.2.3.4"}}}
	}, nil)
	bt := func() []byte { return s.pdf }
	noEvidence := newSealed(t, sealtest.AugmenterFaults{OmitEvidence: true})
	foreign := newSealed(t, sealtest.AugmenterFaults{AddForeignObject: true})
	altered := newSealed(t, sealtest.AugmenterFaults{AlterSignedRevision: true})

	for _, c := range []tc{
		{"document text altered after signing", tamper("platform-sealing test document", "platform-sealing test d0cument"), v, sealerr.ReasonHashMismatch, false},
		{"signed revision altered by the augmenter", func() []byte { return altered.lt }, altered.verifier(t, nil, nil), sealerr.ReasonHashMismatch, false},
		{"update adds an object", func() []byte { return foreign.lt }, foreign.verifier(t, nil, nil), sealerr.ReasonSignatureInvalid, false},
		{"B-T refused by default", bt, v, sealerr.ReasonSignatureInvalid, false},
		{"no evidence", func() []byte { return noEvidence.lt }, noEvidence.verifier(t, nil, nil), sealerr.ReasonRevocationMissing, false},
		{"another CA's PDF: signer not trusted", func() []byte { return other.lt }, v, sealerr.ReasonSignatureInvalid, false},
		{"TSA from a foreign CA", func() []byte { return s.lt }, foreignTSA, sealerr.ReasonTokenUntrusted, false},
		{"policy OID not accepted", func() []byte { return s.lt }, wrongPolicy, sealerr.ReasonTokenUntrusted, false},
		{"signing chain to a foreign root", func() []byte { return s.lt }, foreignSigning, sealerr.ReasonCertUntrusted, false},
		{"unsigned PDF", func() []byte { return sealtest.NewPDF(t) }, v, sealerr.ReasonSignatureInvalid, false},
		{"not a PDF", func() []byte { return []byte("hello") }, v, "", true},
		{"empty", func() []byte { return nil }, v, "", true},
		// The reader recovers a truncated file and finds no signature: a
		// verification failure, which is fail-closed all the same.
		{"truncated", func() []byte { return s.lt[:len(s.lt)/2] }, v, sealerr.ReasonSignatureInvalid, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, err := s.verify(t, c.v, c.in())
			if err == nil {
				t.Fatalf("verified: %+v", res)
			}
			if res.SignerName != "" || res.Attributes != nil {
				t.Errorf("a failure returned data: %+v", res)
			}
			if c.invalid {
				if !errors.Is(err, sealerr.ErrInvalidInput) {
					t.Fatalf("want ErrInvalidInput, got %v", err)
				}
				return
			}
			ve, ok := errors.AsType[*sealerr.VerifyError](err)
			if !ok || ve.Reason != c.reason {
				t.Fatalf("want reason %q, got %v", c.reason, err)
			}
		})
	}

	t.Run("two signatures", func(t *testing.T) {
		// Sign the B-T PDF a second time with pdfsign.
		in := signAgain(t, s.pdf)
		res, err := s.verify(t, v, in)
		if err == nil {
			t.Fatalf("verified: %+v", res)
		}
		if ve, ok := errors.AsType[*sealerr.VerifyError](err); !ok || ve.Reason != sealerr.ReasonSignatureInvalid {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("oversize", func(t *testing.T) {
		small, err := pades.NewVerifier(staticKey{&s.key.PublicKey}, pades.VerifyOptions{
			SigningBundle: s.ca.SigningBundle,
			TSA:           map[seal.TSAProfile]seal.TSATrust{seal.TSAPlatform: {Bundle: s.ca.TSABundle, PolicyOIDs: []string{sealtest.DefaultTSAPolicy}}},
		}, pades.WithMaxPDFSize(len(s.lt)-1))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.verify(t, small, s.lt); !errors.Is(err, sealerr.ErrInvalidInput) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("update over the DSS limit", func(t *testing.T) {
		tiny, err := pades.NewVerifier(staticKey{&s.key.PublicKey}, pades.VerifyOptions{
			SigningBundle: s.ca.SigningBundle,
			TSA:           map[seal.TSAProfile]seal.TSATrust{seal.TSAPlatform: {Bundle: s.ca.TSABundle, PolicyOIDs: []string{sealtest.DefaultTSAPolicy}}},
		}, pades.WithMaxDSSSize(100), pades.WithFieldLimit(5), pades.WithMaxMarkSize(1), pades.WithClock(fixedClock{}), pades.WithLogger(nil))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.verify(t, tiny, s.lt); err == nil {
			t.Fatal("verified")
		}
	})
}

func TestPades_VerifyPDF_Key(t *testing.T) {
	t.Parallel()
	s := newSealed(t, sealtest.AugmenterFaults{})
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	for name, pub := range map[string]crypto.PublicKey{
		"another tenant key": &otherKey.PublicKey, "P-384": &p384.PublicKey, "RSA": &rsaKey.PublicKey, "not a key": "x",
	} {
		_, err := s.verify(t, s.verifier(t, nil, staticKey{pub}), s.lt)
		if ve, ok := errors.AsType[*sealerr.VerifyError](err); !ok || ve.Reason != sealerr.ReasonSignatureInvalid {
			t.Errorf("%s: %v", name, err)
		}
	}
	t.Run("key service outage is not tampering", func(t *testing.T) {
		k := newKeyring(t, 1)
		k.pubErr = errors.New("openbao: connection refused")
		_, err := s.verify(t, s.verifier(t, nil, k), s.lt)
		if ve, ok := errors.AsType[*sealerr.VerifyError](err); !ok || ve.Reason != sealerr.ReasonKeyUnavailable {
			t.Fatalf("got %v", err)
		}
		if !sealerr.IsRetryable(err) || !strings.Contains(err.Error(), "connection refused") {
			t.Errorf("not retryable or cause lost: %v", err)
		}
	})
	t.Run("the version asked for is the version read", func(t *testing.T) {
		var asked []int
		k := recordingKey{pub: &s.key.PublicKey, asked: &asked}
		if _, err := s.verify(t, s.verifier(t, nil, k), s.lt); err != nil || len(asked) != 1 || asked[0] != 3 {
			t.Fatalf("%v %v", err, asked)
		}
	})
}

type recordingKey struct {
	pub   crypto.PublicKey
	asked *[]int
}

func (r recordingKey) PublicKey(_ context.Context, _ uuid.UUID, v int) (crypto.PublicKey, error) {
	*r.asked = append(*r.asked, v)
	return r.pub, nil
}

// §8.6 step 3: a B-T PDF is accepted only with AcceptBT, which then runs the
// chain and token checks alone.
func TestVerifyPDF_BTRefusedUnlessAccepted(t *testing.T) {
	t.Parallel()
	s := newSealed(t, sealtest.AugmenterFaults{})
	v := s.verifier(t, func(o *pades.VerifyOptions) { o.AcceptBT = true }, nil)
	res, err := s.verify(t, v, s.pdf)
	if err != nil {
		t.Fatal(err)
	}
	if res.Level != pades.LevelBT || res.SignerName != "tenant" {
		t.Errorf("%+v", res)
	}
	// It still refuses an untrusted signer and a foreign TSA.
	other := newSealed(t, sealtest.AugmenterFaults{})
	foreignSigning := s.verifier(t, func(o *pades.VerifyOptions) { o.AcceptBT = true; o.SigningBundle = other.ca.SigningBundle }, nil)
	if _, err := s.verify(t, foreignSigning, s.pdf); err == nil {
		t.Error("B-T with an untrusted signer verified")
	} else if ve, ok := errors.AsType[*sealerr.VerifyError](err); !ok || ve.Reason != sealerr.ReasonCertUntrusted {
		t.Errorf("got %v", err)
	}
	// A B-LT PDF is still verified as B-LT with AcceptBT on.
	if res, err := s.verify(t, v, s.lt); err != nil || res.Level != pades.LevelBLT {
		t.Errorf("%v %+v", err, res)
	}
	// A B-T PDF with one update that is not a DSS is refused, not "accepted as B-T".
	foreign := newSealed(t, sealtest.AugmenterFaults{AddForeignObject: true})
	if _, err := s.verify(t, foreign.verifier(t, func(o *pades.VerifyOptions) { o.AcceptBT = true }, nil), foreign.lt); err == nil {
		t.Error("a PDF with a foreign update verified under AcceptBT")
	}
}

// Contact that is not a JSON object of strings, and fields over the limit, are
// invalid input, not a verified result.
func TestPades_VerifyPDF_Fields(t *testing.T) {
	t.Parallel()
	s := newSealed(t, sealtest.AugmenterFaults{})
	limited, err := pades.NewVerifier(staticKey{&s.key.PublicKey}, pades.VerifyOptions{
		TSA:           map[seal.TSAProfile]seal.TSATrust{seal.TSAPlatform: {Bundle: s.ca.TSABundle, PolicyOIDs: []string{sealtest.DefaultTSAPolicy}}},
		SigningBundle: s.ca.SigningBundle,
	}, pades.WithFieldLimit(3))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.verify(t, limited, s.lt); !errors.Is(err, sealerr.ErrInvalidInput) {
		t.Fatalf("a 6 byte Name under a limit of 3: %v", err)
	}
}

// signAgain adds a second signature to a signed PDF.
func signAgain(t *testing.T, in []byte) []byte {
	t.Helper()
	doc, err := pdfsign.Open(bytes.NewReader(in), int64(len(in)))
	if err != nil {
		t.Fatal(err)
	}
	ca := sealtest.NewCA(t)
	key, leaf := newKeyLeaf(t, ca)
	doc.Sign(key, leaf.Cert, ca.SealingIntermediate.Cert).Format(pdfsign.PAdES_B)
	var buf bytes.Buffer
	if _, err := doc.Write(&buf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}
