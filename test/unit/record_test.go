package unit

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/core/digest"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/seal"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
)

var tenantA = uuid.MustParse("11111111-1111-4111-8111-111111111111")

// fakeSigner records what it was asked and returns canned answers.
//
// A non-nil sig means "answer with a signature": the fake then signs the digest
// for real with its own P-256 key, so Record's check of the key service's
// signature passes, and keeps it in signed. With wrong set, sig is returned as
// is, which does not verify.
type fakeSigner struct {
	sig     []byte
	version int
	err     error
	wrong   bool
	calls   int
	gotVer  int
	gotDig  []byte
	signed  []byte
	keyOnce sync.Once
	key     *ecdsa.PrivateKey
}

func (f *fakeSigner) priv() *ecdsa.PrivateKey {
	f.keyOnce.Do(func() { f.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader) })
	return f.key
}

func (f *fakeSigner) Sign(_ context.Context, _ uuid.UUID, keyVersion int, d []byte) ([]byte, int, error) {
	f.calls++
	f.gotVer = keyVersion
	f.gotDig = append([]byte(nil), d...)
	sig := f.sig
	if f.err == nil && f.sig != nil && !f.wrong {
		sig, _ = ecdsa.SignASN1(rand.Reader, f.priv(), d)
	}
	f.signed = sig
	return sig, f.version, f.err
}
func (f *fakeSigner) LatestVersion(context.Context, uuid.UUID) (int, error) { return f.version, nil }
func (f *fakeSigner) PublicKey(context.Context, uuid.UUID, int) (crypto.PublicKey, error) {
	return &f.priv().PublicKey, nil
}

type fakeStamper struct {
	token  []byte
	err    error
	calls  int
	gotSig []byte
}

func (f *fakeStamper) Stamp(_ context.Context, sig []byte) ([]byte, time.Time, error) {
	f.calls++
	f.gotSig = append([]byte(nil), sig...)
	return f.token, time.Time{}, f.err
}
func (f *fakeStamper) Anchor(context.Context, []byte) (seal.Anchor, error) { return seal.Anchor{}, nil }

type fixedClock struct{ t time.Time }

func (c fixedClock) Now() time.Time { return c.t }

func newSealer(t *testing.T, s *fakeSigner, st *fakeStamper, opts ...seal.Option) *seal.RecordSealer {
	t.Helper()
	r, err := seal.NewRecordSealer(s, st, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRecord_Success(t *testing.T) {
	t.Parallel()
	s := &fakeSigner{sig: []byte("sig-bytes"), version: 3}
	st := &fakeStamper{token: []byte("token-bytes")}
	// A non-UTC clock: SealedAt must come out in UTC.
	loc := time.FixedZone("x", 5*3600)
	clk := fixedClock{time.Date(2026, 12, 11, 10, 0, 0, 0, loc)}

	got, err := newSealer(t, s, st, seal.WithClock(clk)).Record(context.Background(), tenantA, map[string]any{"b": 1, "a": "<x>"})
	if err != nil {
		t.Fatalf("Record: %v", err)
	}

	canon := `{"a":"<x>","b":1}`
	sum := sha256.Sum256([]byte(canon))
	if string(got.Canonical) != canon {
		t.Errorf("Canonical = %q", got.Canonical)
	}
	if got.Hash != hex.EncodeToString(sum[:]) {
		t.Errorf("Hash = %q", got.Hash)
	}
	if got.Version != 1 || got.TSAProfile != seal.TSAPlatform {
		t.Errorf("Version/TSAProfile = %d/%q", got.Version, got.TSAProfile)
	}
	if got.KeyVersion != 3 {
		t.Errorf("KeyVersion = %d, want the version that signed (3)", got.KeyVersion)
	}
	if !bytes.Equal(got.Signature, s.signed) || !bytes.Equal(got.Token, []byte("token-bytes")) {
		t.Error("signature or token not carried through")
	}
	if want := time.Date(2026, 12, 11, 5, 0, 0, 0, time.UTC); !got.SealedAt.Equal(want) || got.SealedAt.Location() != time.UTC {
		t.Errorf("SealedAt = %v, want %v in UTC", got.SealedAt, want)
	}

	// Signing: current version, and only the digest leaves (SL-INV-5).
	if s.gotVer != seal.CurrentVersion {
		t.Errorf("signed with version %d, want CurrentVersion", s.gotVer)
	}
	if len(s.gotDig) != 32 || !bytes.Equal(s.gotDig, sum[:]) {
		t.Errorf("signer received %d bytes, want the 32-byte digest", len(s.gotDig))
	}
	// Timestamping: the signature, not the record (§8.1 step 4).
	if !bytes.Equal(st.gotSig, s.signed) {
		t.Errorf("stamper received %q, want the signature", st.gotSig)
	}
}

func TestSeal_OnlyDigestLeaves(t *testing.T) {
	t.Parallel()
	s := &fakeSigner{sig: []byte("s"), version: 1}
	big := strings.Repeat("payload ", 5000)
	if _, err := newSealer(t, s, &fakeStamper{token: []byte("t")}).Record(context.Background(), tenantA, map[string]string{"doc": big}); err != nil {
		t.Fatal(err)
	}
	if len(s.gotDig) != digest.Size {
		t.Fatalf("signer got %d bytes, want exactly %d", len(s.gotDig), digest.Size)
	}
}

// TestSeal_NoPartialOutput pins SL-INV-2: a timestamp failure after a
// signature returns no Seal.
func TestSeal_NoPartialOutput(t *testing.T) {
	t.Parallel()
	s := &fakeSigner{sig: []byte("s"), version: 1}
	st := &fakeStamper{err: errors.New("tsa down")}
	got, err := newSealer(t, s, st).Record(context.Background(), tenantA, "x")
	if !errors.Is(err, sealerr.ErrTimestampUnavailable) {
		t.Fatalf("want ErrTimestampUnavailable, got %v", err)
	}
	if s.calls != 1 {
		t.Errorf("signature was not attempted first: %d calls", s.calls)
	}
	if fmt.Sprintf("%+v", got) != fmt.Sprintf("%+v", seal.Seal{}) {
		t.Errorf("returned a non-zero Seal with an error: %+v", got)
	}
	if r := sealerr.ReasonOf(err); r != sealerr.ReasonTimestampUnreachable {
		t.Errorf("reason = %q", r)
	}
}

func TestRecord_FailureMapping(t *testing.T) {
	t.Parallel()
	own := sealerr.New(sealerr.ErrSealingUnavailable, sealerr.ReasonNoChain, errors.New("no chain"))
	ownTS := sealerr.New(sealerr.ErrTimestampUnavailable, sealerr.ReasonTimestampUntrusted, nil)

	tests := []struct {
		name       string
		signer     *fakeSigner
		stamper    *fakeStamper
		value      any
		wantKind   error
		wantReason string
		wantSign   int
		wantStamp  int
	}{
		{"unmarshalable value", &fakeSigner{sig: []byte("s"), version: 1}, &fakeStamper{token: []byte("t")}, make(chan int), sealerr.ErrInvalidInput, "invalid_input", 0, 0},
		{"integer outside 2^53", &fakeSigner{sig: []byte("s"), version: 1}, &fakeStamper{token: []byte("t")}, int64(1) << 60, sealerr.ErrInvalidInput, "invalid_input", 0, 0},
		{"sign fails (plain error)", &fakeSigner{err: errors.New("boom")}, &fakeStamper{}, "x", sealerr.ErrSealingUnavailable, "key_service", 1, 0},
		{"sign fails with its own kind passes through", &fakeSigner{err: own}, &fakeStamper{}, "x", sealerr.ErrSealingUnavailable, "no_chain", 1, 0},
		{"unversioned signature", &fakeSigner{sig: []byte("s"), version: 0}, &fakeStamper{}, "x", sealerr.ErrSealingUnavailable, "key_service", 1, 0},
		{"empty signature", &fakeSigner{sig: nil, version: 1}, &fakeStamper{}, "x", sealerr.ErrSealingUnavailable, "key_service", 1, 0},
		{"stamp fails with its own kind passes through", &fakeSigner{sig: []byte("s"), version: 1}, &fakeStamper{err: ownTS}, "x", sealerr.ErrTimestampUnavailable, "timestamp_untrusted", 1, 1},
		{"empty token", &fakeSigner{sig: []byte("s"), version: 1}, &fakeStamper{token: nil}, "x", sealerr.ErrTimestampUnavailable, "timestamp_refused", 1, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := newSealer(t, tc.signer, tc.stamper).Record(context.Background(), tenantA, tc.value)
			if !errors.Is(err, tc.wantKind) {
				t.Fatalf("kind: got %v, want %v", err, tc.wantKind)
			}
			if r := sealerr.ReasonOf(err); r != tc.wantReason {
				t.Errorf("reason = %q, want %q", r, tc.wantReason)
			}
			if tc.signer.calls != tc.wantSign || tc.stamper.calls != tc.wantStamp {
				t.Errorf("calls sign=%d stamp=%d, want %d/%d", tc.signer.calls, tc.stamper.calls, tc.wantSign, tc.wantStamp)
			}
			if got.Hash != "" || got.Signature != nil || got.Token != nil || got.Version != 0 {
				t.Errorf("partial Seal returned: %+v", got)
			}
		})
	}
}

func TestRecord_ContextEndsTheCall(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		mk     func() (context.Context, context.CancelFunc)
		want   error
		reason string
	}{
		"deadline": {func() (context.Context, context.CancelFunc) {
			return context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		}, context.DeadlineExceeded, "timeout"},
		"cancel": {func() (context.Context, context.CancelFunc) {
			c, cancel := context.WithCancel(context.Background())
			cancel()
			return c, cancel
		}, context.Canceled, "canceled"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := tc.mk()
			defer cancel()
			// Signing step.
			_, err := newSealer(t, &fakeSigner{err: errors.New("dial")}, &fakeStamper{}).Record(ctx, tenantA, "x")
			if !errors.Is(err, sealerr.ErrSealingUnavailable) || !errors.Is(err, tc.want) || sealerr.ReasonOf(err) != tc.reason {
				t.Errorf("sign: %v (reason %q)", err, sealerr.ReasonOf(err))
			}
			// Timestamp step.
			_, err = newSealer(t, &fakeSigner{sig: []byte("s"), version: 1}, &fakeStamper{err: errors.New("dial")}).Record(ctx, tenantA, "x")
			if !errors.Is(err, sealerr.ErrTimestampUnavailable) || !errors.Is(err, tc.want) || sealerr.ReasonOf(err) != tc.reason {
				t.Errorf("stamp: %v (reason %q)", err, sealerr.ReasonOf(err))
			}
		})
	}
}

func TestRecord_ConstructorRefusals(t *testing.T) {
	t.Parallel()
	if _, err := seal.NewRecordSealer(nil, &fakeStamper{}); !errors.Is(err, sealerr.ErrConfig) {
		t.Errorf("nil signer: %v", err)
	}
	if _, err := seal.NewRecordSealer(&fakeSigner{}, nil); !errors.Is(err, sealerr.ErrConfig) {
		t.Errorf("nil stamper: %v", err)
	}
	// Nil options are ignored, not a panic.
	r, err := seal.NewRecordSealer(&fakeSigner{sig: []byte("s"), version: 1}, &fakeStamper{token: []byte("t")}, seal.WithClock(nil), seal.WithLogger(nil))
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.Record(context.Background(), tenantA, 1)
	if err != nil || time.Since(got.SealedAt) > time.Minute || got.SealedAt.Location() != time.UTC {
		t.Errorf("default clock: %v %v", got.SealedAt, err)
	}
}

type captureLogger struct{ lines []string }

func (c *captureLogger) Debug(m string, _ map[string]interface{}) { c.lines = append(c.lines, m) }
func (c *captureLogger) Info(m string, _ map[string]interface{})  { c.lines = append(c.lines, m) }
func (c *captureLogger) Warn(m string, _ map[string]interface{})  { c.lines = append(c.lines, m) }
func (c *captureLogger) Error(m string, _ map[string]interface{}) { c.lines = append(c.lines, m) }

func TestRecord_AcceptsGincommonLogger(t *testing.T) {
	t.Parallel()
	// seal.WithLogger takes gincommon.Logger, so any logger with the
	// map-based method set (gincommon's ZapLogger) can be passed.
	if _, err := seal.NewRecordSealer(&fakeSigner{}, &fakeStamper{}, seal.WithLogger(&captureLogger{})); err != nil {
		t.Fatal(err)
	}
}

func TestDigest(t *testing.T) {
	t.Parallel()
	want := sha256.Sum256([]byte("abc"))
	if got := digest.SHA256([]byte("abc")); got != want {
		t.Error("SHA256")
	}
	if digest.Hex([]byte("abc")) != hex.EncodeToString(want[:]) {
		t.Error("Hex")
	}
	if !digest.Equal(want[:], want[:]) || digest.Equal(want[:], want[:31]) || digest.Equal(want[:], make([]byte, 32)) {
		t.Error("Equal")
	}
	if !digest.EqualHex(hex.EncodeToString(want[:]), want[:]) {
		t.Error("EqualHex match")
	}
	for name, s := range map[string]string{"wrong value": strings.Repeat("00", 32), "not hex": "zz", "wrong length": "00", "empty": ""} {
		if digest.EqualHex(s, want[:]) {
			t.Errorf("EqualHex accepted %s", name)
		}
	}
	if digest.Size != 32 {
		t.Error("Size")
	}
}

func TestSeal_JSONForm(t *testing.T) {
	t.Parallel()
	in := seal.Seal{
		Version: 1, Canonical: []byte(`{"a":1}`), Hash: "ab", Signature: []byte{1, 2, 3}, KeyVersion: 2,
		Token: []byte{9, 8}, TSAProfile: seal.TSAPlatform, SealedAt: time.Date(2026, 12, 11, 1, 2, 3, 456000000, time.UTC),
	}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	// The JSON names and encodings are the sealed format (§4.1, §13.1).
	want := `{"version":1,"canonical":"eyJhIjoxfQ==","hash":"ab","signature":"AQID","key_version":2,"token":"CQg=","tsa_profile":"platform","sealed_at":"2026-12-11T01:02:03.456Z"}`
	if string(b) != want {
		t.Fatalf("JSON form changed:\n got %s\nwant %s", b, want)
	}
	got, err := seal.ParseSeal(b)
	if err != nil {
		t.Fatalf("ParseSeal: %v", err)
	}
	if fmt.Sprint(got) != fmt.Sprint(in) || !got.SealedAt.Equal(in.SealedAt) {
		t.Errorf("round trip: %+v", got)
	}
}

func TestAnchor_JSONForm(t *testing.T) {
	t.Parallel()
	in := seal.Anchor{Token: []byte{1}, Serial: "123456789012345678901234567890", At: time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC), TSAProfile: seal.TSAPlatform}
	b, _ := json.Marshal(in)
	if want := `{"token":"AQ==","serial":"123456789012345678901234567890","at":"2026-12-11T00:00:00Z","tsa_profile":"platform"}`; string(b) != want {
		t.Fatalf("JSON form changed:\n got %s\nwant %s", b, want)
	}
	got, err := seal.ParseAnchor(b)
	if err != nil || fmt.Sprint(got) != fmt.Sprint(in) {
		t.Fatalf("round trip: %+v %v", got, err)
	}
}

func TestParse_Refusals(t *testing.T) {
	t.Parallel()
	validSeal := `{"version":1,"canonical":"e30=","hash":"x","signature":"AQ==","key_version":1,"token":"AQ==","tsa_profile":"platform","sealed_at":"2026-12-11T00:00:00Z"}`
	validAnchor := `{"token":"AQ==","serial":"1","at":"2026-12-11T00:00:00Z","tsa_profile":"platform"}`
	if _, err := seal.ParseSeal([]byte(validSeal)); err != nil {
		t.Fatalf("control: %v", err)
	}
	if _, err := seal.ParseAnchor([]byte(validAnchor)); err != nil {
		t.Fatalf("control: %v", err)
	}

	bad := map[string]string{
		"unknown field":    strings.Replace(validSeal, `"version":1`, `"version":1,"extra":true`, 1),
		"trailing data":    validSeal + ` {}`,
		"trailing garbage": validSeal + `x`,
		"not json":         `hello`,
		"empty":            ``,
		"wrong type":       strings.Replace(validSeal, `"key_version":1`, `"key_version":"1"`, 1),
		"bad base64":       strings.Replace(validSeal, `"AQ=="`, `"!!"`, 1),
		"bad time":         strings.Replace(validSeal, `2026-12-11T00:00:00Z`, `yesterday`, 1),
		"array":            `[]`,
	}
	for name, in := range bad {
		if _, err := seal.ParseSeal([]byte(in)); !errors.Is(err, sealerr.ErrInvalidInput) {
			t.Errorf("ParseSeal(%s): want ErrInvalidInput, got %v", name, err)
		}
	}
	badAnchor := map[string]string{
		"unknown field": strings.Replace(validAnchor, `"serial":"1"`, `"serial":"1","key_version":1`, 1),
		"trailing data": validAnchor + `{}`,
		"not json":      `x`,
	}
	for name, in := range badAnchor {
		if _, err := seal.ParseAnchor([]byte(in)); !errors.Is(err, sealerr.ErrInvalidInput) {
			t.Errorf("ParseAnchor(%s): want ErrInvalidInput, got %v", name, err)
		}
	}
	// The zero value comes back with the error.
	if s, err := seal.ParseSeal([]byte(`x`)); err == nil || s.Hash != "" {
		t.Error("ParseSeal returned data with an error")
	}
}

// Delta #58: the key service is not trusted to have signed correctly. A
// signature that does not verify under its own public key is refused before any
// timestamp is requested, and no Seal is returned (SL-INV-2).
func TestRecord_RefusesASignatureThatDoesNotVerify(t *testing.T) {
	t.Parallel()
	s := &fakeSigner{sig: []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01}, version: 2, wrong: true}
	st := &fakeStamper{token: []byte("t")}
	got, err := newSealer(t, s, st).Record(context.Background(), tenantA, "x")
	if !errors.Is(err, sealerr.ErrSealingUnavailable) || sealerr.ReasonOf(err) != sealerr.ReasonKeyService {
		t.Fatalf("got %v", err)
	}
	if st.calls != 0 || got.Signature != nil || got.Token != nil {
		t.Errorf("stamped %d times, seal %+v", st.calls, got)
	}
}

// A public key that cannot be read is the key service's failure too.
func TestRecord_PublicKeyUnavailable(t *testing.T) {
	t.Parallel()
	s := &keyFailSigner{fakeSigner: &fakeSigner{sig: []byte("s"), version: 1}}
	st := &fakeStamper{token: []byte("t")}
	r, err := seal.NewRecordSealer(s, st)
	if err != nil {
		t.Fatal(err)
	}
	_, err = r.Record(context.Background(), tenantA, "x")
	if !errors.Is(err, sealerr.ErrSealingUnavailable) || st.calls != 0 {
		t.Fatalf("got %v, stamped %d", err, st.calls)
	}
}

type keyFailSigner struct{ *fakeSigner }

func (keyFailSigner) PublicKey(context.Context, uuid.UUID, int) (crypto.PublicKey, error) {
	return nil, errors.New("keys unreadable")
}

type fakeChains struct {
	version int
	err     error
	calls   int
}

func (f *fakeChains) Chain(context.Context, uuid.UUID, int) ([]*x509.Certificate, error) {
	return nil, errors.New("unused")
}
func (f *fakeChains) SealableVersion(context.Context, uuid.UUID) (int, error) {
	f.calls++
	return f.version, f.err
}

// Delta #58: with WithChainSource the sealer signs only with the version whose
// certificate chain was checked, and refuses an answer for another version.
func TestRecord_WithChainSource(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	s := &fakeSigner{sig: []byte("s"), version: 4}
	c := &fakeChains{version: 4}
	if _, err := newSealer(t, s, &fakeStamper{token: []byte("t")}, seal.WithChainSource(c)).Record(ctx, tenantA, "x"); err != nil {
		t.Fatal(err)
	}
	if s.gotVer != 4 || c.calls != 1 {
		t.Errorf("signed with version %d, chain source asked %d times; want 4 and 1", s.gotVer, c.calls)
	}

	// No sealable version: nothing is signed or stamped.
	s = &fakeSigner{sig: []byte("s"), version: 4}
	st := &fakeStamper{token: []byte("t")}
	own := sealerr.New(sealerr.ErrSealingUnavailable, sealerr.ReasonNoChain, errors.New("no chain"))
	_, err := newSealer(t, s, st, seal.WithChainSource(&fakeChains{err: own})).Record(ctx, tenantA, "x")
	if !errors.Is(err, sealerr.ErrSealingUnavailable) || sealerr.ReasonOf(err) != sealerr.ReasonNoChain || s.calls != 0 || st.calls != 0 {
		t.Fatalf("got %v, signed %d, stamped %d", err, s.calls, st.calls)
	}

	// The key service signs with another version than the pinned one.
	s = &fakeSigner{sig: []byte("s"), version: 5}
	st = &fakeStamper{token: []byte("t")}
	_, err = newSealer(t, s, st, seal.WithChainSource(&fakeChains{version: 4})).Record(ctx, tenantA, "x")
	if !errors.Is(err, sealerr.ErrSealingUnavailable) || st.calls != 0 {
		t.Fatalf("got %v, stamped %d", err, st.calls)
	}

	// A nil source is ignored: the current version is used.
	s = &fakeSigner{sig: []byte("s"), version: 2}
	if _, err := newSealer(t, s, &fakeStamper{token: []byte("t")}, seal.WithChainSource(nil)).Record(ctx, tenantA, "x"); err != nil || s.gotVer != seal.CurrentVersion {
		t.Fatalf("got %v, version %d", err, s.gotVer)
	}
}
