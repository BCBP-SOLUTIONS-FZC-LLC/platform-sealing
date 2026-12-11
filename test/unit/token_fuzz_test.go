package unit

import (
	"crypto/sha256"
	"testing"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/core/verify"
)

// FuzzParseToken: no input may panic or hang CheckToken (LLD §7.3, §13.2). The
// seeds are a good token, truncations of it and non-tokens. Whatever the fuzzer
// derives either verifies exactly as the seed does or is refused with an error;
// a derived token that verifies must still carry the same signing time.
func FuzzParseToken(f *testing.F) {
	fx := newTSAFixture(f)
	imprint := sha256.Sum256([]byte("fuzz imprint"))
	good, _, at := fx.stamp(f, imprint[:], tokenSpec{})
	tt, err := verify.NewTokenTrust(fx.bundle.Roots, fx.bundle.Intermediates, []string{policyNow})
	if err != nil {
		f.Fatal(err)
	}

	f.Add(good)
	f.Add(good[:len(good)/2])
	f.Add(good[:len(good)-1])
	f.Add([]byte{})
	f.Add([]byte{0x30, 0x80, 0x00, 0x00})
	f.Add([]byte("not a token"))
	flipped := append([]byte(nil), good...)
	flipped[len(flipped)/2] ^= 0x01
	f.Add(flipped)

	f.Fuzz(func(t *testing.T, raw []byte) {
		tok, err := verify.CheckToken(raw, imprint[:], tt)
		if err != nil {
			return
		}
		if !tok.Time.Equal(at) {
			t.Fatalf("a derived input verified with another signing time: %v vs %v", tok.Time, at)
		}
	})
}
