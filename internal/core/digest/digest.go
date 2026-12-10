package digest

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
)

// Size is the length in bytes of a digest: SHA-256 is the only algorithm in
// v0 (LLD §1.7, SL-D-4).
const Size = sha256.Size

// SHA256 returns the SHA-256 digest of b.
func SHA256(b []byte) [Size]byte {
	return sha256.Sum256(b)
}

// Hex returns the lower-case hex SHA-256 digest of b, the form of Seal.Hash
// (LLD §4.1).
func Hex(b []byte) string {
	d := SHA256(b)
	return hex.EncodeToString(d[:])
}

// Equal reports whether a and b are equal, in constant time.
func Equal(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}

// EqualHex reports whether the hex string s equals the digest d, in constant
// time. A string that is not valid hex never matches.
func EqualHex(s string, d []byte) bool {
	got, err := hex.DecodeString(s)
	if err != nil {
		return false
	}
	return Equal(got, d)
}
