package seal

import (
	"context"
	"crypto"
	"crypto/x509"
	"time"

	"github.com/google/uuid"
)

// CurrentVersion asks Sign for the key's current version. The version that
// signed is always returned (LLD §5.4).
const CurrentVersion = 0

// SealVersion is the seal format version written by this library. Any change
// to the hash algorithm, signature format or timestamp profile model bumps it
// (LLD §4.1, SL-D-4).
const SealVersion = 1

// TSAProfile names a timestamp authority profile with its own trust bundle.
type TSAProfile string

// TSAPlatform is the only profile in v0 (SL-D-1).
const TSAPlatform TSAProfile = "platform"

// Seal is a record seal (LLD §4.1). The JSON names are part of the sealed
// format and frozen from v0.1.0 (§13.1): []byte fields are standard base64
// and no field is omitted.
type Seal struct {
	// Version is the seal format version, always 1 in v0.
	Version int `json:"version"`
	// Canonical holds the RFC 8785 bytes that were signed.
	Canonical []byte `json:"canonical"`
	// Hash is the lower-case hex SHA-256 of Canonical.
	Hash string `json:"hash"`
	// Signature is the key service's ASN.1 DER ECDSA P-256 signature over the digest.
	Signature []byte `json:"signature"`
	// KeyVersion is the sealing-key version that made Signature, at least 1.
	KeyVersion int `json:"key_version"`
	// Token is the DER RFC 3161 token over SHA-256 of Signature. It is the
	// authoritative time evidence.
	Token []byte `json:"token"`
	// TSAProfile is the profile that issued Token, always "platform" in v0.
	TSAProfile TSAProfile `json:"tsa_profile"`
	// SealedAt is the local UTC time at which sealing began. Metadata only,
	// not authoritative: the Token carries the authoritative time.
	SealedAt time.Time `json:"sealed_at"`
}

// Anchor is a standalone timestamp over a 32-byte digest (LLD §4.5).
type Anchor struct {
	// Token is the DER RFC 3161 token whose message imprint is the digest itself.
	Token []byte `json:"token"`
	// Serial is the token's serial number, decimal.
	Serial string `json:"serial"`
	// At is the token's genTime, UTC. Authoritative.
	At time.Time `json:"at"`
	// TSAProfile is the profile that issued Token, always "platform" in v0.
	TSAProfile TSAProfile `json:"tsa_profile"`
}

// PublicKeySource is all a verifier needs.
type PublicKeySource interface {
	PublicKey(ctx context.Context, tenant uuid.UUID, keyVersion int) (crypto.PublicKey, error)
}

// Signer signs a digest with a tenant's sealing key held by the key service.
type Signer interface {
	PublicKeySource
	Sign(ctx context.Context, tenant uuid.UUID, keyVersion int, digest []byte) ([]byte, int, error)
	LatestVersion(ctx context.Context, tenant uuid.UUID) (int, error)
}

// ChainSource returns the certificate chain of a sealing key version.
type ChainSource interface {
	Chain(ctx context.Context, tenant uuid.UUID, keyVersion int) ([]*x509.Certificate, error) // leaf first
	SealableVersion(ctx context.Context, tenant uuid.UUID) (int, error)
}

// Stamper obtains RFC 3161 timestamps.
type Stamper interface {
	// Stamp timestamps SHA-256(signature).
	Stamp(ctx context.Context, signature []byte) (token []byte, at time.Time, err error)
	// Anchor timestamps a 32-byte digest itself; it rejects any other length
	// with ErrInvalidInput.
	Anchor(ctx context.Context, digest []byte) (Anchor, error)
}
