package contract

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/seal"
)

// Byte-compat fixtures (LLD §14.3 item 2, SL-P5): the library's own output,
// frozen at v0.1.0. A change that alters any byte below for the same input is a
// change of the sealed format and needs a new Seal.Version (§13.1).
//
// To refresh after an intended, reviewed format change:
//
//	UPDATE_GOLDEN=1 go test ./contract -run ByteCompat

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(path, got, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Logf("updated %s", path)
		return
	}
	want, err := os.ReadFile(path) //nolint:gosec // fixture path inside testdata
	if err != nil {
		t.Fatalf("missing fixture %s (UPDATE_GOLDEN=1 creates it): %v", path, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s: the output differs from the frozen fixture (%d bytes, want %d). The sealed format is frozen (LLD §13.1)", name, len(got), len(want))
	}
}

type vector struct {
	Name      string          `json:"name"`
	Input     json.RawMessage `json:"input"`
	Canonical string          `json:"canonical"`
	SHA256    string          `json:"sha256"`
}

// vectorInputs are the record shapes Tender seals and the RFC 8785 corner cases.
var vectorInputs = []struct{ name, input string }{
	{"approval record", `{"tenant_id":"6f1c2a9e-3b7d-4e21-9a55-0c4d8e7f1a23","deliverable_id":"2a7c9e1f-4b3d-4c8a-9f6e-1d0b2c3a4e5f","state":"approved","role_level":3,"approved_at":"2026-12-11T09:30:00Z"}`},
	{"key order and nesting", `{"b":[3,1,2],"a":{"z":true,"y":null,"x":"v"},"c":""}`},
	{"numbers", `[0,-0,1,1.5,100000,1e21,1e-7,123456789012345,0.1,4.5,2e-3]`},
	{"unicode and escapes", `{"s":"café € \"q\" \\ \n\t","€":1,"a":2}`},
	{"integers at the 2^53 edge", `{"max":9007199254740991,"min":-9007199254740991}`},
	{"empty containers", `{"o":{},"a":[],"s":""}`},
}

func TestByteCompat_CanonicalVectors(t *testing.T) {
	var out []vector
	for _, v := range vectorInputs {
		var in any
		if err := json.Unmarshal([]byte(v.input), &in); err != nil {
			t.Fatal(err)
		}
		c, err := seal.Canonical(in)
		if err != nil {
			t.Fatalf("%s: %v", v.name, err)
		}
		sum := sha256.Sum256(c)
		out = append(out, vector{Name: v.name, Input: json.RawMessage(v.input), Canonical: string(c), SHA256: hex.EncodeToString(sum[:])})
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "canonical-vectors.json", append(b, '\n'))
}

// fixed* are a key service and a timestamp authority that answer the same bytes
// every time, so a Seal and an Anchor are fully determined by the library.
type fixedSigner struct{}

// fixedPublicKey and fixedSignature are an ECDSA P-256 key and its signature
// over the digest of vectorInputs[0], made once from a fixed scalar. Record
// verifies the key service's signature before it stamps it, so the fixture
// needs a signature that verifies; it stays the same bytes every run, so the
// Seal JSON golden is still fully determined by the library.
const (
	fixedPublicKey = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEfndMFniPEnSLEtkEOYSjZu8jJEJqbF7ecEvMzruywaV0Ml/I2+UL52aZXXdKpaYzSpz4MqzPqfUcXCZedHuu0A=="
	fixedSignature = "MEUCIQD8eDQe7vGU8KCKCXj7scRE4PZWK76/NUzYy+SJgwC8OwIgRNcq5jPg7AazLStH62raO2l50vxHGWRuAFhFzAdXkIM="
)

func (fixedSigner) PublicKey(context.Context, uuid.UUID, int) (crypto.PublicKey, error) {
	der, err := base64.StdEncoding.DecodeString(fixedPublicKey)
	if err != nil {
		return nil, err
	}
	return x509.ParsePKIXPublicKey(der)
}
func (fixedSigner) LatestVersion(context.Context, uuid.UUID) (int, error) { return 7, nil }
func (fixedSigner) Sign(context.Context, uuid.UUID, int, []byte) ([]byte, int, error) {
	sig, err := base64.StdEncoding.DecodeString(fixedSignature)
	return sig, 7, err
}

type fixedStamper struct{}

func (fixedStamper) Stamp(context.Context, []byte) ([]byte, time.Time, error) {
	return []byte("fixed-token-bytes"), time.Date(2026, 12, 11, 9, 30, 1, 0, time.UTC), nil
}
func (fixedStamper) Anchor(_ context.Context, digest []byte) (seal.Anchor, error) {
	return seal.Anchor{Token: []byte("fixed-token-bytes"), Serial: "123456789", At: time.Date(2026, 12, 11, 9, 30, 1, 0, time.UTC), TSAProfile: seal.TSAPlatform}, nil
}

type fixedClock struct{}

func (fixedClock) Now() time.Time {
	return time.Date(2026, 12, 11, 9, 30, 0, 0, time.FixedZone("x", 4*3600))
}

// The Seal JSON form (§4.1): names, order, base64, UTC time. Frozen from v0.1.0.
func TestByteCompat_SealJSON(t *testing.T) {
	rs, err := seal.NewRecordSealer(fixedSigner{}, fixedStamper{}, seal.WithClock(fixedClock{}))
	if err != nil {
		t.Fatal(err)
	}
	var in any
	if err := json.Unmarshal([]byte(vectorInputs[0].input), &in); err != nil {
		t.Fatal(err)
	}
	s, err := rs.Record(context.Background(), uuid.MustParse("6f1c2a9e-3b7d-4e21-9a55-0c4d8e7f1a23"), in)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "seal-v1.json", append(b, '\n'))
	// And the frozen file parses back to the same Seal.
	raw, err := os.ReadFile(filepath.Join("testdata", "seal-v1.json")) //nolint:gosec // fixture
	if err != nil {
		t.Fatal(err)
	}
	back, err := seal.ParseSeal(raw)
	if err != nil {
		t.Fatalf("the frozen Seal no longer parses: %v", err)
	}
	if back.Hash != s.Hash || back.KeyVersion != 7 || !back.SealedAt.Equal(s.SealedAt) {
		t.Fatalf("round trip: %+v", back)
	}

	a, _ := fixedStamper{}.Anchor(context.Background(), nil)
	ab, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "anchor-v1.json", append(ab, '\n'))
	rawA, _ := os.ReadFile(filepath.Join("testdata", "anchor-v1.json")) //nolint:gosec // fixture
	if _, err := seal.ParseAnchor(rawA); err != nil {
		t.Fatalf("the frozen Anchor no longer parses: %v", err)
	}
}
