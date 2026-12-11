package transit

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
)

// Sign sends the SHA-256 digest to the tenant's sealing key and returns the
// ASN.1 DER ECDSA signature and the key version that made it (LLD §7.1).
// keyVersion 0 asks for the current version. When a version was asked for, the
// version in the answer must equal it.
func (c *Client) Sign(ctx context.Context, tenant uuid.UUID, keyVersion int, digest []byte) ([]byte, int, error) {
	if len(digest) != sha256.Size || keyVersion < 0 {
		return nil, 0, sealerr.New(sealerr.ErrInvalidInput, sealerr.ReasonInvalidInput,
			errors.New("transit: Sign takes a 32-byte SHA-256 digest and a non-negative key version"))
	}
	body := map[string]any{
		"input":          base64.StdEncoding.EncodeToString(digest),
		"prehashed":      true,
		"hash_algorithm": "sha2-256",
	}
	if keyVersion > 0 {
		body["key_version"] = keyVersion
	}
	var resp struct {
		Data struct {
			Signature  string `json:"signature"`
			KeyVersion int    `json:"key_version"`
		} `json:"data"`
	}
	path := fmt.Sprintf("/v1/%s/sign/%s", c.cfg.Mount, c.keyName(tenant.String()))
	if err := c.call(ctx, "sign", http.MethodPost, path, body, &resp); err != nil {
		return nil, 0, err
	}
	bad := func(why string) ([]byte, int, error) {
		return nil, 0, keyService(errors.New("transit sign answered no versioned signature: " + why))
	}
	rest, found := strings.CutPrefix(resp.Data.Signature, "vault:v")
	if !found {
		return bad("no vault:v prefix")
	}
	v, encoded, ok := strings.Cut(rest, ":")
	version, verr := strconv.Atoi(v)
	if !ok || verr != nil || version < 1 {
		return bad("no key version")
	}
	if keyVersion > 0 && version != keyVersion {
		return bad("a different key version signed")
	}
	if resp.Data.KeyVersion != 0 && resp.Data.KeyVersion != version {
		return bad("the key version fields disagree")
	}
	sig, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(sig) == 0 {
		return bad("bad base64")
	}
	// An ECDSA signature is a DER SEQUENCE of two positive integers. Anything
	// else cannot be a P-256 signature and would only fail later, in a verifier.
	var rs struct{ R, S *big.Int }
	if tail, err := asn1.Unmarshal(sig, &rs); err != nil || len(tail) != 0 || rs.R.Sign() <= 0 || rs.S.Sign() <= 0 {
		return bad("not an ASN.1 ECDSA signature")
	}
	return sig, version, nil
}

// keysInfo is what the keys endpoint says about one tenant key.
type keysInfo struct {
	latest int
	pub    map[int]string // version -> PEM
}

// readKeys reads the tenant's sealing key. The key must be ecdsa-p256 (SL-D-5).
func (c *Client) readKeys(ctx context.Context, tenant uuid.UUID) (*keysInfo, error) {
	var resp struct {
		Data struct {
			Type          string `json:"type"`
			LatestVersion int    `json:"latest_version"`
			Keys          map[string]struct {
				PublicKey string `json:"public_key"`
			} `json:"keys"`
		} `json:"data"`
	}
	path := fmt.Sprintf("/v1/%s/keys/%s", c.cfg.Mount, c.keyName(tenant.String()))
	if err := c.call(ctx, "keys", http.MethodGet, path, nil, &resp); err != nil {
		return nil, err
	}
	if resp.Data.Type != "ecdsa-p256" {
		return nil, keyService(fmt.Errorf("transit: the sealing key has type %q, not ecdsa-p256", resp.Data.Type))
	}
	if resp.Data.LatestVersion < 1 {
		return nil, keyService(errors.New("transit names no current sealing key version"))
	}
	info := &keysInfo{latest: resp.Data.LatestVersion, pub: make(map[int]string, len(resp.Data.Keys))}
	for k, v := range resp.Data.Keys {
		n, err := strconv.Atoi(k)
		if err != nil || n < 1 {
			return nil, keyService(errors.New("transit: a key version is not a number"))
		}
		info.pub[n] = v.PublicKey
	}
	return info, nil
}

// LatestVersion reads the current version of the tenant's sealing key.
func (c *Client) LatestVersion(ctx context.Context, tenant uuid.UUID) (int, error) {
	info, err := c.readKeys(ctx, tenant)
	if err != nil {
		return 0, err
	}
	return info.latest, nil
}

// PublicKey reads the public key of a key version. Any key that is not ECDSA
// on P-256 is refused (SL-D-5).
func (c *Client) PublicKey(ctx context.Context, tenant uuid.UUID, keyVersion int) (crypto.PublicKey, error) {
	info, err := c.readKeys(ctx, tenant)
	if err != nil {
		return nil, err
	}
	pub, err := info.public(keyVersion)
	if err != nil {
		return nil, err
	}
	return pub, nil
}

func (k *keysInfo) public(version int) (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(k.pub[version]))
	if block == nil {
		return nil, keyService(fmt.Errorf("transit holds no public key for version %d", version))
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, keyService(fmt.Errorf("transit: public key of version %d: %w", version, err))
	}
	ec, ok := pub.(*ecdsa.PublicKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, keyService(fmt.Errorf("transit: the key of version %d is not ECDSA P-256", version))
	}
	return ec, nil
}
