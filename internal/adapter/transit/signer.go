package transit

import (
	"context"
	"crypto"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
)

// KeySigner is a crypto.Signer for one tenant key version whose Sign calls the
// key service. It holds only the public key: the private key never leaves
// OpenBao (SL-INV-6). It signs SHA-256 digests only.
//
// One adapter serves the CSR helper (LLD §10.5, transit.Client.CryptoSigner)
// and the PDF signer, which also needs to know afterwards whether a signature
// was made and why a signing failed (§8.2 step 8).
type KeySigner struct {
	ctx  context.Context //nolint:containedctx // crypto.Signer.Sign has no context parameter
	pub  crypto.PublicKey
	sign func(ctx context.Context, digest []byte) ([]byte, error)

	mu     sync.Mutex
	signed bool
	err    error
}

// NewKeySigner returns a KeySigner. sign must make the signature of one digest
// with the pinned key version.
func NewKeySigner(ctx context.Context, pub crypto.PublicKey, sign func(ctx context.Context, digest []byte) ([]byte, error)) *KeySigner {
	return &KeySigner{ctx: ctx, pub: pub, sign: sign}
}

// Public returns the key's public half.
func (k *KeySigner) Public() crypto.PublicKey { return k.pub }

// Sign implements crypto.Signer. It refuses any hash other than SHA-256.
func (k *KeySigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil || opts.HashFunc() != crypto.SHA256 || len(digest) != sha256.Size {
		return k.fail(sealerr.New(sealerr.ErrSealingUnavailable, sealerr.ReasonKeyService,
			fmt.Errorf("transit: the key signs SHA-256 digests only, asked for %v", hashOf(opts))))
	}
	sig, err := k.sign(k.ctx, digest)
	if err != nil {
		return k.fail(err)
	}
	k.mu.Lock()
	k.signed = true
	k.mu.Unlock()
	return sig, nil
}

func hashOf(opts crypto.SignerOpts) any {
	if opts == nil {
		return errors.New("no hash")
	}
	return opts.HashFunc()
}

func (k *KeySigner) fail(err error) ([]byte, error) {
	k.mu.Lock()
	k.err = err
	k.mu.Unlock()
	return nil, err
}

// Signed reports whether a signature was made.
func (k *KeySigner) Signed() bool { k.mu.Lock(); defer k.mu.Unlock(); return k.signed }

// Err is the error of the last failed Sign, or nil.
func (k *KeySigner) Err() error { k.mu.Lock(); defer k.mu.Unlock(); return k.err }
