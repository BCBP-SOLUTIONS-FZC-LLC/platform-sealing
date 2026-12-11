package transit

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strconv"

	"github.com/google/uuid"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/seal"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
)

// maxArchiveFile bounds one archived key file.
const maxArchiveFile = 64 << 10

type archiveSource struct{ fsys fs.FS }

// NewArchiveKeySource returns a seal.PublicKeySource that reads archived public
// keys, so verification needs no network (LLD §5.3, SL-OQ-16). A key is the file
// <tenant_id>/<version>.pem under fsys, holding a PEM public key or a PEM
// certificate whose key is ECDSA P-256. The tenant id is the lower-case
// canonical UUID. A missing or unusable file is an error, which the verifiers
// report as key_unavailable. It never writes and never reads outside fsys.
func NewArchiveKeySource(fsys fs.FS) (seal.PublicKeySource, error) {
	if fsys == nil {
		return nil, sealerr.New(sealerr.ErrConfig, "", errors.New("transit: archive file system is nil"))
	}
	return archiveSource{fsys: fsys}, nil
}

// PublicKey implements seal.PublicKeySource.
func (a archiveSource) PublicKey(_ context.Context, tenant uuid.UUID, keyVersion int) (crypto.PublicKey, error) {
	if keyVersion < 1 {
		return nil, fmt.Errorf("transit: archive: key version %d", keyVersion)
	}
	name := tenant.String() + "/" + strconv.Itoa(keyVersion) + ".pem"
	f, err := a.fsys.Open(name)
	if err != nil {
		return nil, fmt.Errorf("transit: archive: no key for version %d of the tenant: %w", keyVersion, err)
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxArchiveFile+1))
	if err != nil || len(raw) > maxArchiveFile {
		return nil, fmt.Errorf("transit: archive: key file for version %d cannot be read", keyVersion)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("transit: archive: key file for version %d holds no PEM block", keyVersion)
	}
	var pub any
	switch block.Type {
	case "PUBLIC KEY":
		pub, err = x509.ParsePKIXPublicKey(block.Bytes)
	case "CERTIFICATE":
		var c *x509.Certificate
		if c, err = x509.ParseCertificate(block.Bytes); err == nil {
			pub = c.PublicKey
		}
	default:
		err = fmt.Errorf("PEM type %q", block.Type)
	}
	if err != nil {
		return nil, fmt.Errorf("transit: archive: key file for version %d is not a public key or certificate: %w", keyVersion, err)
	}
	k, ok := pub.(*ecdsa.PublicKey)
	if !ok || k.Curve != elliptic.P256() {
		return nil, fmt.Errorf("transit: archive: key for version %d is not ECDSA P-256", keyVersion)
	}
	return k, nil
}
