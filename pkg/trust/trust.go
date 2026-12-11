package trust

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
)

// Bundle holds the two pools of a trust bundle (LLD §4.4, §5.7). They are kept
// apart on purpose: an intermediate placed in Roots would become a trust
// anchor of its own, so a chain ending at an intermediate alone must fail.
type Bundle struct {
	// Roots are the trust anchors.
	Roots *x509.CertPool
	// Intermediates are chain elements only, never anchors.
	Intermediates *x509.CertPool
}

// LoadBundle reads a bundle from PEM files. intermediatesPath may be "" (no
// intermediates). Every failure is a startup error matching sealerr.ErrConfig
// (SL-INV-3): an unreadable, empty or certificate-less roots file; a PEM block
// that is not a certificate (a private key in a bundle file is refused); a
// non-CA certificate in either file; a certificate in the roots file that is
// not self-signed (an intermediate misplaced as an anchor); a self-signed
// certificate in the intermediates file (a root misplaced as an element).
func LoadBundle(rootsPath, intermediatesPath string) (*Bundle, error) {
	if rootsPath == "" {
		return nil, configErr("roots path is empty", nil)
	}
	rootsPEM, err := os.ReadFile(rootsPath) // #nosec G304 -- operator-supplied configuration path
	if err != nil {
		return nil, configErr("read roots file", err)
	}
	var interPEM []byte
	if intermediatesPath != "" {
		interPEM, err = os.ReadFile(intermediatesPath) // #nosec G304 -- operator-supplied configuration path
		if err != nil {
			return nil, configErr("read intermediates file", err)
		}
	}
	return ParseBundle(rootsPEM, interPEM)
}

// ParseBundle builds a bundle from PEM bytes with the same refusals as
// LoadBundle. intermediatesPEM may be empty.
func ParseBundle(rootsPEM, intermediatesPEM []byte) (*Bundle, error) {
	roots, err := parseCerts(rootsPEM)
	if err != nil {
		return nil, configErr("roots", err)
	}
	if len(roots) == 0 {
		return nil, configErr("roots contain no certificate", nil)
	}
	inters, err := parseCerts(intermediatesPEM)
	if err != nil {
		return nil, configErr("intermediates", err)
	}

	b := &Bundle{Roots: x509.NewCertPool(), Intermediates: x509.NewCertPool()}
	for _, c := range roots {
		if !selfSigned(c) {
			return nil, configErr(fmt.Sprintf("roots: %q is not self-signed (an intermediate cannot be a trust anchor)", c.Subject.CommonName), nil)
		}
		b.Roots.AddCert(c)
	}
	for _, c := range inters {
		if selfSigned(c) {
			return nil, configErr(fmt.Sprintf("intermediates: %q is self-signed (a root cannot be a chain element)", c.Subject.CommonName), nil)
		}
		b.Intermediates.AddCert(c)
	}
	return b, nil
}

// parseCerts decodes every PEM block, refusing anything that is not a CA
// certificate and any non-PEM content. An empty input yields no certificates.
func parseCerts(data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := data
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			// Never accept key material or anything else in a trust file.
			return nil, fmt.Errorf("PEM block of type %q, want CERTIFICATE", blk.Type)
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse certificate: %w", err)
		}
		if !c.IsCA || !c.BasicConstraintsValid {
			return nil, fmt.Errorf("%q is not a CA certificate", c.Subject.CommonName)
		}
		certs = append(certs, c)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("data that is not a PEM certificate block")
	}
	return certs, nil
}

// selfSigned reports whether c is signed by its own key: issuer equals subject
// and the signature verifies against c's public key.
func selfSigned(c *x509.Certificate) bool {
	if !bytes.Equal(c.RawIssuer, c.RawSubject) {
		return false
	}
	return c.CheckSignatureFrom(c) == nil
}

func configErr(what string, cause error) error {
	return sealerr.New(sealerr.ErrConfig, "", fmt.Errorf("trust bundle: %s%s", what, causeText(cause)))
}

func causeText(cause error) string {
	if cause == nil {
		return ""
	}
	return ": " + cause.Error()
}
