package unit

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/trust"
)

func TestTrust_LoadBundle(t *testing.T) {
	t.Parallel()
	root := newTestCert(t, "Root", nil, true)
	inter := newTestCert(t, "Intermediate", root, true)
	leaf := newTestCert(t, "Leaf", inter, false)

	rootsFile := writeFile(t, "roots.pem", root.pem)
	interFile := writeFile(t, "inter.pem", inter.pem)

	b, err := trust.LoadBundle(rootsFile, interFile)
	if err != nil {
		t.Fatalf("LoadBundle: %v", err)
	}
	if _, err := leaf.cert.Verify(x509.VerifyOptions{Roots: b.Roots, Intermediates: b.Intermediates}); err != nil {
		t.Fatalf("leaf does not verify through the bundle: %v", err)
	}

	// Intermediates are optional.
	if _, err := trust.LoadBundle(rootsFile, ""); err != nil {
		t.Fatalf("no intermediates file: %v", err)
	}
	// Duplicates and several certificates per file are fine.
	two := writeFile(t, "two.pem", root.pem, root.pem)
	if _, err := trust.LoadBundle(two, ""); err != nil {
		t.Fatalf("duplicate roots: %v", err)
	}
}

// TestStartup_EmptyBundleRefused pins SL-INV-3 for the trust bundle: every
// misconfiguration is a startup error matching ErrConfig.
func TestStartup_EmptyBundleRefused(t *testing.T) {
	t.Parallel()
	root := newTestCert(t, "Root", nil, true)
	inter := newTestCert(t, "Intermediate", root, true)
	leaf := newTestCert(t, "Leaf", inter, false)
	impostor := newImpostor(t, root)

	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte("secret")})
	badCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not a certificate")})

	tests := []struct {
		name         string
		roots, inter []byte
	}{
		{"empty roots", nil, nil},
		{"whitespace-only roots", []byte("\n  \n"), nil},
		{"garbage roots", []byte("hello"), nil},
		{"unparsable certificate in roots", badCert, nil},
		{"private key in roots file", append(append([]byte{}, root.pem...), keyPEM...), nil},
		{"private key in intermediates file", root.pem, keyPEM},
		{"trailing garbage after a certificate", append(append([]byte{}, root.pem...), []byte("junk")...), nil},
		{"intermediate in roots file", inter.pem, nil},
		{"intermediate among roots", append(append([]byte{}, root.pem...), inter.pem...), nil},
		{"issuer==subject but not self-signed in roots", impostor.pem, nil},
		{"self-signed root in intermediates file", root.pem, root.pem},
		{"non-CA leaf in roots file", leaf.pem, nil},
		{"non-CA leaf in intermediates file", root.pem, leaf.pem},
		{"garbage intermediates", root.pem, []byte("hello")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			b, err := trust.ParseBundle(tc.roots, tc.inter)
			if err == nil {
				t.Fatalf("accepted: %+v", b)
			}
			if !errors.Is(err, sealerr.ErrConfig) {
				t.Fatalf("not ErrConfig: %v", err)
			}
			if b != nil {
				t.Fatal("returned a bundle with an error")
			}
			// The same inputs through LoadBundle behave the same.
			var ip string
			if tc.inter != nil {
				ip = writeFile(t, "i.pem", tc.inter)
			}
			if _, err := trust.LoadBundle(writeFile(t, "r.pem", tc.roots), ip); !errors.Is(err, sealerr.ErrConfig) {
				t.Fatalf("LoadBundle: want ErrConfig, got %v", err)
			}
		})
	}

	t.Run("file errors", func(t *testing.T) {
		t.Parallel()
		missing := filepath.Join(t.TempDir(), "missing.pem")
		rootsFile := writeFile(t, "roots.pem", root.pem)
		for name, args := range map[string][2]string{
			"empty roots path":       {"", ""},
			"missing roots file":     {missing, ""},
			"missing inter file":     {rootsFile, missing},
			"roots path is a folder": {os.TempDir(), ""},
		} {
			if _, err := trust.LoadBundle(args[0], args[1]); !errors.Is(err, sealerr.ErrConfig) {
				t.Errorf("%s: want ErrConfig, got %v", name, err)
			}
		}
	})
}

// TestTrust_IntermediateIsNotAnchor pins LLD §4.4: a chain that ends at an
// intermediate alone fails, because the intermediates pool never anchors.
func TestTrust_IntermediateIsNotAnchor(t *testing.T) {
	t.Parallel()
	root := newTestCert(t, "Root", nil, true)
	inter := newTestCert(t, "Intermediate", root, true)
	leaf := newTestCert(t, "Leaf", inter, false)
	otherRoot := newTestCert(t, "Other Root", nil, true)

	// A bundle whose only root is unrelated, with the real intermediate in the
	// intermediates pool: the chain reaches the intermediate and must stop.
	b, err := trust.ParseBundle(otherRoot.pem, inter.pem)
	if err != nil {
		t.Fatal(err)
	}
	_, err = leaf.cert.Verify(x509.VerifyOptions{Roots: b.Roots, Intermediates: b.Intermediates})
	var ua x509.UnknownAuthorityError
	if !errors.As(err, &ua) {
		t.Fatalf("want UnknownAuthorityError, got %v", err)
	}

	// The same chain verifies once the true root is the anchor.
	good, err := trust.ParseBundle(root.pem, inter.pem)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := leaf.cert.Verify(x509.VerifyOptions{Roots: good.Roots, Intermediates: good.Intermediates}); err != nil {
		t.Fatalf("true chain failed: %v", err)
	}
}
