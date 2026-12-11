// Command mkbt makes a PAdES-B-T PDF signed under a running test PKI (pkisrv),
// and, when an augmenter URL is given, has the real augmenter extend it to
// PAdES-B-LT. It exists so the platform-pades-augmenter repository can run a
// real extension through its own compose stack: a B-T PDF is only valid under
// the PKI that signed it, and pkisrv makes a new PKI each time it starts.
//
// It runs the library's own SealPDF: a throwaway ECDSA P-256 key stands in for
// the OpenBao-held key, the sealing certificate comes from pkisrv's
// /issue/sealing, and the timestamp is made in this process with the TSA key
// pkisrv wrote (tsa-key.pem, tsa-chain.pem). Test use only.
//
//	mkbt -pki-dir ./.run/pki -pki-url http://localhost:38081 \
//	     -augmenter http://localhost:38080 -out ./.run/out
//
// writes bt.pdf (the B-T PDF the augmenter takes) and, with -augmenter, lt.pdf.
package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/augment"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/pades"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealtest"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/trust"
)

// tb is the part of testing.TB sealtest.NewPDF uses.
type tb struct{ testing.TB }

func (tb) Helper()                      {}
func (tb) Cleanup(func())               {}
func (tb) Fatal(args ...any)            { panic(fmt.Sprint(args...)) }
func (tb) Fatalf(f string, args ...any) { panic(fmt.Sprintf(f, args...)) }

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "mkbt:", err)
		os.Exit(1)
	}
}

func run() error {
	pkiDir := flag.String("pki-dir", "", "directory pkisrv writes its files to (root.pem, sealing-intermediate.pem, tsa-chain.pem, tsa-key.pem)")
	pkiURL := flag.String("pki-url", "", "pkisrv's issue endpoint as seen from here, e.g. http://localhost:38081")
	augURL := flag.String("augmenter", "", "base URL of the augmenter, e.g. http://localhost:38080; empty makes only bt.pdf")
	in := flag.String("in", "", "PDF to seal (default: a one-page test PDF)")
	out := flag.String("out", ".", "directory for bt.pdf and lt.pdf")
	flag.Parse()
	if *pkiDir == "" || *pkiURL == "" {
		return errors.New("-pki-dir and -pki-url are required")
	}

	// The timestamp authority: pkisrv's TSA key and chain behind a local listener.
	chain, err := readCerts(filepath.Join(*pkiDir, "tsa-chain.pem"))
	if err != nil {
		return fmt.Errorf("tsa-chain.pem: %w", err)
	}
	if len(chain) < 2 {
		return fmt.Errorf("tsa-chain.pem: %d certificates, want leaf and intermediate", len(chain))
	}
	tsaKey, err := readKey(filepath.Join(*pkiDir, "tsa-key.pem"))
	if err != nil {
		return err
	}
	oid, err := os.ReadFile(filepath.Join(*pkiDir, "policy")) //nolint:gosec // operator-supplied directory
	if err != nil {
		return err
	}
	tsaSrv := &sealtest.TSA{
		Policy: string(oid),
		CA:     &sealtest.CA{TSAIntermediate: &sealtest.Cert{Cert: chain[1]}},
		Leaf:   &sealtest.Cert{Cert: chain[0], Key: tsaKey},
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: tsaSrv.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()
	tsaURL := "http://" + ln.Addr().String()

	// The sealing key and its certificate chain from the PKI.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	sealChain, err := issue(*pkiURL, &key.PublicKey)
	if err != nil {
		return err
	}
	signing, err := trust.LoadBundle(filepath.Join(*pkiDir, "root.pem"), filepath.Join(*pkiDir, "sealing-intermediate.pem"))
	if err != nil {
		return err
	}
	tsaBundle, err := trust.LoadBundle(filepath.Join(*pkiDir, "root.pem"), filepath.Join(*pkiDir, "tsa-intermediate.pem"))
	if err != nil {
		return err
	}

	// An augmenter that keeps the B-T PDF, then delegates to the real one if any.
	cap := &capture{}
	if *augURL != "" {
		if cap.inner, err = augment.New(augment.Config{URL: *augURL + "/v1/extend", Timeout: 20 * time.Second}); err != nil {
			return err
		}
	}
	keys := &keyStore{key: key, chain: sealChain}
	sealer, err := pades.New(keys, keys, cap, pades.Config{
		TSAURL: tsaURL, TSAPolicyOID: string(oid), TSABundle: tsaBundle, SigningBundle: signing,
	})
	if err != nil {
		return err
	}

	var doc []byte
	if *in != "" {
		doc, err = os.ReadFile(*in)
	} else {
		doc = sealtest.NewPDF(tb{})
	}
	if err != nil {
		return err
	}
	res, sealErr := sealer.SealPDF(context.Background(), uuid.New(), pades.PDFSeal{
		PDF: doc, SignerName: "approver-uuid", Location: "department-uuid", Attributes: map[string]string{"role_level": "2"},
	})
	if cap.bt == nil {
		return fmt.Errorf("no B-T PDF was produced: %w", sealErr)
	}
	if err := os.MkdirAll(*out, 0o750); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*out, "bt.pdf"), cap.bt, 0o600); err != nil {
		return err
	}
	fmt.Printf("wrote %s (%d bytes, PAdES-B-T)\n", filepath.Join(*out, "bt.pdf"), len(cap.bt))
	if *augURL == "" {
		return nil
	}
	if sealErr != nil {
		return fmt.Errorf("the augmenter did not give a PDF SealPDF accepts: %w", sealErr)
	}
	if err := os.WriteFile(filepath.Join(*out, "lt.pdf"), res.PDF, 0o600); err != nil {
		return err
	}
	fmt.Printf("wrote %s (%d bytes, %s, accepted by SealPDF's re-verification)\n", filepath.Join(*out, "lt.pdf"), len(res.PDF), res.Level)
	return nil
}

// capture keeps the B-T PDF it is given, then delegates when there is a real augmenter.
type capture struct {
	inner pades.Augmenter
	bt    []byte
}

func (c *capture) Extend(ctx context.Context, pdf []byte) ([]byte, error) {
	c.bt = append([]byte(nil), pdf...)
	if c.inner == nil {
		return nil, errors.New("no augmenter configured")
	}
	return c.inner.Extend(ctx, pdf)
}

// keyStore is a seal.Signer and seal.ChainSource over one in-process key.
type keyStore struct {
	key   *ecdsa.PrivateKey
	chain []*x509.Certificate
}

func (k *keyStore) PublicKey(context.Context, uuid.UUID, int) (crypto.PublicKey, error) {
	return &k.key.PublicKey, nil
}

func (k *keyStore) Sign(_ context.Context, _ uuid.UUID, _ int, digest []byte) ([]byte, int, error) {
	sig, err := ecdsa.SignASN1(rand.Reader, k.key, digest)
	return sig, 1, err
}

func (k *keyStore) LatestVersion(context.Context, uuid.UUID) (int, error) { return 1, nil }

func (k *keyStore) Chain(context.Context, uuid.UUID, int) ([]*x509.Certificate, error) {
	return k.chain, nil
}

func (k *keyStore) SealableVersion(context.Context, uuid.UUID) (int, error) { return 1, nil }

func issue(base string, pub *ecdsa.PublicKey) ([]*x509.Certificate, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	body := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/issue/sealing", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("issue: %d %s", resp.StatusCode, raw)
	}
	return parseCerts(raw)
}

func readCerts(path string) ([]*x509.Certificate, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // operator-supplied directory
	if err != nil {
		return nil, err
	}
	return parseCerts(raw)
}

func parseCerts(raw []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for {
		var blk *pem.Block
		blk, raw = pem.Decode(raw)
		if blk == nil {
			return out, nil
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
}

func readKey(path string) (*ecdsa.PrivateKey, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // operator-supplied directory
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return nil, fmt.Errorf("%s: no PEM", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s: not an ECDSA key", path)
	}
	return ec, nil
}
