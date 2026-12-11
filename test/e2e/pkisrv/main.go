// Command pkisrv is the test PKI of the end-to-end stack (LLD §14.2): the
// sealtest CA with its OCSP and CRL endpoints, and the issuer of sealing
// certificates. It stands in for Platform's PKI, which is not a service yet. It
// writes the trust files the augmenter reads and the signing key and chain of
// the timestamp authority (the Sigstore server of the stack runs with them),
// then listens. Test use only: it issues certificates to anyone who asks.
package main

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealtest"
)

// tb is the part of testing.TB the sealtest constructors use. The embedded nil
// interface satisfies the unexported methods; anything not listed panics.
type tb struct{ testing.TB }

func (tb) Helper()                      {}
func (tb) Cleanup(func())               {}
func (tb) Fatal(args ...any)            { panic(fmt.Sprint(args...)) }
func (tb) Fatalf(f string, args ...any) { panic(fmt.Sprintf(f, args...)) }
func (tb) Errorf(f string, args ...any) { fmt.Fprintf(os.Stderr, f+"\n", args...) }
func (tb) Logf(f string, args ...any)   { fmt.Fprintf(os.Stderr, f+"\n", args...) }

// sigstorePolicy is the policy OID of Sigstore timestamp-authority v1.2.8.
const sigstorePolicy = "1.3.6.1.4.1.57264.2"

func main() {
	dir, public, listen := os.Getenv("PKI_DIR"), os.Getenv("PKI_PUBLIC_URL"), os.Getenv("PKI_LISTEN")
	if dir == "" || public == "" || listen == "" {
		fmt.Fprintln(os.Stderr, "PKI_DIR, PKI_PUBLIC_URL and PKI_LISTEN are required")
		os.Exit(2)
	}
	t := tb{}
	ca := sealtest.NewCAAt(t, public)
	rev := sealtest.NewRevocation(t, ca)
	tsaLeaf := ca.IssueTSALeaf(t, sealtest.LeafOptions{CommonName: "Test TSA"})

	write := func(name string, certs ...*sealtest.Cert) {
		var b []byte
		for _, c := range certs {
			b = append(b, c.PEM...)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil { //nolint:gosec // test files read by another container
			panic(err)
		}
	}
	write("root.pem", ca.Root)
	write("tsa-intermediate.pem", ca.TSAIntermediate)
	write("sealing-intermediate.pem", ca.SealingIntermediate)
	write("intermediates.pem", ca.TSAIntermediate, ca.SealingIntermediate)
	// The Sigstore timestamp server answers every request with its own policy
	// OID, whatever the request asks for: the stack's TSA_POLICY_OID is that one.
	if err := os.WriteFile(filepath.Join(dir, "policy"), []byte(sigstorePolicy), 0o644); err != nil { //nolint:gosec // test file
		panic(err)
	}
	// The timestamp authority's key and chain (leaf, intermediate, root), read
	// by the Sigstore timestamp server through its file signer.
	write("tsa-chain.pem", tsaLeaf, ca.TSAIntermediate, ca.Root)
	keyDER, err := x509.MarshalPKCS8PrivateKey(tsaLeaf.Key)
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tsa-key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o644); err != nil { //nolint:gosec // throwaway test key read by another container
		panic(err)
	}

	var mu sync.Mutex
	issued := map[string]*sealtest.Cert{}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })
	// POST /issue/sealing with a PEM public key: the sealing certificate chain, leaf first.
	mux.HandleFunc("/issue/sealing", func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
		blk, _ := pem.Decode(raw)
		if blk == nil {
			http.Error(w, "no PEM", http.StatusBadRequest)
			return
		}
		k, err := x509.ParsePKIXPublicKey(blk.Bytes)
		pub, ok := k.(*ecdsa.PublicKey)
		if err != nil || !ok {
			http.Error(w, "not an ECDSA key", http.StatusBadRequest)
			return
		}
		opts := sealtest.LeafOptions{}
		if r.URL.Query().Get("expired") == "1" {
			opts.NotBefore, opts.NotAfter = time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour)
		}
		leaf := ca.IssueSealingLeaf(t, pub, opts)
		mu.Lock()
		issued[hex.EncodeToString(leaf.Cert.SerialNumber.Bytes())] = leaf
		mu.Unlock()
		w.Header().Set("X-Serial", hex.EncodeToString(leaf.Cert.SerialNumber.Bytes()))
		_, _ = w.Write(append(append([]byte(nil), leaf.PEM...), ca.SealingIntermediate.PEM...))
	})
	// POST /revoke?serial=<hex>: the OCSP responder answers "revoked" (keyCompromise, an hour ago).
	mux.HandleFunc("/revoke", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		c := issued[r.URL.Query().Get("serial")]
		mu.Unlock()
		if c == nil {
			http.Error(w, "unknown serial", http.StatusNotFound)
			return
		}
		rev.Revoke(c, time.Now().Add(-time.Hour), 1) // keyCompromise, before any signing time
		_, _ = io.WriteString(w, "revoked")
	})
	mux.Handle("/", ca.Handler())

	fmt.Fprintln(os.Stderr, "pkisrv: listening on", listen)
	srv := &http.Server{Addr: listen, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	if err := srv.ListenAndServe(); err != nil {
		panic(err)
	}
}
