// SL-R-1 spike generator: throwaway test CA with OCSP/CRL/TSA endpoints and a
// pdfsign-made B-T PDF. Not part of the library.
package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/digitorus/pdfsign"
	"github.com/digitorus/pdfsign/sign"
	"github.com/digitorus/timestamp"
	"golang.org/x/crypto/ocsp"
)

var eku, _ = asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 8}})

const port = "18090"
const pkiHost = "host.docker.internal:" + port // what the Java container dials

type ca struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

var serial int64 = 100

func mk(subject string, parent *ca, tmpl *x509.Certificate) *ca {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial++
	tmpl.SerialNumber = big.NewInt(serial)
	tmpl.Subject = pkix.Name{CommonName: subject, Organization: []string{"SL-R-1 spike"}}
	tmpl.NotBefore = time.Now().Add(-time.Hour)
	tmpl.NotAfter = time.Now().Add(365 * 24 * time.Hour)
	p, pk := tmpl, key
	if parent != nil {
		p, pk = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p, &key.PublicKey, pk)
	check(err)
	c, err := x509.ParseCertificate(der)
	check(err)
	return &ca{c, key}
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func writePEM(path string, certs ...*x509.Certificate) {
	var b []byte
	for _, c := range certs {
		b = append(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	check(os.WriteFile(path, b, 0o644))
}

func main() {
	out := os.Args[1]
	check(os.MkdirAll(out, 0o755))
	cdp := []string{"http://" + pkiHost + "/crl/root.crl"}

	root := mk("SL-R-1 Root CA", nil, &x509.Certificate{IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign})
	sealInt := mk("SL-R-1 Sealing Intermediate", root, &x509.Certificate{IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, CRLDistributionPoints: cdp})
	tsaInt := mk("SL-R-1 TSA Intermediate", root, &x509.Certificate{IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, CRLDistributionPoints: cdp})
	sealLeaf := mk("tenant sealing key v1", sealInt, &x509.Certificate{KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment, OCSPServer: []string{"http://" + pkiHost + "/ocsp/sealing"}, IssuingCertificateURL: []string{"http://" + pkiHost + "/ca/sealing.crt"}})
	tsaLeaf := mk("SL-R-1 TSA", tsaInt, &x509.Certificate{KeyUsage: x509.KeyUsageDigitalSignature, ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Critical: true, Value: eku}}, OCSPServer: []string{"http://" + pkiHost + "/ocsp/tsa"}, IssuingCertificateURL: []string{"http://" + pkiHost + "/ca/tsa.crt"}})
	// the TSA EKU must be critical (RFC 3161 §2.3)
	for i, e := range tsaLeaf.cert.Extensions {
		_ = i
		_ = e
	}
	writePEM(filepath.Join(out, "root.pem"), root.cert)
	writePEM(filepath.Join(out, "sealing-intermediate.pem"), sealInt.cert)
	writePEM(filepath.Join(out, "tsa-intermediate.pem"), tsaInt.cert)
	writePEM(filepath.Join(out, "sealing-leaf.pem"), sealLeaf.cert)
	writePEM(filepath.Join(out, "tsa-leaf.pem"), tsaLeaf.cert)

	mux := http.NewServeMux()
	ocspFor := func(issuer *ca) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			var der []byte
			if r.Method == http.MethodPost {
				der, _ = io.ReadAll(r.Body)
			} else {
				p := r.URL.Path[len("/ocsp/x/"):]
				_ = p
				// GET: last path element is base64(request)
				for i := len(r.URL.Path) - 1; i >= 0; i-- {
					if r.URL.Path[i] == '/' {
						s := r.URL.Path[i+1:]
						der, _ = base64.StdEncoding.DecodeString(s)
						break
					}
				}
			}
			req, err := ocsp.ParseRequest(der)
			if err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			now := time.Now()
			resp, err := ocsp.CreateResponse(issuer.cert, issuer.cert, ocsp.Response{
				Status: ocsp.Good, SerialNumber: req.SerialNumber, ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(24 * time.Hour), ProducedAt: now,
			}, issuer.key)
			if err != nil {
				http.Error(w, err.Error(), 500)
				return
			}
			w.Header().Set("Content-Type", "application/ocsp-response")
			_, _ = w.Write(resp)
		}
	}
	mux.HandleFunc("/ocsp/sealing", ocspFor(sealInt))
	mux.HandleFunc("/ocsp/sealing/", ocspFor(sealInt))
	mux.HandleFunc("/ocsp/tsa", ocspFor(tsaInt))
	mux.HandleFunc("/ocsp/tsa/", ocspFor(tsaInt))
	mux.HandleFunc("/crl/root.crl", func(w http.ResponseWriter, r *http.Request) {
		now := time.Now()
		der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(7 * 24 * time.Hour)}, root.cert, root.key)
		check(err)
		w.Header().Set("Content-Type", "application/pkix-crl")
		_, _ = w.Write(der)
	})
	mux.HandleFunc("/ca/sealing.crt", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(sealInt.cert.Raw) })
	mux.HandleFunc("/ca/tsa.crt", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(tsaInt.cert.Raw) })
	mux.HandleFunc("/tsa", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		req, err := timestamp.ParseRequest(body)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		ts := timestamp.Timestamp{
			HashAlgorithm: req.HashAlgorithm, HashedMessage: req.HashedMessage, Nonce: req.Nonce,
			Time: time.Now().UTC(), Policy: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1},
			AddTSACertificate: req.Certificates, Certificates: []*x509.Certificate{tsaInt.cert},
		}
		resp, err := ts.CreateResponse(tsaLeaf.cert, tsaLeaf.key)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "application/timestamp-reply")
		_, _ = w.Write(resp)
	})
	go func() { check(http.ListenAndServe(":"+port, mux)) }()
	time.Sleep(300 * time.Millisecond)

	if len(os.Args) > 3 && os.Args[3] == "fluent" {
		// The API the library wraps (LLD rev 1.10, delta #25): PAdES-B-T, nonce checked.
		in, err := os.Open(os.Args[2])
		check(err)
		st, err := in.Stat()
		check(err)
		doc, err := pdfsign.Open(in, st.Size())
		check(err)
		doc.Sign(sealLeaf.key, sealLeaf.cert, sealInt.cert).Format(pdfsign.PAdES_B_T).
			SignerName("tenant-opaque-id").Location("dept-opaque-id").Reason("approved").Contact(`{"role":"2"}`).
			Timestamp("http://localhost:" + port + "/tsa")
		var buf bytes.Buffer
		_, err = doc.Write(&buf)
		check(err)
		check(os.WriteFile(filepath.Join(out, "bt.pdf"), buf.Bytes(), 0o644))
		fmt.Println("READY")
		select {}
	}
	// B-T PDF through pdfsign (ETSI CAdES detached + TSA url).
	err := sign.SignFile(os.Args[2], filepath.Join(out, "bt.pdf"), sign.SignData{
		Signature: sign.SignDataSignature{CertType: sign.ApprovalSignature, DocMDPPerm: sign.AllowFillingExistingFormFieldsAndSignaturesPerms,
			Info: sign.SignDataSignatureInfo{Name: "tenant-opaque-id", Location: "dept-opaque-id", Reason: "approved", ContactInfo: `{"role":"2"}`, Date: time.Now().UTC()}},
		Signer: crypto.Signer(sealLeaf.key), DigestAlgorithm: crypto.SHA256, Certificate: sealLeaf.cert,
		CertificateChains: [][]*x509.Certificate{{sealLeaf.cert, sealInt.cert}},
		TSA:               sign.TSA{URL: "http://localhost:" + port + "/tsa"},
		SubFilter:         sign.SubFilterETSICAdESDetached,
	})
	check(err)
	fmt.Println("READY")
	select {}
}
