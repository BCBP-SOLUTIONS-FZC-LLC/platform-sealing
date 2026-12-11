package unit

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"

	pdfadapter "github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/adapter/pdf"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/augment"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/pades"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/seal"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealtest"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/transit"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/tsa"
)

// fieldLogger records every message and every field, rendered as text.
type fieldLogger struct {
	mu    sync.Mutex
	lines []string
}

func (l *fieldLogger) add(level, m string, f map[string]interface{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf("%s %s %v", level, m, f))
}
func (l *fieldLogger) Debug(m string, f map[string]interface{}) { l.add("debug", m, f) }
func (l *fieldLogger) Info(m string, f map[string]interface{})  { l.add("info", m, f) }
func (l *fieldLogger) Warn(m string, f map[string]interface{})  { l.add("warn", m, f) }
func (l *fieldLogger) Error(m string, f map[string]interface{}) { l.add("error", m, f) }

// forms returns the ways a secret could appear in a log line.
func forms(b []byte) []string {
	if len(b) > 24 {
		b = b[:24] // a prefix is enough to be a leak
	}
	return []string{string(b), hex.EncodeToString(b), base64.StdEncoding.EncodeToString(b), base64.RawURLEncoding.EncodeToString(b), fmt.Sprintf("%v", b)}
}

// LLD §10.3: nothing secret is logged, in any flow, success or failure. Every
// public flow runs here with a logger that records message and fields.
func TestLogs_NoSecrets(t *testing.T) {
	t.Parallel()
	lg := &fieldLogger{}
	ctx := context.Background()
	var secrets [][]byte

	// Record seal, verify, tampered verify, anchor verify.
	k, f := newKeyring(t, 1), newTSAFixture(t)
	sealer, err := seal.NewRecordSealer(k, fixtureStamper{t, f, tokenSpec{}}, seal.WithLogger(lg))
	if err != nil {
		t.Fatal(err)
	}
	s, err := sealer.Record(ctx, tenantA, map[string]any{"deliverable": 7, "state": "approved", "secretfield": "RECORD-CONTENT-XYZ"})
	if err != nil {
		t.Fatal(err)
	}
	secrets = append(secrets, s.Signature, s.Token)
	v, err := seal.NewVerifier(k, f.options(policyNow), seal.WithLogger(lg))
	if err != nil {
		t.Fatal(err)
	}
	_ = v.Verify(ctx, tenantA, s)
	bad := s
	bad.Signature = append([]byte(nil), s.Signature...)
	bad.Signature[0] ^= 1
	_ = v.Verify(ctx, tenantA, bad)
	_ = v.VerifyAnchor(ctx, []byte("0123456789abcdef0123456789abcdef"), seal.Anchor{})

	// PDF: augment, verify, and verify failures.
	b := newBT(t)
	aug, err := augment.New(augment.Config{URL: b.aug.URL}, augment.WithLogger(lg))
	if err != nil {
		t.Fatal(err)
	}
	out, err := aug.Extend(ctx, b.pdf)
	if err != nil {
		t.Fatal(err)
	}
	secrets = append(secrets, b.pdf[len(b.pdf)/2:len(b.pdf)/2+32])
	pv, err := pades.NewVerifier(staticKey{&b.key.PublicKey}, pades.VerifyOptions{
		TSA:           map[seal.TSAProfile]seal.TSATrust{seal.TSAPlatform: {Bundle: b.ca.TSABundle, PolicyOIDs: []string{sealtest.DefaultTSAPolicy}}},
		SigningBundle: b.ca.SigningBundle,
	}, pades.WithLogger(lg))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = pv.VerifyPDF(ctx, tenantA, 3, out)
	_, _ = pv.VerifyPDF(ctx, tenantA, 3, b.pdf)                                // B-T refused
	_, _ = pv.VerifyPDF(ctx, tenantA, 3, []byte("%PDF-1.4 junk"))              // not a signed PDF
	b.aug.SetFaults(sealtest.AugmenterFaults{Refuse: sealtest.RefuseBadInput}) // the refusal body must not be logged
	_, _ = aug.Extend(ctx, b.pdf)

	lg.mu.Lock()
	defer lg.mu.Unlock()
	all := strings.Join(lg.lines, "\n")
	for _, bad := range []string{"RECORD-CONTENT-XYZ", "SECRET"} {
		if strings.Contains(all, bad) {
			t.Errorf("a log line contains %q", bad)
		}
	}
	for _, sec := range secrets {
		for _, form := range forms(sec) {
			if len(form) > 8 && strings.Contains(all, form) {
				t.Errorf("a log line contains secret material (%.12q…)", form)
			}
		}
	}
}

// LLD §10.3: the sealing flows (OpenBao login and retries, the TSA, the PDF
// seal and its refusals) log no token, signature, PDF byte or attribute value.
func TestLogs_NoSecrets_Sealing(t *testing.T) {
	t.Parallel()
	lg := &fieldLogger{}
	ctx := context.Background()
	e := newSealEnv(t, sealEnvOpts{
		keyOpts: []transit.Option{transit.WithLogger(lg)},
		options: []pades.Option{pades.WithLogger(lg)},
	})
	in := approval(t)
	in.Mark = markPNG(t, 40, 20)
	in.Attributes = map[string]string{"role_level": "SECRET-ATTR-VALUE", "who": "SECRET-ATTR-WHO"}
	secrets := [][]byte{[]byte(sealtest.StaticToken), in.Mark, []byte("SECRET-ATTR-VALUE")}

	got, err := e.sealer.SealPDF(ctx, tenantT, in)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := pdfadapter.ReadSignature(got.PDF)
	if err != nil {
		t.Fatal(err)
	}
	cms, err := pdfadapter.VerifyCMS(sig.Contents, sig.Covered)
	if err != nil {
		t.Fatal(err)
	}
	secrets = append(secrets, cms.SignatureValue, cms.Token, got.PDF[len(got.PDF)/2:len(got.PDF)/2+32])

	// Failures with retries: an OpenBao outage, a 403, a TSA outage, an augmenter
	// refusal, an invalid input.
	e.bao.SetFaults(sealtest.TransitFaults{HTTPStatus: http.StatusServiceUnavailable})
	_, _ = e.sealer.SealPDF(ctx, tenantT, in)
	e.bao.SetFaults(sealtest.TransitFaults{Forbidden403Once: true})
	_, _ = e.sealer.SealPDF(ctx, tenantT, in)
	e.bao.SetFaults(sealtest.TransitFaults{})
	e.tsa.SetFaults(sealtest.TSAFaults{HTTPStatus: http.StatusServiceUnavailable})
	_, _ = e.sealer.SealPDF(ctx, tenantT, in)
	e.tsa.SetFaults(sealtest.TSAFaults{})
	e.aug.SetFaults(sealtest.AugmenterFaults{Refuse: sealtest.RefuseBadInput})
	_, _ = e.sealer.SealPDF(ctx, tenantT, in)
	e.aug.SetFaults(sealtest.AugmenterFaults{})
	bad := in
	bad.SignerName = "a\x00b"
	_, _ = e.sealer.SealPDF(ctx, tenantT, bad)

	// The TSA client on its own.
	tc, err := tsa.New(tsaConfig(e.tsa, e.ca), tsa.WithLogger(lg))
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := tc.Stamp(ctx, []byte("SECRET-SIGNATURE-VALUE"))
	if err != nil {
		t.Fatal(err)
	}
	secrets = append(secrets, token, []byte("SECRET-SIGNATURE-VALUE"))

	lg.mu.Lock()
	defer lg.mu.Unlock()
	all := strings.Join(lg.lines, "\n")
	if len(lg.lines) == 0 {
		t.Fatal("nothing was logged: the retries should have been")
	}
	for _, bad := range []string{"SECRET-ATTR", "SECRET-SIGNATURE", sealtest.StaticToken} {
		if strings.Contains(all, bad) {
			t.Errorf("a log line contains %q", bad)
		}
	}
	for _, sec := range secrets {
		for _, form := range forms(sec) {
			if len(form) > 8 && strings.Contains(all, form) {
				t.Errorf("a log line contains secret material (%.12q…)", form)
			}
		}
	}
}
