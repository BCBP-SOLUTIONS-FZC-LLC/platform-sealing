package unit

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/augment"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/pades"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/seal"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealtest"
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
