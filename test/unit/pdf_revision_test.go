package unit

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // the VRI key is SHA-1 (ISO 32000-2 §12.8.4.4)
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/digitorus/pdfsign"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/adapter/pdf"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealtest"
)

// augmented returns the B-T PDF and the augmenter's B-LT output for it.
func augmented(t testing.TB, faults sealtest.AugmenterFaults) (btPDF, out []byte, f *bt) {
	t.Helper()
	f = newBT(t)
	f.aug.SetFaults(faults)
	status, out, _ := extend(t, f.aug.URL, f.pdf)
	if status != 200 {
		t.Fatalf("augmenter: %d %.200s", status, out)
	}
	return f.pdf, out, f
}

func TestPDF_ReadSignature(t *testing.T) {
	t.Parallel()
	f := newBT(t)
	sig, err := pdf.ReadSignature(f.pdf)
	if err != nil {
		t.Fatal(err)
	}
	if sig.SubFilter != "ETSI.CAdES.detached" || sig.Name != "tenant" || sig.Location != "dept" || sig.Reason != "approved" {
		t.Fatalf("%+v", sig)
	}
	if sig.SignedEnd != len(f.pdf) && len(bytes.TrimSpace(f.pdf[sig.SignedEnd:])) != 0 {
		t.Fatalf("signed end %d of %d", sig.SignedEnd, len(f.pdf))
	}
	if len(sig.Contents) < 64 || len(sig.Covered) >= len(f.pdf) {
		t.Fatalf("contents %d covered %d of %d", len(sig.Contents), len(sig.Covered), len(f.pdf))
	}

	t.Run("no signature", func(t *testing.T) {
		if _, err := pdf.ReadSignature(sealtest.NewPDF(t)); !errors.Is(err, pdf.ErrSignatures) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("two signatures", func(t *testing.T) {
		doc, err := pdfsign.Open(bytes.NewReader(f.pdf), int64(len(f.pdf)))
		if err != nil {
			t.Fatal(err)
		}
		ca := sealtest.NewCA(t)
		key, leaf := newKeyLeaf(t, ca)
		doc.Sign(key, leaf.Cert, ca.SealingIntermediate.Cert).Format(pdfsign.PAdES_B)
		var buf bytes.Buffer
		if _, err := doc.Write(&buf); err != nil {
			t.Fatal(err)
		}
		if _, err := pdf.ReadSignature(buf.Bytes()); !errors.Is(err, pdf.ErrSignatures) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("not a PDF", func(t *testing.T) {
		for _, in := range [][]byte{nil, []byte("hello"), f.pdf[:len(f.pdf)/2]} {
			if _, err := pdf.ReadSignature(in); err == nil {
				t.Errorf("%d bytes accepted", len(in))
			}
		}
	})
	t.Run("byte range lies", func(t *testing.T) {
		re := regexp.MustCompile(`/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]`)
		loc := re.FindSubmatchIndex(f.pdf)
		if loc == nil {
			t.Fatal("no ByteRange")
		}
		for name, mut := range map[string]func(b []byte){
			"a moved":     func(b []byte) { b[loc[4]] = '1' + (b[loc[4]]-'0'+1)%9 }, // second number's first digit
			"c moved":     func(b []byte) { b[loc[9]-1] = '0' + (b[loc[9]-1]-'0'+1)%10 },
			"first not 0": func(b []byte) { b[loc[2]] = '1' },
		} {
			cp := append([]byte(nil), f.pdf...)
			mut(cp)
			if _, err := pdf.ReadSignature(cp); err == nil {
				t.Errorf("%s: accepted", name)
			}
		}
	})
}

func TestPDF_CheckRevisions_Good(t *testing.T) {
	t.Parallel()
	in, out, _ := augmented(t, sealtest.AugmenterFaults{})

	// B-T: nothing after the signed revision.
	btSig, _ := pdf.ReadSignature(in)
	if d, err := pdf.CheckRevisions(in, btSig.SignedEnd, 1<<20); err != nil || d != nil {
		t.Fatalf("B-T: %v %v", d, err)
	}

	// B-LT: the signature still covers the same revision.
	sig, err := pdf.ReadSignature(out)
	if err != nil {
		t.Fatal(err)
	}
	if sig.SignedEnd != btSig.SignedEnd || !bytes.Equal(sig.Covered, btSig.Covered) {
		t.Fatal("the update changed what the signature covers")
	}
	d, err := pdf.CheckRevisions(out, sig.SignedEnd, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Certs) != 5 || len(d.OCSPs) != 2 || len(d.CRLs) != 1 {
		t.Fatalf("DSS: %d certs %d OCSPs %d CRLs", len(d.Certs), len(d.OCSPs), len(d.CRLs))
	}
	sum := sha1.Sum(sig.Contents) //nolint:gosec // VRI key
	if d.VRIKey != strings.ToUpper(hex.EncodeToString(sum[:])) {
		t.Fatalf("VRI key %q", d.VRIKey)
	}

	t.Run("without VRI", func(t *testing.T) {
		_, out, _ := augmented(t, sealtest.AugmenterFaults{OmitVRI: true})
		s, _ := pdf.ReadSignature(out)
		d, err := pdf.CheckRevisions(out, s.SignedEnd, 1<<20)
		if err != nil || d.VRIKey != "" {
			t.Fatalf("%v %v", d, err)
		}
	})
	t.Run("without evidence", func(t *testing.T) {
		_, out, _ := augmented(t, sealtest.AugmenterFaults{OmitEvidence: true})
		s, _ := pdf.ReadSignature(out)
		d, err := pdf.CheckRevisions(out, s.SignedEnd, 1<<20)
		if err != nil || len(d.OCSPs) != 0 || len(d.CRLs) != 0 {
			t.Fatalf("%v %v", d, err)
		}
	})
	t.Run("signed end outside the file", func(t *testing.T) {
		for _, end := range []int{0, -1, len(out) + 1, 10} {
			if _, err := pdf.CheckRevisions(out, end, 0); !errors.Is(err, pdf.ErrRevision) {
				t.Errorf("end %d: %v", end, err)
			}
		}
	})
}

// Each deviation of §7.5.2 is refused with ErrRevision.
func TestPDF_CheckRevisions_Refusals(t *testing.T) {
	t.Parallel()
	_, out, _ := augmented(t, sealtest.AugmenterFaults{})
	sig, _ := pdf.ReadSignature(out)
	end := sig.SignedEnd
	update := string(out[end:])

	refused := func(t *testing.T, name string, file []byte, max int) {
		t.Helper()
		if d, err := pdf.CheckRevisions(file, end, max); !errors.Is(err, pdf.ErrRevision) {
			t.Errorf("%s: want ErrRevision, got %v (dss %v)", name, err, d != nil)
		}
	}
	rebuild := func(mut func(u string) string) []byte {
		return append(append([]byte(nil), out[:end]...), mut(update)...)
	}

	t.Run("foreign object", func(t *testing.T) {
		_, o, _ := augmented(t, sealtest.AugmenterFaults{AddForeignObject: true})
		s, _ := pdf.ReadSignature(o)
		if _, err := pdf.CheckRevisions(o, s.SignedEnd, 1<<20); !errors.Is(err, pdf.ErrRevision) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("oversize", func(t *testing.T) {
		_, o, _ := augmented(t, sealtest.AugmenterFaults{PadBytes: 2 << 20})
		s, _ := pdf.ReadSignature(o)
		if _, err := pdf.CheckRevisions(o, s.SignedEnd, 1<<20); !errors.Is(err, pdf.ErrRevision) {
			t.Fatalf("got %v", err)
		}
		if _, err := pdf.CheckRevisions(o, s.SignedEnd, 4<<20); err != nil {
			t.Fatalf("within a larger limit: %v", err)
		}
	})
	t.Run("catalog gains a key", func(t *testing.T) {
		refused(t, "catalog", rebuild(func(u string) string { return strings.Replace(u, "/DSS ", "/OpenAction 1 0 R /DSS ", 1) }), 1<<20)
	})
	t.Run("catalog loses a key", func(t *testing.T) {
		refused(t, "catalog", rebuild(func(u string) string { return strings.Replace(u, "/AcroForm", "/AcroFormX", 1) }), 1<<20)
	})
	t.Run("trailer", func(t *testing.T) {
		prev := regexp.MustCompile(`/Prev (\d+)`).FindStringSubmatch(update)[1]
		for name, mut := range map[string]func(string) string{
			"/Prev wrong":     func(u string) string { return strings.Replace(u, "/Prev "+prev, "/Prev 9", 1) },
			"/Prev missing":   func(u string) string { return strings.Replace(u, "/Prev "+prev, "", 1) },
			"extra key":       func(u string) string { return strings.Replace(u, "/Prev ", "/Encrypt 1 0 R /Prev ", 1) },
			"/Info added":     func(u string) string { return strings.Replace(u, "/Prev ", "/Info 1 0 R /Prev ", 1) },
			"/Size too small": func(u string) string { return regexp.MustCompile(`/Size \d+`).ReplaceAllString(u, "/Size 3") },
			"/Root changed":   func(u string) string { return regexp.MustCompile(`/Root \d+ 0 R`).ReplaceAllString(u, "/Root 2 0 R") },
		} {
			refused(t, name, rebuild(mut), 1<<20)
		}
	})
	t.Run("data after the final EOF", func(t *testing.T) {
		refused(t, "tail", append(append([]byte(nil), out...), []byte("1 0 obj\n<< /Type /Catalog >>\nendobj\n")...), 1<<20)
	})
	t.Run("a second update", func(t *testing.T) {
		// Run the augmenter over its own output: two updates after the
		// signed revision. Only one is allowed.
		_, o1, f := augmented(t, sealtest.AugmenterFaults{})
		status, o2, _ := extend(t, f.aug.URL, o1)
		if status != 200 || len(o2) <= len(o1) || !bytes.HasPrefix(o2, o1) {
			t.Fatalf("setup: augmenter did not append a second update (status %d)", status)
		}
		s, _ := pdf.ReadSignature(o2)
		if _, err := pdf.CheckRevisions(o2, s.SignedEnd, 1<<20); !errors.Is(err, pdf.ErrRevision) {
			t.Fatalf("two updates accepted: %v", err)
		}
	})
	t.Run("stream with a filter", func(t *testing.T) {
		refused(t, "filter", rebuild(func(u string) string { return strings.Replace(u, "<< /Length ", "<< /Filter /FlateDecode /Length ", 1) }), 1<<20)
	})
	t.Run("object overwrites the page", func(t *testing.T) {
		refused(t, "overwrite", rebuild(func(u string) string {
			return strings.Replace(u, "xref\n", "3 0 obj\n<< /Type /Page >>\nendobj\nxref\n", 1)
		}), 1<<20)
	})
	t.Run("truncated and garbled updates", func(t *testing.T) {
		for _, n := range []int{5, len(update) / 4, len(update) / 2, len(update) - 10} {
			refused(t, "truncated", append(append([]byte(nil), out[:end]...), update[:n]...), 1<<20)
		}
		refused(t, "garbage", append(append([]byte(nil), out[:end]...), []byte("\nnot pdf at all")...), 1<<20)
		refused(t, "empty xref", rebuild(func(u string) string {
			before, _, _ := strings.Cut(u, "xref\n")
			return before + "xref\n"
		}), 1<<20)
	})
	t.Run("signed revision not at an EOF marker", func(t *testing.T) {
		if _, err := pdf.CheckRevisions(out, end-20, 0); !errors.Is(err, pdf.ErrRevision) {
			t.Fatalf("got %v", err)
		}
	})
}
