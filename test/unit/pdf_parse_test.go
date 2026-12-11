package unit

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/adapter/pdf"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealtest"
)

// reoffset rebuilds the cross-reference table and startxref of an update after
// its text was edited, so a variant is judged on its content and not on stale
// offsets. prefix is the signed revision.
func reoffset(prefix []byte, update string) []byte {
	xi := strings.LastIndex(update, "\nxref\n") + 1
	body, rest := update[:xi], update[xi:]
	ti := strings.Index(rest, "trailer")
	si := strings.Index(rest, "startxref")
	trailer := rest[ti:si]

	re := regexp.MustCompile(`(?m)^(\d+) 0 obj`)
	var nums []int
	at := map[int]int{}
	for _, m := range re.FindAllStringSubmatchIndex(body, -1) {
		n, _ := strconv.Atoi(body[m[2]:m[3]])
		nums = append(nums, n)
		at[n] = len(prefix) + m[0]
	}
	sort.Ints(nums)
	var tbl strings.Builder
	tbl.WriteString("xref\n")
	for _, n := range nums {
		fmt.Fprintf(&tbl, "%d 1\n%010d 00000 n \n", n, at[n])
	}
	xrefAt := len(prefix) + len(body)
	return []byte(string(prefix) + body + tbl.String() + trailer + fmt.Sprintf("startxref\n%d\n%%%%EOF\n", xrefAt))
}

// The checker reads the update with its own parser. Valid PDF syntax that the
// writers happen not to use must give the same answer; what is not allowed
// must be refused for its content.
func TestPDF_CheckRevisions_SyntaxVariants(t *testing.T) {
	t.Parallel()
	_, out, _ := augmented(t, sealtest.AugmenterFaults{})
	sig, _ := pdf.ReadSignature(out)
	end := sig.SignedEnd
	prefix, update := out[:end], string(out[end:])

	// The unmodified update survives reoffset: the helper itself is sound.
	if _, err := pdf.CheckRevisions(reoffset(prefix, update), end, 0); err != nil {
		t.Fatalf("reoffset broke a good update: %v", err)
	}
	vri := regexp.MustCompile(`(/[0-9A-F]{40} << )`)
	id := "<" + strings.Repeat("AB", 16) + ">"
	trailerOpen := regexp.MustCompile(`(trailer\s*<<)`)

	accepted := map[string]string{
		"comment between objects":           strings.Replace(update, "\nendobj\n", "\nendobj\n% a comment\n", 1),
		"name written with a #xx escape":    strings.Replace(update, "/DSS ", "/D#53S ", 1),
		"CRLF and tabs inside a dictionary": strings.Replace(update, " /Certs ", "\r\n\t/Certs ", 1),
		"VRI /TU as a literal string":       vri.ReplaceAllString(update, `${1}/TU (D:2026\)\(1) `),
		"VRI /TU as a hex string":           vri.ReplaceAllString(update, "${1}/TU <4142> "),
		"a new /ID of two equal strings":    trailerOpen.ReplaceAllString(update, "${1} /ID ["+id+" "+id+"] "),
		"DSS /Type /DSS":                    regexp.MustCompile(`(\d+ 0 obj\n<< )(/VRI )`).ReplaceAllString(update, "${1}/Type /DSS ${2}"),
	}
	for name, u := range accepted {
		if _, err := pdf.CheckRevisions(reoffset(prefix, u), end, 0); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}

	refused := map[string]string{
		"VRI entry key /TS":             vri.ReplaceAllString(update, "${1}/TS (x) "),
		"VRI /TU as a name":             vri.ReplaceAllString(update, "${1}/TU /x /TUU 1 "),
		"VRI with a second entry":       vri.ReplaceAllString(update, "${1}/Cert [] >> /0000000000000000000000000000000000000000 << "),
		"VRI key not 40 hex digits":     regexp.MustCompile(`/[0-9A-F]{40} <<`).ReplaceAllString(update, "/abcd <<"),
		"DSS /Type other":               regexp.MustCompile(`(\d+ 0 obj\n<< )(/VRI )`).ReplaceAllString(update, "${1}/Type /Page ${2}"),
		"DSS with another key":          regexp.MustCompile(`(\d+ 0 obj\n<< )(/VRI )`).ReplaceAllString(update, "${1}/Extra 1 ${2}"),
		"DSS lists a missing object":    strings.Replace(update, "/Certs [", "/Certs [99 0 R ", 1),
		"DSS lists a non-reference":     strings.Replace(update, "/Certs [", "/Certs [1 ", 1),
		"duplicate dictionary key":      strings.Replace(update, "/DSS ", "/Extra 1 /Extra 2 /DSS ", 1),
		"unterminated dictionary":       strings.Replace(update, " /Certs ", " /Certs [ ", 1),
		"unterminated string":           vri.ReplaceAllString(update, "${1}/TU (abc "),
		"stream longer than its length": strings.Replace(update, "/Length ", "/Length 1", 1),
		"stream /Length indirect":       strings.Replace(update, "/Length ", "/Length 9 0 R /X ", 1),
		"trailer /ID unequal":           trailerOpen.ReplaceAllString(update, "${1} /ID ["+id+" <"+strings.Repeat("CD", 16)+">] "),
		"trailer /ID too short":         trailerOpen.ReplaceAllString(update, "${1} /ID [<AB> <AB>] "),
		"trailer /ID not an array":      trailerOpen.ReplaceAllString(update, "${1} /ID 7 "),
		"object with generation 1":      strings.Replace(update, " 0 obj", " 1 obj", 1),
		"real number where an int goes": regexp.MustCompile(`/Size (\d+)`).ReplaceAllString(update, "/Size ${1}.5"),
		"deeply nested array":           strings.Replace(update, "/Certs [", "/Certs "+strings.Repeat("[", 50)+" ", 1),
	}
	for name, u := range refused {
		if _, err := pdf.CheckRevisions(reoffset(prefix, u), end, 0); !errors.Is(err, pdf.ErrRevision) {
			t.Errorf("%s: want ErrRevision, got %v", name, err)
		}
	}
}

// FuzzOpenPDF: no input may panic or hang ReadSignature or CheckRevisions
// (LLD §13.2). Seeds are real: unsigned, B-T and B-LT.
func FuzzOpenPDF(f *testing.F) {
	fx := newBT(f)
	f.Add(sealtest.NewPDF(f))
	f.Add(fx.pdf)
	status, lt, _ := extend(f, fx.aug.URL, fx.pdf)
	if status != 200 || !bytes.HasPrefix(lt, fx.pdf) {
		f.Fatalf("seed: augmenter status %d", status)
	}
	f.Add(lt)
	f.Fuzz(func(_ *testing.T, data []byte) {
		sig, err := pdf.ReadSignature(data)
		if err != nil {
			return
		}
		_, _ = pdf.CheckRevisions(data, sig.SignedEnd, 1<<20)
	})
}
