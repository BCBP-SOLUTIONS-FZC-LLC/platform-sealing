package unit

import (
	"bytes"
	"compress/zlib"
	"errors"
	"fmt"
	"os"
	"testing"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/adapter/pdf"
)

// upd describes a hand-built DSS update appended to the unsigned object-stream
// sample (LLD §7.5.4 rule 2, delta #28). Its catalog, object 11, sits inside
// an object stream of the base, so the checker has to resolve it there.
type upd struct {
	classic    bool   // a classic table on an xref-stream base
	extraCat   string // added to the rewritten catalog
	id         string // the update's /ID; default keeps the first element, new second
	compressed bool   // list an object as type 2
	noSelf     bool   // the xref stream does not list itself
	badZlib    bool
	noInfo     bool
	extraObj   string // an extra object written to the update, and its number
	extraNum   int
	pagesRef   string // replaces "13 0 R" in the catalog's /Pages
}

const (
	sampleID1  = "18277bbb565652893a6a262568acc735"
	sampleID2  = "ae41ea04d60ff23635a8efc16b157997"
	freshID2   = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	basePrev   = 5908 // startxref of tender-sample-objstm.pdf
	baseSize   = 20
	baseCertDG = "certificate-der-bytes"
)

func (u upd) build(t *testing.T, base []byte) (all []byte, signedEnd int) {
	t.Helper()
	var b bytes.Buffer
	b.Write(base)
	off := map[int]int{}
	obj := func(n int, body string) {
		off[n] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", n, body)
	}
	pages := "13 0 R"
	if u.pagesRef != "" {
		pages = u.pagesRef
	}
	obj(11, "<< /PageMode /UseNone /Pages "+pages+" /Type /Catalog /DSS 20 0 R"+u.extraCat+" >>")
	if u.extraObj != "" {
		off[u.extraNum] = b.Len()
		b.WriteString(u.extraObj)
	}
	obj(20, "<< /Type /DSS /Certs [21 0 R] >>")
	obj(21, fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(baseCertDG), baseCertDG))
	id := u.id
	if id == "" {
		id = "/ID [<" + sampleID1 + "> <" + freshID2 + ">]"
	}
	info := " /Info 12 0 R"
	if u.noInfo {
		info = ""
	}
	if u.classic {
		xr := b.Len()
		fmt.Fprintf(&b, "xref\n11 1\n%010d 00000 n \n20 2\n%010d 00000 n \n%010d 00000 n \n", off[11], off[20], off[21])
		fmt.Fprintf(&b, "trailer\n<< /Size 22 /Root 11 0 R%s /Prev %d %s >>\nstartxref\n%d\n%%%%EOF\n", info, basePrev, id, xr)
		return b.Bytes(), len(base)
	}
	xr := b.Len()
	nums := []int{11, 20, 21, 22}
	if u.noSelf {
		nums = nums[:3]
	}
	index := "11 1 20 3"
	if u.noSelf {
		index = "11 1 20 2"
	}
	if u.extraObj != "" {
		nums = append([]int{u.extraNum}, nums...)
		index = fmt.Sprintf("%d 1 ", u.extraNum) + index
	}
	off[22] = xr
	var rows []byte
	row := func(typ byte, a int) { rows = append(rows, typ, byte(a>>24), byte(a>>16), byte(a>>8), byte(a)) }
	for _, n := range nums {
		row(1, off[n])
	}
	if u.compressed {
		row(2, 1) // object 9 in an object stream
		index = "11 1 20 3 9 1"
	}
	var z bytes.Buffer
	zw := zlib.NewWriter(&z)
	_, _ = zw.Write(rows)
	_ = zw.Close()
	data := z.Bytes()
	if u.badZlib {
		data = append([]byte(nil), data...)
		data[len(data)/2] ^= 0xff
	}
	fmt.Fprintf(&b, "22 0 obj\n<< /Type /XRef /Size 23 /W [1 4 0] /Index [%s] /Prev %d /Root 11 0 R%s %s /Filter /FlateDecode /Length %d >>\nstream\n", index, basePrev, info, id, len(data))
	b.Write(data)
	fmt.Fprintf(&b, "\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n", xr)
	return b.Bytes(), len(base)
}

func TestPDF_CheckRevisions_XrefStreams(t *testing.T) {
	t.Parallel()
	base, err := os.ReadFile("../contract/testdata/tender-sample-objstm.pdf")
	if err != nil {
		t.Fatal(err)
	}
	// The unsigned sample alone ends at its own %%EOF: nothing to check.
	if dss, err := pdf.CheckRevisions(base, len(base), 1<<20); err != nil || dss != nil {
		t.Fatalf("base: %v %v", dss, err)
	}

	for _, tc := range []struct {
		name string
		u    upd
		want string // "" accepted; else a fragment of the refusal
	}{
		{"catalog in an object stream, xref-stream update", upd{}, ""},
		{"update omits /Info (inherited)", upd{noInfo: true}, "trailer /Info changed"},
		{"/ID first element changed", upd{id: "/ID [<" + sampleID2 + "> <" + freshID2 + ">]"}, "/ID"},
		{"/ID removed", upd{id: " "}, "/ID"},
		{"/ID second element kept", upd{id: "/ID [<" + sampleID1 + "> <" + sampleID2 + ">]"}, ""},
		{"/ID second element too short", upd{id: "/ID [<" + sampleID1 + "> <00>]"}, "/ID"},
		{"catalog gains a key", upd{extraCat: " /OpenAction 1 0 R"}, "catalog changed"},
		{"classic table on an xref-stream base", upd{classic: true}, "form differs"},
		{"update lists a compressed object", upd{compressed: true}, "object streams"},
		{"xref stream does not list itself", upd{noSelf: true}, "table"},
		{"corrupt FlateDecode", upd{badZlib: true}, "FlateDecode"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			all, end := tc.u.build(t, base)
			dss, err := pdf.CheckRevisions(all, end, 1<<20)
			if tc.want == "" {
				if err != nil || dss == nil || len(dss.Certs) != 1 || string(dss.Certs[0]) != baseCertDG {
					t.Fatalf("refused or wrong: %v %+v", err, dss)
				}
				return
			}
			if !errors.Is(err, pdf.ErrRevision) || !bytes.Contains([]byte(err.Error()), []byte(tc.want)) {
				t.Fatalf("want a refusal mentioning %q, got %v", tc.want, err)
			}
		})
	}
}
