package pdf

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
)

// ErrRevision: the file after the signed revision is not exactly one
// DSS-only incremental update (LLD §7.5.2, §7.5.3 rule 1, §7.5.4 rule 2,
// SL-INV-11). Callers map it to signature_invalid (verification) or
// augment_invalid (augmenter output).
var ErrRevision = errors.New("pdf: revision structure refused")

// DSS is the content of the Document Security Store written by the one
// incremental update: raw DER objects as stored.
type DSS struct {
	Certs, OCSPs, CRLs [][]byte
	// VRIKey is the one VRI entry's key (40 uppercase hex characters), or ""
	// when the update has no VRI dictionary.
	VRIKey string
}

var (
	reVRIKey = regexp.MustCompile(`^[0-9A-F]{40}$`)
	// startxref N %%EOF and then only whitespace to the end of the file.
	reTail  = regexp.MustCompile(`^startxref[\r\n \t]+(\d+)[\r\n \t]+%%EOF[\r\n \t\x00]*$`)
	dssKeys = map[string]bool{"Type": true, "Certs": true, "CRLs": true, "OCSPs": true, "VRI": true}
	vriKeys = map[string]bool{"Cert": true, "CRL": true, "OCSP": true, "TU": true}
)

func refuse(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrRevision}, args...)...)
}

// CheckRevisions verifies that pdf is the signed revision, ending exactly at
// signedEnd (b+c of the ByteRange), optionally followed by one incremental
// update that holds only what LLD §7.5.2 allows, as observed from EU DSS 6.5.1
// in SL-R-1:
//
//   - the previous catalog rewritten with exactly one added key, /DSS;
//   - one DSS dictionary, at most one VRI dictionary with one entry, and
//     streams that carry only /Length and are referenced by the DSS;
//   - a cross-reference section in the same form as the signed revision's (a
//     classic table, or a cross-reference stream that lists itself) covering
//     exactly those objects, with /Prev pointing at the previous section, /Root
//     and /Info unchanged and /Size covering the new objects. /ID keeps its
//     first element; EU DSS replaces the second. An /ID added to an input that
//     had none is allowed;
//   - nothing else, and nothing after the final %%EOF.
//
// It returns a nil *DSS when the file ends at the signed revision (B-T). The
// signed revision may use classic tables, cross-reference streams and object
// streams (delta #28); the previous catalog is resolved through them. The
// update never holds an object stream.
func CheckRevisions(pdf []byte, signedEnd, maxUpdate int) (*DSS, error) {
	if signedEnd <= 0 || signedEnd > len(pdf) {
		return nil, refuse("the signed revision ends at %d of %d bytes", signedEnd, len(pdf))
	}
	signed := pdf[:signedEnd]
	if !endsWithEOF(signed) {
		return nil, refuse("the signed revision does not end at a %%%%EOF marker")
	}
	rest := pdf[signedEnd:]
	if len(bytes.TrimSpace(rest)) == 0 {
		return nil, nil
	}
	if maxUpdate > 0 && len(rest) > maxUpdate {
		return nil, refuse("the update is %d bytes, over the %d limit", len(rest), maxUpdate)
	}

	// The previous revision's cross-reference table and catalog.
	prevOff, _, err := lastStartxref(signed)
	if err != nil {
		return nil, refuse("previous revision: %v", err)
	}
	prev, err := resolve(signed, prevOff)
	if err != nil {
		return nil, refuse("previous revision: %v", err)
	}
	prevTrailer := prev.trailer
	root := prevTrailer.dict["Root"]
	size := prevTrailer.dict["Size"]
	if root == nil || root.k != kRef || size == nil || size.k != kInt {
		return nil, refuse("previous trailer lacks /Root or /Size")
	}
	var oldCatalog *node
	if rootOff, ok := prev.offs[root.n]; ok {
		o, err := objectAt(signed, rootOff)
		if err != nil || o.num != root.n {
			return nil, refuse("previous catalog: %v", err)
		}
		oldCatalog = o.val
	} else if c, ok := prev.comp[root.n]; ok {
		// The catalog sits in an object stream of the signed revision.
		if oldCatalog, err = fromObjStm(signed, prev.offs, c, root.n); err != nil {
			return nil, refuse("previous catalog: %v", err)
		}
	} else {
		return nil, refuse("previous catalog is not in the cross-reference data")
	}
	if oldCatalog.k != kDict {
		return nil, refuse("previous catalog is not a dictionary")
	}

	// The update: objects, then the table, trailer and startxref.
	p := &parser{b: pdf, i: signedEnd}
	var objs []*object
	tailAt := -1 // where "startxref" begins
	for tailAt < 0 {
		p.skipWS()
		if bytes.HasPrefix(pdf[p.i:], []byte("xref")) {
			break
		}
		if bytes.HasPrefix(pdf[p.i:], []byte("startxref")) {
			tailAt = p.i
			break
		}
		o, err := objectAt(pdf, p.i)
		if err != nil {
			return nil, refuse("%v", err)
		}
		if len(objs) >= maxElements {
			return nil, refuse("too many objects")
		}
		objs = append(objs, o)
		p.i = o.end
	}
	xrefOff := p.i
	if tailAt >= 0 {
		// Cross-reference stream form: the last object is the section.
		if len(objs) == 0 {
			return nil, refuse("the update has no objects")
		}
		xrefOff = objs[len(objs)-1].start
	}
	newX, err := readXref(pdf, xrefOff)
	if err != nil {
		return nil, refuse("%v", err)
	}
	// The update uses the same form as the signed revision (observed: EU DSS
	// follows its input).
	if newX.stream != prev.stream {
		return nil, refuse("the update's cross-reference form differs from the signed revision's")
	}
	if tailAt < 0 {
		sx := bytes.Index(pdf[xrefOff:], []byte("startxref"))
		if sx < 0 {
			return nil, refuse("no startxref after the table")
		}
		tailAt = xrefOff + sx
	}
	m := reTail.FindSubmatch(pdf[tailAt:])
	if m == nil {
		return nil, refuse("startxref is not followed by an offset and %%%%EOF, or data follows the final %%%%EOF")
	}
	if got, err := atoi(string(m[1])); err != nil || got != xrefOff {
		return nil, refuse("startxref does not point at the update's table")
	}

	// Cross-reference covers exactly the objects, at their real offsets.
	if len(newX.comp) != 0 {
		return nil, refuse("the update's table lists objects inside object streams")
	}
	if len(newX.entries) != len(objs) {
		return nil, refuse("the table lists %d objects, the update holds %d", len(newX.entries), len(objs))
	}
	byNum := map[int]*object{}
	for _, o := range objs {
		if byNum[o.num] != nil || o.gen != 0 {
			return nil, refuse("object %d %d repeated or not generation 0", o.num, o.gen)
		}
		if off, ok := newX.entries[o.num]; !ok || off != o.start {
			return nil, refuse("the table does not point at object %d", o.num)
		}
		byNum[o.num] = o
	}

	// Trailer.
	tr := newX.trailer.dict
	for k := range tr {
		switch k {
		case "Size", "Root", "Info", "Prev", "ID":
		case "Type", "Length", "Filter", "DecodeParms", "W", "Index":
			if !newX.stream {
				return nil, refuse("trailer key /%s", k)
			}
		default:
			return nil, refuse("trailer key /%s", k)
		}
	}
	if !equal(tr["Root"], root) {
		return nil, refuse("trailer /Root changed")
	}
	if p := tr["Prev"]; p == nil || p.k != kInt || p.n != prevOff {
		return nil, refuse("trailer /Prev does not point at the previous table")
	}
	if info := prev.inherited["Info"]; !equal(tr["Info"], info) {
		return nil, refuse("trailer /Info changed")
	}
	if id := prev.inherited["ID"]; id != nil {
		if !keepsID(tr["ID"], id) {
			return nil, refuse("trailer /ID changed beyond its second element")
		}
	} else if tr["ID"] != nil && !validNewID(tr["ID"]) {
		return nil, refuse("trailer /ID is not two 16 to 32 byte strings")
	}
	maxNum := 0
	for n := range byNum {
		if n > maxNum {
			maxNum = n
		}
	}
	if s := tr["Size"]; s == nil || s.k != kInt || s.n < size.n || s.n <= maxNum {
		return nil, refuse("trailer /Size does not cover the new objects")
	}

	// Catalog: the previous one plus /DSS.
	cat := byNum[root.n]
	if cat == nil || cat.val.k != kDict {
		return nil, refuse("the update does not rewrite the catalog")
	}
	dssRef := cat.val.dict["DSS"]
	if dssRef == nil || dssRef.k != kRef {
		return nil, refuse("the catalog has no /DSS reference")
	}
	want := &node{k: kDict, dict: map[string]*node{"DSS": dssRef}}
	for k, v := range oldCatalog.dict {
		want.dict[k] = v
	}
	if oldCatalog.dict["DSS"] != nil {
		return nil, refuse("the signed revision already has a /DSS")
	}
	if !equal(cat.val, want) {
		return nil, refuse("the catalog changed beyond adding /DSS")
	}

	// DSS, VRI and streams.
	for n := range byNum {
		if n < size.n && n != root.n {
			return nil, refuse("object %d overwrites an object of the signed revision", n)
		}
	}
	dssObj := byNum[dssRef.n]
	if dssObj == nil || dssObj.val.k != kDict || dssObj.stream != nil {
		return nil, refuse("/DSS is not a dictionary in the update")
	}
	used := map[int]bool{root.n: true, dssRef.n: true}
	if newX.stream {
		used[newX.num] = true // the cross-reference stream itself
	}
	out := &DSS{}
	lists := map[string]*[][]byte{"Certs": &out.Certs, "OCSPs": &out.OCSPs, "CRLs": &out.CRLs}
	listed := map[int]bool{} // streams the DSS arrays reference
	var vriRefs []int
	for k, v := range dssObj.val.dict {
		if !dssKeys[k] {
			return nil, refuse("DSS key /%s", k)
		}
		switch k {
		case "Type":
			if v.k != kName || v.s != "DSS" {
				return nil, refuse("DSS /Type")
			}
		case "VRI":
			refs, err := checkVRI(v, byNum, used, out)
			if err != nil {
				return nil, err
			}
			vriRefs = refs
		default:
			ders, err := streams(v, byNum, used)
			if err != nil {
				return nil, err
			}
			for _, r := range v.arr {
				listed[r.n] = true
			}
			*lists[k] = ders
		}
	}
	for _, r := range vriRefs {
		if !listed[r] {
			return nil, refuse("VRI references object %d, which the DSS does not list", r)
		}
	}
	if len(used) != len(byNum) {
		return nil, refuse("the update holds objects the DSS does not use")
	}
	return out, nil
}

func atoi(s string) (int, error) {
	p := &parser{b: []byte(s)}
	n, err := p.number()
	if err != nil || n.k != kInt {
		return 0, ErrSyntax
	}
	return n.n, nil
}

func endsWithEOF(b []byte) bool {
	t := bytes.TrimRight(b, "\r\n \t\x00")
	return bytes.HasSuffix(t, []byte("%%EOF"))
}

// keepsID reports whether the new trailer /ID keeps the permanent first
// element of the old one. EU DSS replaces the second (observed in SL-R-1, with
// a 32-byte value); an old /ID that is not two strings must stay as it is.
func keepsID(n, old *node) bool {
	if n == nil {
		return false
	}
	if old.k != kArray || len(old.arr) != 2 || old.arr[0].k != kString || old.arr[1].k != kString {
		return equal(n, old)
	}
	if n.k != kArray || len(n.arr) != 2 {
		return false
	}
	return n.arr[0].k == kString && n.arr[0].s == old.arr[0].s &&
		n.arr[1].k == kString && len(n.arr[1].s) >= 16 && len(n.arr[1].s) <= 32
}

func validNewID(n *node) bool {
	if n.k != kArray || len(n.arr) != 2 {
		return false
	}
	for _, e := range n.arr {
		if e.k != kString || len(e.s) < 16 || len(e.s) > 32 {
			return false
		}
	}
	return n.arr[0].s == n.arr[1].s
}

// streams resolves an array of references to evidence streams.
func streams(v *node, byNum map[int]*object, used map[int]bool) ([][]byte, error) {
	if v.k != kArray {
		return nil, refuse("evidence list is not an array")
	}
	var out [][]byte
	for _, r := range v.arr {
		if r.k != kRef {
			return nil, refuse("evidence list holds a non-reference")
		}
		o := byNum[r.n]
		if o == nil || o.stream == nil {
			return nil, refuse("object %d is not a stream of the update", r.n)
		}
		if len(o.val.dict) != 1 || o.val.dict["Length"] == nil {
			return nil, refuse("stream %d has keys other than /Length (no /Filter allowed)", r.n)
		}
		used[r.n] = true
		out = append(out, o.stream)
	}
	return out, nil
}

// checkVRI accepts an inline or referenced VRI dictionary with exactly one
// entry keyed by 40 uppercase hex characters.
func checkVRI(v *node, byNum map[int]*object, used map[int]bool, out *DSS) ([]int, error) {
	if v.k == kRef {
		o := byNum[v.n]
		if o == nil || o.stream != nil {
			return nil, refuse("/VRI is not a dictionary of the update")
		}
		used[v.n] = true
		v = o.val
	}
	var refs []int
	if v.k != kDict || len(v.dict) != 1 {
		return nil, refuse("/VRI must hold exactly one entry")
	}
	for key, entry := range v.dict {
		if !reVRIKey.MatchString(key) || entry.k != kDict {
			return nil, refuse("VRI key %q", key)
		}
		for k, e := range entry.dict {
			if !vriKeys[k] {
				return nil, refuse("VRI entry key /%s", k)
			}
			if k == "TU" {
				continue
			}
			// The references must be streams that the DSS arrays also list;
			// the caller checks that.
			if e.k != kArray {
				return nil, refuse("VRI /%s is not an array", k)
			}
			for _, r := range e.arr {
				if r.k != kRef {
					return nil, refuse("VRI /%s holds a non-reference", k)
				}
				refs = append(refs, r.n)
			}
		}
		out.VRIKey = key
	}
	return refs, nil
}
