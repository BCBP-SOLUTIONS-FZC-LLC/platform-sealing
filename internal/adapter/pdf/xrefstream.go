package pdf

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"io"
	"strconv"
)

// Cross-reference streams and object streams (ISO 32000-1 §7.5.8, §7.5.7),
// read only to resolve the signed revision (LLD §7.5.4 rule 2, delta #28).
// The appended update itself is still parsed byte for byte by the strict
// parser; it never holds an object stream.

// maxInflate bounds what one stream may expand to.
const maxInflate = 32 << 20

// cref is a type 2 cross-reference entry: object stm index idx of the object
// stream numbered stm.
type cref struct{ stm, idx int }

func intField(d map[string]*node, key string) (int, bool) {
	n := d[key]
	if n == nil || n.k != kInt || n.n < 0 {
		return 0, false
	}
	return n.n, true
}

// readXrefStream parses the cross-reference stream object at off.
func readXrefStream(b []byte, off int) (*xrefTable, error) {
	o, err := objectAt(b, off)
	if err != nil {
		return nil, fmt.Errorf("%w: no cross-reference table or stream at %d", ErrSyntax, off)
	}
	d := o.val.dict
	if o.stream == nil || o.val.k != kDict || d["Type"] == nil || d["Type"].k != kName || d["Type"].s != "XRef" {
		return nil, fmt.Errorf("%w: the object at %d is not a cross-reference stream", ErrSyntax, off)
	}
	w := d["W"]
	if w == nil || w.k != kArray || len(w.arr) != 3 {
		return nil, fmt.Errorf("%w: xref stream /W", ErrSyntax)
	}
	var width [3]int
	for i, e := range w.arr {
		if e.k != kInt || e.n < 0 || e.n > 8 {
			return nil, fmt.Errorf("%w: xref stream /W", ErrSyntax)
		}
		width[i] = e.n
	}
	row := width[0] + width[1] + width[2]
	size, ok := intField(d, "Size")
	if !ok || row == 0 {
		return nil, fmt.Errorf("%w: xref stream /Size or /W", ErrSyntax)
	}
	index := []int{0, size}
	if ix := d["Index"]; ix != nil {
		if ix.k != kArray || len(ix.arr)%2 != 0 || len(ix.arr) > maxElements {
			return nil, fmt.Errorf("%w: xref stream /Index", ErrSyntax)
		}
		index = index[:0]
		for _, e := range ix.arr {
			if e.k != kInt || e.n < 0 {
				return nil, fmt.Errorf("%w: xref stream /Index", ErrSyntax)
			}
			index = append(index, e.n)
		}
	}
	data, err := decodeStream(o)
	if err != nil {
		return nil, err
	}
	x := &xrefTable{entries: map[int]int{}, comp: map[int]cref{}, trailer: o.val, stream: true, num: o.num}
	pos := 0
	field := func(n int) int {
		v := 0
		for i := 0; i < n; i++ {
			v = v<<8 | int(data[pos+i])
		}
		pos += n
		return v
	}
	for i := 0; i < len(index); i += 2 {
		first, count := index[i], index[i+1]
		if count > len(data)/row || pos+count*row > len(data) {
			return nil, fmt.Errorf("%w: xref stream data is shorter than /Index says", ErrSyntax)
		}
		for j := 0; j < count; j++ {
			typ := 1 // a zero-width type field defaults to 1
			if width[0] > 0 {
				typ = field(width[0])
			}
			f2, f3 := field(width[1]), field(width[2])
			switch typ {
			case 0:
			case 1:
				x.entries[first+j] = f2
			case 2:
				x.comp[first+j] = cref{stm: f2, idx: f3}
			default:
				return nil, fmt.Errorf("%w: xref stream entry type %d", ErrSyntax, typ)
			}
		}
	}
	if pos != len(data) {
		return nil, fmt.Errorf("%w: xref stream data is longer than /Index says", ErrSyntax)
	}
	return x, nil
}

// decodeStream returns the decoded data of a stream with no filter or with
// FlateDecode, optionally with a PNG predictor.
func decodeStream(o *object) ([]byte, error) {
	d := o.val.dict
	f := d["Filter"]
	if f != nil && f.k == kArray && len(f.arr) == 1 {
		f = f.arr[0]
	}
	if f == nil {
		return o.stream, nil
	}
	if f.k != kName || f.s != "FlateDecode" {
		return nil, fmt.Errorf("%w: stream filter other than FlateDecode", ErrSyntax)
	}
	zr, err := zlib.NewReader(bytes.NewReader(o.stream))
	if err != nil {
		return nil, fmt.Errorf("%w: FlateDecode: %w", ErrSyntax, err)
	}
	defer func() { _ = zr.Close() }()
	data, err := io.ReadAll(io.LimitReader(zr, maxInflate+1))
	if err != nil || len(data) > maxInflate {
		return nil, fmt.Errorf("%w: FlateDecode data is corrupt or over %d bytes", ErrSyntax, maxInflate)
	}
	parms := d["DecodeParms"]
	if parms != nil && parms.k == kArray && len(parms.arr) == 1 {
		parms = parms.arr[0]
	}
	if parms == nil || (parms.k == kOther && parms.s == "null") {
		return data, nil
	}
	if parms.k != kDict {
		return nil, fmt.Errorf("%w: /DecodeParms", ErrSyntax)
	}
	pred := 1
	if n := parms.dict["Predictor"]; n != nil {
		if n.k != kInt {
			return nil, fmt.Errorf("%w: /Predictor", ErrSyntax)
		}
		pred = n.n
	}
	for k, def := range map[string]int{"Colors": 1, "BitsPerComponent": 8} {
		if n := parms.dict[k]; n != nil && (n.k != kInt || n.n != def) {
			return nil, fmt.Errorf("%w: /%s other than %d", ErrSyntax, k, def)
		}
	}
	switch {
	case pred == 1:
		return data, nil
	case pred >= 10 && pred <= 15:
		cols := 1
		if n := parms.dict["Columns"]; n != nil {
			if n.k != kInt || n.n < 1 || n.n > 1<<16 {
				return nil, fmt.Errorf("%w: /Columns", ErrSyntax)
			}
			cols = n.n
		}
		return unPNG(data, cols)
	default:
		return nil, fmt.Errorf("%w: /Predictor %d", ErrSyntax, pred)
	}
}

// unPNG reverses the PNG row filters of a one-byte-per-pixel image.
func unPNG(data []byte, cols int) ([]byte, error) {
	stride := cols + 1
	if len(data)%stride != 0 {
		return nil, fmt.Errorf("%w: predictor data is not a whole number of rows", ErrSyntax)
	}
	rows := len(data) / stride
	out := make([]byte, rows*cols)
	for r := 0; r < rows; r++ {
		ft, src, cur := data[r*stride], data[r*stride+1:(r+1)*stride], out[r*cols:(r+1)*cols]
		var prev []byte
		if r > 0 {
			prev = out[(r-1)*cols : r*cols]
		}
		for i := range cur {
			var a, b, c byte
			if i > 0 {
				a = cur[i-1]
			}
			if prev != nil {
				b = prev[i]
				if i > 0 {
					c = prev[i-1]
				}
			}
			switch ft {
			case 0:
				cur[i] = src[i]
			case 1:
				cur[i] = src[i] + a
			case 2:
				cur[i] = src[i] + b
			case 3:
				cur[i] = src[i] + byte((int(a)+int(b))/2)
			case 4:
				cur[i] = src[i] + paeth(a, b, c)
			default:
				return nil, fmt.Errorf("%w: PNG filter type %d", ErrSyntax, ft)
			}
		}
	}
	return out, nil
}

func paeth(a, b, c byte) byte {
	p := int(a) + int(b) - int(c)
	abs := func(x int) int {
		if x < 0 {
			return -x
		}
		return x
	}
	pa, pb, pc := abs(p-int(a)), abs(p-int(b)), abs(p-int(c))
	switch {
	case pa <= pb && pa <= pc:
		return a
	case pb <= pc:
		return b
	default:
		return c
	}
}

// fromObjStm returns object num, stored at index idx of object stream stm,
// from the file b whose in-use entries are offs.
func fromObjStm(b []byte, offs map[int]int, c cref, num int) (*node, error) {
	off, ok := offs[c.stm]
	if !ok {
		return nil, fmt.Errorf("%w: object stream %d is not an in-use object", ErrSyntax, c.stm)
	}
	o, err := objectAt(b, off)
	if err != nil {
		return nil, err
	}
	d := o.val.dict
	if o.num != c.stm || o.stream == nil || o.val.k != kDict || d["Type"] == nil || d["Type"].s != "ObjStm" {
		return nil, fmt.Errorf("%w: object %d is not an object stream", ErrSyntax, c.stm)
	}
	n, ok1 := intField(d, "N")
	first, ok2 := intField(d, "First")
	if !ok1 || !ok2 || n > maxElements*16 || c.idx >= n {
		return nil, fmt.Errorf("%w: object stream /N or /First", ErrSyntax)
	}
	data, err := decodeStream(o)
	if err != nil {
		return nil, err
	}
	if first > len(data) {
		return nil, fmt.Errorf("%w: object stream /First past the data", ErrSyntax)
	}
	p := &parser{b: data[:first]}
	for i := 0; i <= c.idx; i++ {
		on, e1 := strconv.Atoi(p.skipTok())
		oo, e2 := strconv.Atoi(p.skipTok())
		if e1 != nil || e2 != nil {
			return nil, fmt.Errorf("%w: object stream header", ErrSyntax)
		}
		if i == c.idx {
			if on != num || oo < 0 || first+oo >= len(data) {
				return nil, fmt.Errorf("%w: object stream index %d does not hold object %d", ErrSyntax, c.idx, num)
			}
			v, err := (&parser{b: data, i: first + oo}).value(0)
			if err != nil {
				return nil, err
			}
			return v, nil
		}
	}
	return nil, fmt.Errorf("%w: object stream index", ErrSyntax)
}
