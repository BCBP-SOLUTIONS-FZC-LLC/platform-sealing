package pdf

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
)

// A small, strict PDF object parser: enough for the objects of an incremental
// update (dictionaries, arrays, names, numbers, references, strings, streams)
// and for the classic cross-reference table. It refuses what it does not
// understand, which is the safe direction for a checker (LLD §7.5.3 rule 1).

// ErrSyntax: the bytes are not the PDF syntax this parser accepts.
var ErrSyntax = errors.New("pdf: unsupported or malformed syntax")

type kind int

const (
	kDict kind = iota
	kArray
	kName
	kInt
	kRef
	kString
	kOther // real numbers, true, false, null
)

const (
	maxDepth    = 32
	maxElements = 4096
)

type node struct {
	k    kind
	dict map[string]*node
	arr  []*node
	s    string // name (decoded), string bytes, or the token of kOther
	n    int    // integer value, or object number of a reference
	gen  int    // generation of a reference
}

// object is one "N G obj ... endobj" with its position.
type object struct {
	num, gen int
	start    int // offset of the "N G obj" header
	end      int // offset just after "endobj"
	val      *node
	stream   []byte // raw stream data, nil if the object has none
}

type parser struct {
	b []byte
	i int
}

func isWS(c byte) bool {
	return c == 0 || c == '\t' || c == '\n' || c == '\f' || c == '\r' || c == ' '
}

func isDelim(c byte) bool {
	switch c {
	case '(', ')', '<', '>', '[', ']', '{', '}', '/', '%':
		return true
	}
	return false
}

func (p *parser) skipWS() {
	for p.i < len(p.b) {
		c := p.b[p.i]
		switch {
		case isWS(c):
			p.i++
		case c == '%':
			for p.i < len(p.b) && p.b[p.i] != '\n' && p.b[p.i] != '\r' {
				p.i++
			}
		default:
			return
		}
	}
}

func (p *parser) token() string {
	s := p.i
	for p.i < len(p.b) && !isWS(p.b[p.i]) && !isDelim(p.b[p.i]) {
		p.i++
	}
	return string(p.b[s:p.i])
}

func (p *parser) keyword(kw string) bool {
	p.skipWS()
	if bytes.HasPrefix(p.b[p.i:], []byte(kw)) {
		end := p.i + len(kw)
		if end == len(p.b) || isWS(p.b[end]) || isDelim(p.b[end]) {
			p.i = end
			return true
		}
	}
	return false
}

func (p *parser) value(depth int) (*node, error) {
	if depth > maxDepth {
		return nil, fmt.Errorf("%w: nesting too deep", ErrSyntax)
	}
	p.skipWS()
	if p.i >= len(p.b) {
		return nil, fmt.Errorf("%w: unexpected end", ErrSyntax)
	}
	switch c := p.b[p.i]; {
	case c == '<' && p.i+1 < len(p.b) && p.b[p.i+1] == '<':
		return p.dict(depth)
	case c == '<':
		return p.hexString()
	case c == '(':
		return p.litString()
	case c == '[':
		p.i++
		n := &node{k: kArray}
		for {
			p.skipWS()
			if p.i < len(p.b) && p.b[p.i] == ']' {
				p.i++
				return n, nil
			}
			v, err := p.value(depth + 1)
			if err != nil {
				return nil, err
			}
			if n.arr = append(n.arr, v); len(n.arr) > maxElements {
				return nil, fmt.Errorf("%w: array too long", ErrSyntax)
			}
		}
	case c == '/':
		p.i++
		return &node{k: kName, s: decodeName(p.token())}, nil
	case c == '+' || c == '-' || c == '.' || (c >= '0' && c <= '9'):
		return p.number()
	default:
		t := p.token()
		if t == "true" || t == "false" || t == "null" {
			return &node{k: kOther, s: t}, nil
		}
		return nil, fmt.Errorf("%w: unexpected token %q", ErrSyntax, t)
	}
}

func decodeName(s string) string {
	if !bytes.Contains([]byte(s), []byte{'#'}) {
		return s
	}
	var out []byte
	for i := 0; i < len(s); i++ {
		if s[i] == '#' && i+2 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				out = append(out, byte(v))
				i += 2
				continue
			}
		}
		out = append(out, s[i])
	}
	return string(out)
}

func (p *parser) dict(depth int) (*node, error) {
	p.i += 2
	n := &node{k: kDict, dict: map[string]*node{}}
	for {
		p.skipWS()
		if bytes.HasPrefix(p.b[p.i:], []byte(">>")) {
			p.i += 2
			return n, nil
		}
		if p.i >= len(p.b) || p.b[p.i] != '/' {
			return nil, fmt.Errorf("%w: dictionary key", ErrSyntax)
		}
		p.i++
		key := decodeName(p.token())
		if _, dup := n.dict[key]; dup {
			return nil, fmt.Errorf("%w: duplicate key /%s", ErrSyntax, key)
		}
		v, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		if n.dict[key] = v; len(n.dict) > maxElements {
			return nil, fmt.Errorf("%w: dictionary too large", ErrSyntax)
		}
	}
}

func (p *parser) hexString() (*node, error) {
	p.i++
	var hex []byte
	for p.i < len(p.b) && p.b[p.i] != '>' {
		if !isWS(p.b[p.i]) {
			hex = append(hex, p.b[p.i])
		}
		p.i++
	}
	if p.i >= len(p.b) {
		return nil, fmt.Errorf("%w: unterminated hex string", ErrSyntax)
	}
	p.i++
	if len(hex)%2 == 1 {
		hex = append(hex, '0')
	}
	out := make([]byte, len(hex)/2)
	for j := range out {
		v, err := strconv.ParseUint(string(hex[2*j:2*j+2]), 16, 8)
		if err != nil {
			return nil, fmt.Errorf("%w: hex string", ErrSyntax)
		}
		out[j] = byte(v)
	}
	return &node{k: kString, s: string(out)}, nil
}

func (p *parser) litString() (*node, error) {
	p.i++
	depth := 1
	var out []byte
	for p.i < len(p.b) {
		c := p.b[p.i]
		p.i++
		switch {
		case c == '\\' && p.i < len(p.b):
			out = append(out, p.b[p.i])
			p.i++
		case c == '(':
			depth++
			out = append(out, c)
		case c == ')':
			depth--
			if depth == 0 {
				return &node{k: kString, s: string(out)}, nil
			}
			out = append(out, c)
		default:
			out = append(out, c)
		}
	}
	return nil, fmt.Errorf("%w: unterminated string", ErrSyntax)
}

func (p *parser) number() (*node, error) {
	t := p.token()
	if n, err := strconv.Atoi(t); err == nil && !isSigned(t) {
		// "N G R" is a reference.
		save := p.i
		p.skipWS()
		g := p.token()
		if gen, err := strconv.Atoi(g); err == nil && !isSigned(g) {
			if p.keyword("R") {
				return &node{k: kRef, n: n, gen: gen}, nil
			}
		}
		p.i = save
		return &node{k: kInt, n: n}, nil
	} else if err == nil {
		return &node{k: kInt, n: n}, nil
	}
	if _, err := strconv.ParseFloat(t, 64); err != nil {
		return nil, fmt.Errorf("%w: number %q", ErrSyntax, t)
	}
	return &node{k: kOther, s: t}, nil
}

func isSigned(t string) bool { return t != "" && (t[0] == '+' || t[0] == '-') }

// objectAt parses an indirect object starting exactly at off.
func objectAt(b []byte, off int) (*object, error) {
	if off < 0 || off >= len(b) {
		return nil, fmt.Errorf("%w: object offset %d out of range", ErrSyntax, off)
	}
	p := &parser{b: b, i: off}
	num, err1 := strconv.Atoi(p.skipTok())
	gen, err2 := strconv.Atoi(p.skipTok())
	if err1 != nil || err2 != nil || !p.keyword("obj") {
		return nil, fmt.Errorf("%w: no object header at %d", ErrSyntax, off)
	}
	val, err := p.value(0)
	if err != nil {
		return nil, err
	}
	o := &object{num: num, gen: gen, start: off, val: val}
	if p.keyword("stream") {
		if val.k != kDict {
			return nil, fmt.Errorf("%w: stream without dictionary", ErrSyntax)
		}
		ln := val.dict["Length"]
		if ln == nil || ln.k != kInt || ln.n < 0 {
			return nil, fmt.Errorf("%w: stream /Length must be a direct integer", ErrSyntax)
		}
		switch {
		case bytes.HasPrefix(b[p.i:], []byte("\r\n")):
			p.i += 2
		case p.i < len(b) && b[p.i] == '\n':
			p.i++
		default:
			return nil, fmt.Errorf("%w: stream keyword not followed by EOL", ErrSyntax)
		}
		if p.i+ln.n > len(b) {
			return nil, fmt.Errorf("%w: stream runs past the end", ErrSyntax)
		}
		o.stream = b[p.i : p.i+ln.n]
		p.i += ln.n
		if !p.keyword("endstream") {
			return nil, fmt.Errorf("%w: no endstream where /Length says", ErrSyntax)
		}
	}
	if !p.keyword("endobj") {
		return nil, fmt.Errorf("%w: no endobj", ErrSyntax)
	}
	o.end = p.i
	return o, nil
}

func (p *parser) skipTok() string { p.skipWS(); return p.token() }

// equal reports structural equality of two nodes; dictionaries compare as
// sets of keys.
func equal(a, b *node) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.k != b.k {
		return false
	}
	switch a.k {
	case kDict:
		if len(a.dict) != len(b.dict) {
			return false
		}
		for k, v := range a.dict {
			if !equal(v, b.dict[k]) {
				return false
			}
		}
		return true
	case kArray:
		if len(a.arr) != len(b.arr) {
			return false
		}
		for i := range a.arr {
			if !equal(a.arr[i], b.arr[i]) {
				return false
			}
		}
		return true
	case kInt:
		return a.n == b.n
	case kRef:
		return a.n == b.n && a.gen == b.gen
	default:
		return a.s == b.s
	}
}

// --- classic cross-reference tables ---

type xrefTable struct {
	entries map[int]int  // object number -> offset, in-use entries only
	comp    map[int]cref // objects inside object streams (xref streams only)
	trailer *node        // the trailer dictionary, or the xref stream's own
	stream  bool         // read from a cross-reference stream
	num     int          // the xref stream's object number
}

// readXref parses the cross-reference section at off: a classic table (the
// "xref" keyword) with its trailer, or a cross-reference stream object.
func readXref(b []byte, off int) (*xrefTable, error) {
	if off < 0 || off >= len(b) {
		return nil, fmt.Errorf("%w: xref offset %d out of range", ErrSyntax, off)
	}
	p := &parser{b: b, i: off}
	if !p.keyword("xref") {
		return readXrefStream(b, off)
	}
	x := &xrefTable{entries: map[int]int{}}
	for {
		p.skipWS()
		if bytes.HasPrefix(p.b[p.i:], []byte("trailer")) {
			break
		}
		first, err1 := strconv.Atoi(p.skipTok())
		count, err2 := strconv.Atoi(p.skipTok())
		if err1 != nil || err2 != nil || first < 0 || count < 0 || count > maxElements*16 {
			return nil, fmt.Errorf("%w: xref subsection header", ErrSyntax)
		}
		for j := 0; j < count; j++ {
			offs, gens, typ := p.skipTok(), p.skipTok(), p.skipTok()
			o, e1 := strconv.Atoi(offs)
			_, e2 := strconv.Atoi(gens)
			if e1 != nil || e2 != nil || (typ != "n" && typ != "f") {
				return nil, fmt.Errorf("%w: xref entry", ErrSyntax)
			}
			if typ == "n" {
				x.entries[first+j] = o
			}
		}
	}
	p.keyword("trailer")
	t, err := p.value(0)
	if err != nil || t.k != kDict {
		return nil, fmt.Errorf("%w: trailer", ErrSyntax)
	}
	x.trailer = t
	return x, nil
}

// lastStartxref finds the final "startxref N %%EOF" of b.
func lastStartxref(b []byte) (xrefOff int, at int, err error) {
	i := bytes.LastIndex(b, []byte("startxref"))
	if i < 0 {
		return 0, 0, fmt.Errorf("%w: no startxref", ErrSyntax)
	}
	p := &parser{b: b, i: i + len("startxref")}
	n, err := strconv.Atoi(p.skipTok())
	if err != nil || n < 0 {
		return 0, 0, fmt.Errorf("%w: startxref value", ErrSyntax)
	}
	return n, i, nil
}

// resolve follows /Prev chains of classic tables and returns, for each
// object, its latest offset, plus the newest trailer.
// chain is the merged cross-reference data of a revision and the ones before.
type chain struct {
	offs    map[int]int  // in-use objects at a file offset
	comp    map[int]cref // in-use objects inside object streams
	trailer *node        // the newest trailer (or xref stream dictionary)
	stream  bool         // the newest section is a cross-reference stream
	// inherited holds /Info and /ID as a reader finds them: from the newest
	// section that has the key, as an update's trailer may omit them.
	inherited map[string]*node
}

// resolve follows /Prev from the section at off; the newest entry for an
// object wins.
func resolve(b []byte, off int) (*chain, error) {
	c := &chain{offs: map[int]int{}, comp: map[int]cref{}, inherited: map[string]*node{}}
	seen := map[int]bool{}
	for first := true; ; first = false {
		if seen[off] {
			return nil, fmt.Errorf("%w: /Prev loop", ErrSyntax)
		}
		seen[off] = true
		x, err := readXref(b, off)
		if err != nil {
			return nil, err
		}
		if first {
			c.trailer, c.stream = x.trailer, x.stream
		}
		for _, k := range []string{"Info", "ID"} {
			if v := x.trailer.dict[k]; v != nil && c.inherited[k] == nil {
				c.inherited[k] = v
			}
		}
		for n, o := range x.entries {
			if _, ok := c.offs[n]; ok {
				continue
			}
			if _, ok := c.comp[n]; !ok {
				c.offs[n] = o
			}
		}
		for n, r := range x.comp {
			if _, ok := c.offs[n]; ok {
				continue
			}
			if _, ok := c.comp[n]; !ok {
				c.comp[n] = r
			}
		}
		prev := x.trailer.dict["Prev"]
		if prev == nil {
			return c, nil
		}
		if prev.k != kInt {
			return nil, fmt.Errorf("%w: /Prev", ErrSyntax)
		}
		off = prev.n
	}
}
