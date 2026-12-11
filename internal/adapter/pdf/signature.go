package pdf

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"

	pdflib "github.com/digitorus/pdf"
)

// ErrSignatures: the PDF does not carry exactly one signature (LLD §8.6 step 2).
var ErrSignatures = errors.New("pdf: not exactly one signature")

// ErrCoverage: the /ByteRange does not cover the signed revision as §8.6 step 3
// requires.
var ErrCoverage = errors.New("pdf: signature byte range does not cover the signed revision")

// Signature is the one signature of a PDF with the fields §8.6 reads.
type Signature struct {
	// Contents is the raw /Contents value, zero padding included; the VRI key
	// is the SHA-1 of exactly these bytes.
	Contents []byte
	// SignedEnd is b+c of the ByteRange: the end of the signed revision.
	SignedEnd int
	// Covered are the signed bytes: the file minus the /Contents hole.
	Covered []byte

	SubFilter, Name, Location, Reason, Contact string
}

// ReadSignature opens pdf, requires exactly one signature field with a value,
// and checks its /ByteRange is [0 a b c] with a the start and b the end of the
// /Contents hex string as it lies in the file (LLD §8.6 steps 1 to 3). It does
// not look at what follows the signed revision: that is CheckRevisions. A
// panic of the underlying parser is an error, never a crash.
func ReadSignature(pdf []byte) (sig Signature, err error) {
	defer func() {
		if r := recover(); r != nil {
			sig, err = Signature{}, fmt.Errorf("%w: parser panic: %v", ErrSyntax, r)
		}
	}()
	r, err := pdflib.NewReader(bytes.NewReader(pdf), int64(len(pdf)))
	if err != nil {
		return Signature{}, fmt.Errorf("%w: %w", ErrSyntax, err)
	}
	var found []pdflib.Value
	var walk func(f pdflib.Value, depth int)
	walk = func(f pdflib.Value, depth int) {
		if depth > 16 || f.Kind() != pdflib.Dict {
			return
		}
		if v := f.Key("V"); f.Key("FT").Name() == "Sig" && v.Kind() == pdflib.Dict {
			found = append(found, v)
		}
		for i := 0; i < f.Key("Kids").Len(); i++ {
			walk(f.Key("Kids").Index(i), depth+1)
		}
	}
	fields := r.Trailer().Key("Root").Key("AcroForm").Key("Fields")
	for i := 0; i < fields.Len(); i++ {
		walk(fields.Index(i), 0)
	}
	if len(found) != 1 {
		return Signature{}, fmt.Errorf("%w: found %d", ErrSignatures, len(found))
	}
	v := found[0]

	br := v.Key("ByteRange")
	if br.Len() != 4 {
		return Signature{}, fmt.Errorf("%w: /ByteRange has %d entries", ErrCoverage, br.Len())
	}
	var rng [4]int
	for i := range rng {
		rng[i] = int(br.Index(i).Int64())
	}
	a, b, c := rng[1], rng[2], rng[3]
	if rng[0] != 0 || a <= 0 || b <= a || c < 0 || b+c > len(pdf) || b+c < b {
		return Signature{}, fmt.Errorf("%w: [%d %d %d %d] in a %d byte file", ErrCoverage, rng[0], a, b, c, len(pdf))
	}
	contents := []byte(v.Key("Contents").RawString())
	if len(contents) == 0 {
		return Signature{}, fmt.Errorf("%w: no /Contents", ErrCoverage)
	}
	// The hole must be exactly the /Contents hex string as written in the file.
	if pdf[a] != '<' || pdf[b-1] != '>' {
		return Signature{}, fmt.Errorf("%w: the byte range hole is not a hex string", ErrCoverage)
	}
	hexBytes := make([]byte, hex.DecodedLen(b-1-(a+1)))
	if _, err := hex.Decode(hexBytes, pdf[a+1:b-1]); err != nil || !bytes.Equal(hexBytes, contents) {
		return Signature{}, fmt.Errorf("%w: the hole is not the /Contents value", ErrCoverage)
	}
	covered := make([]byte, 0, a+1+c)
	covered = append(append(covered, pdf[:a]...), pdf[b:b+c]...)

	return Signature{
		Contents: contents, SignedEnd: b + c, Covered: covered,
		SubFilter: v.Key("SubFilter").Name(), Name: v.Key("Name").Text(),
		Location: v.Key("Location").Text(), Reason: v.Key("Reason").Text(), Contact: v.Key("ContactInfo").Text(),
	}, nil
}
