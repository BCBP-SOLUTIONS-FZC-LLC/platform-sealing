package seal

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
)

// ParseSeal decodes the §4.1 JSON form of a Seal. Unknown fields, trailing
// data and malformed JSON are refused with sealerr.ErrInvalidInput. It does
// not verify anything: use Verifier.Verify.
func ParseSeal(b []byte) (Seal, error) {
	var s Seal
	if err := strictDecode(b, &s); err != nil {
		return Seal{}, err
	}
	return s, nil
}

// ParseAnchor decodes the §4.5 JSON form of an Anchor, with the same
// refusals as ParseSeal.
func ParseAnchor(b []byte) (Anchor, error) {
	var a Anchor
	if err := strictDecode(b, &a); err != nil {
		return Anchor{}, err
	}
	return a, nil
}

func strictDecode(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return sealerr.New(sealerr.ErrInvalidInput, sealerr.ReasonInvalidInput, fmt.Errorf("decode: %w", err))
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return sealerr.New(sealerr.ErrInvalidInput, sealerr.ReasonInvalidInput, errors.New("decode: data after the JSON value"))
	}
	return nil
}
