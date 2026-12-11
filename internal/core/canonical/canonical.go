package canonical

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/gowebpki/jcs"
)

// ErrInvalid is returned for any value Canonical refuses: one that cannot be
// marshalled, or that holds an integer outside ±2^53. The pkg/seal wrapper
// maps it to sealerr.ErrInvalidInput. (internal/core imports no pkg/*, §3.2.)
var ErrInvalid = errors.New("canonical: invalid input")

// Canonical returns v as RFC 8785 canonical JSON (LLD §4.1, §5.4): encoded
// with encoding/json with HTML escaping off, the encoder's trailing newline
// trimmed, then transformed by jcs. An integer literal outside ±2^53 returns
// ErrInvalid instead of changing silently; adopters send large identifiers as
// strings.
func Canonical(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, fmt.Errorf("%w: marshal: %w", ErrInvalid, err)
	}
	raw := bytes.TrimRight(buf.Bytes(), "\n")

	// Transform first: it validates the syntax and refuses a number a double
	// cannot hold (for example 1e999), so checkIntegers sees only valid JSON.
	out, err := jcs.Transform(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: transform: %w", ErrInvalid, err)
	}
	if err := checkIntegers(raw); err != nil {
		return nil, err
	}
	return out, nil
}

// checkIntegers walks the marshalled value and refuses an integer literal
// whose magnitude exceeds 2^53. A literal with a fraction or an exponent is a
// floating-point value by the caller's own choice and is left to JCS.
func checkIntegers(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil // the walk is complete
		}
		if err != nil {
			// raw is valid JSON (jcs.Transform accepted it), so this cannot
			// happen; refuse rather than pass a value that was not fully checked.
			return fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		n, ok := tok.(json.Number)
		if !ok {
			continue
		}
		s := n.String()
		if strings.ContainsAny(s, ".eE") {
			continue
		}
		if !withinSafeRange(s) {
			return fmt.Errorf("%w: integer outside ±2^53", ErrInvalid)
		}
	}
}

// withinSafeRange reports whether the integer literal s (optional leading
// minus, digits, no fraction or exponent) has magnitude at most 2^53.
func withinSafeRange(s string) bool {
	s = strings.TrimPrefix(s, "-")
	s = strings.TrimLeft(s, "0")
	// 2^53 = 9007199254740992 (16 digits) is the largest magnitude at which
	// every integer is exactly an IEEE-754 double; RFC 8785 serialises numbers
	// as doubles.
	const limit = "9007199254740992"
	switch {
	case len(s) < len(limit):
		return true
	case len(s) > len(limit):
		return false
	default:
		return s <= limit // equal length: lexicographic order is numeric order
	}
}
