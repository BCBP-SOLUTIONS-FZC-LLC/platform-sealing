package unit

import (
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/core/canonical"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/seal"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
)

func TestCanonical_Vectors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   any
		want string
	}{
		{"keys sorted", map[string]any{"b": 1, "a": 2, "c": map[string]any{"z": true, "y": nil}}, `{"a":2,"b":1,"c":{"y":null,"z":true}}`},
		{"no whitespace, array order kept", []any{3, 1, "x", []any{}}, `[3,1,"x",[]]`},
		// RFC 8785 §3.2.2 number serialisation (ES6 rules).
		{"rfc8785 numbers", []float64{333333333.33333329, 1e30, 4.50, 2e-3, 1e-27}, `[333333333.3333333,1e+30,4.5,0.002,1e-27]`},
		{"integer-valued float", []float64{1, 10, 100000}, `[1,10,100000]`},
		{"negative zero", []float64{math.Copysign(0, -1)}, `[0]`},
		// RFC 8785 §3.2.3 property sorting: UTF-16 code unit order.
		{"utf-16 key order", map[string]string{
			"\u20ac": "Euro Sign", "\r": "Carriage Return", "\ufb33": "Hebrew Letter Dalet With Dagesh",
			"1": "One", "\U0001f600": "Emoji: Grinning Face", "\u0080": "Control", "\u00f6": "Latin Small Letter O With Diaeresis",
		}, "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u0080\":\"Control\",\"\u00f6\":\"Latin Small Letter O With Diaeresis\",\"\u20ac\":\"Euro Sign\",\"\U0001f600\":\"Emoji: Grinning Face\",\"\ufb33\":\"Hebrew Letter Dalet With Dagesh\"}"},
		// HTML characters are not escaped (encoding/json would write \u003c).
		{"html not escaped", map[string]string{"a": "<b>&amp;</b>"}, `{"a":"<b>&amp;</b>"}`},
		{"string escapes", "quote\" back\\ tab\t nl\n", `"quote\" back\\ tab\t nl\n"`},
		{"struct tags", struct {
			Name string `json:"name"`
			N    int    `json:"n"`
			Skip string `json:"-"`
		}{"x", 7, "ignored"}, `{"n":7,"name":"x"}`},
		{"large id as string is fine", map[string]string{"id": "12345678901234567890"}, `{"id":"12345678901234567890"}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := seal.Canonical(tc.in)
			if err != nil {
				t.Fatalf("Canonical: %v", err)
			}
			if string(got) != tc.want {
				t.Fatalf("got  %q\nwant %q", got, tc.want)
			}
			if strings.HasSuffix(string(got), "\n") {
				t.Fatal("trailing newline not trimmed")
			}
		})
	}
}

func TestCanonical_Deterministic(t *testing.T) {
	t.Parallel()
	m := map[string]any{}
	for _, k := range []string{"q", "w", "e", "r", "t", "y", "u", "i", "o", "p"} {
		m[k] = k
	}
	first, err := seal.Canonical(m)
	if err != nil {
		t.Fatal(err)
	}
	for range 50 {
		got, err := seal.Canonical(m)
		if err != nil || string(got) != string(first) {
			t.Fatalf("non-deterministic output: %q vs %q (%v)", got, first, err)
		}
	}
}

// TestCanonical_LargeIntegerRefused pins LLD §4.1: an integer outside ±2^53 is
// ErrInvalidInput, never a silent change.
func TestCanonical_LargeIntegerRefused(t *testing.T) {
	t.Parallel()
	const max = int64(1) << 53

	ok := []struct {
		name string
		in   any
		want string
	}{
		{"+2^53", max, "9007199254740992"},
		{"-2^53", -max, "-9007199254740992"},
		{"zero", 0, "0"},
		{"uint64 within range", uint64(max), "9007199254740992"},
		{"json.Number within range", json.Number("9007199254740991"), "9007199254740991"},
		{"exponent literal is a float by choice", json.Number("1e300"), "1e+300"},
		{"fraction literal", json.Number("12345678901234567890.5"), "12345678901234567000"},
		{"float64 1e21 prints with exponent", float64(1e21), "1e+21"},
	}
	for _, tc := range ok {
		t.Run("ok/"+tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := seal.Canonical(tc.in)
			if err != nil {
				t.Fatalf("Canonical: %v", err)
			}
			if string(got) != tc.want {
				t.Fatalf("got %q want %q", got, tc.want)
			}
		})
	}

	bad := []struct {
		name string
		in   any
	}{
		{"+2^53+1", max + 1},
		{"-2^53-1", -max - 1},
		{"max int64", int64(math.MaxInt64)},
		{"min int64", int64(math.MinInt64)},
		{"max uint64", uint64(math.MaxUint64)},
		{"json.Number", json.Number("12345678901234567890")},
		{"leading zeros do not hide it", json.Number("-09007199254740993")},
		{"float64 2^60 (integral literal)", float64(1 << 60)},
		{"nested in map", map[string]any{"a": []any{map[string]any{"id": max + 1}}}},
		{"nested in struct", struct {
			ID int64 `json:"id"`
		}{max + 1}},
	}
	for _, tc := range bad {
		t.Run("refused/"+tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := seal.Canonical(tc.in)
			if err == nil {
				t.Fatalf("accepted, got %q", got)
			}
			if !errors.Is(err, sealerr.ErrInvalidInput) {
				t.Fatalf("not ErrInvalidInput: %v", err)
			}
			if !errors.Is(err, canonical.ErrInvalid) {
				t.Fatalf("cause not canonical.ErrInvalid: %v", err)
			}
			if r := sealerr.ReasonOf(err); r != sealerr.ReasonInvalidInput {
				t.Fatalf("reason = %q", r)
			}
			if got != nil {
				t.Fatalf("returned bytes with an error: %q", got)
			}
		})
	}
}

func TestCanonical_UnmarshalableRefused(t *testing.T) {
	t.Parallel()
	for name, in := range map[string]any{
		"channel":             make(chan int),
		"func":                func() {},
		"NaN":                 math.NaN(),
		"+Inf":                math.Inf(1),
		"invalid number text": json.Number("not-a-number"),
		"overflows a double":  json.Number("1e999"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := seal.Canonical(in); !errors.Is(err, sealerr.ErrInvalidInput) {
				t.Fatalf("want ErrInvalidInput, got %v", err)
			}
		})
	}
}

func TestCanonical_InternalMapsToErrInvalid(t *testing.T) {
	t.Parallel()
	if _, err := canonical.Canonical(make(chan int)); !errors.Is(err, canonical.ErrInvalid) {
		t.Fatalf("got %v", err)
	}
}
