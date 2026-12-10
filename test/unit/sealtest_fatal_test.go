package unit

import (
	"testing"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/core/digest"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealtest"
)

// failTB turns a helper's Fatal into a panic that fatalled recovers, so the
// helpers' own misuse guards can be checked. Everything else (Cleanup,
// TempDir) goes to the real test.
type failTB struct{ testing.TB }

type fatalSentinel struct{}

func (failTB) Helper()               {}
func (failTB) Fatalf(string, ...any) { panic(fatalSentinel{}) }
func (failTB) Fatal(...any)          { panic(fatalSentinel{}) }

// fatalled runs fn with the double and reports whether a helper called Fatal.
func fatalled(t *testing.T, fn func(tb testing.TB)) (failed bool) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(fatalSentinel); !ok {
				panic(r)
			}
			failed = true
		}
	}()
	fn(failTB{t})
	return false
}

// A test that asks the fakes for something that cannot exist fails loudly
// instead of returning a zero value.
func TestSealtest_MisuseFailsTheTest(t *testing.T) {
	t.Parallel()
	ca := sealtest.NewCA(t)
	d := digest.SHA256([]byte("x"))

	for name, fn := range map[string]func(tb testing.TB){
		"PublicKey of a version that does not exist": func(tb testing.TB) {
			sealtest.NewTransit(tb, ca).PublicKey(tenantA, 5)
		},
		"PublicKey of version 0": func(tb testing.TB) {
			sealtest.NewTransit(tb, ca).PublicKey(tenantA, 0)
		},
		"WriteChain of a version that does not exist": func(tb testing.TB) {
			sealtest.NewTransit(tb, ca).WriteChain(tenantA, 7, sealtest.ChainOptions{})
		},
		"Stamp with an invalid policy OID": func(tb testing.TB) {
			tsa := sealtest.NewTSA(tb, ca)
			tsa.Policy = "not.an.oid"
			tsa.Stamp(tb, d[:])
		},
	} {
		if !fatalled(t, fn) {
			t.Errorf("%s did not fail the test", name)
		}
	}
	// And a correct call does not.
	if fatalled(t, func(tb testing.TB) { sealtest.NewTransit(tb, ca).PublicKey(tenantA, 1) }) {
		t.Error("a valid call failed")
	}
}
