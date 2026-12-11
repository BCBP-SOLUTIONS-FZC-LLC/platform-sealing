#!/usr/bin/env bash
# Consumer smoke test: a throwaway module outside this one imports the public
# packages, the way an adopter does, builds them and checks that the
# constructors fail closed on an empty configuration. It catches what the
# in-module tests cannot: a pkg/ signature that needs internal/, a broken
# go.mod, a missing export, or a build that only works from inside the repo.
#
# Needs GOPRIVATE and git credentials for the private modules (the workflow
# sets them; locally, your own).
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mod="github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing"
go_version="$(awk '/^go /{print $2}' "$root/go.mod")"

cd "$work"
cat > go.mod <<MOD
module example.com/consumer

go ${go_version}

require ${mod} v0.0.0

replace ${mod} => ${root}
MOD

cat > consumer_test.go <<'GO'
package consumer

import (
	"errors"
	"testing"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/augment"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/config"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/pades"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/seal"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealtest"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/transit"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/trust"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/tsa"
)

func TestPublicAPIFromOutsideTheModule(t *testing.T) {
	// Canonical bytes are RFC 8785: sorted keys, no spaces.
	b, err := seal.Canonical(map[string]any{"b": 1, "a": "x"})
	if err != nil || string(b) != `{"a":"x","b":1}` {
		t.Fatalf("Canonical: %q %v", b, err)
	}

	// Every constructor fails closed, with ErrConfig, on an empty configuration.
	if _, err := config.FromLookup(func(string) (string, bool) { return "", false }); !errors.Is(err, sealerr.ErrConfig) {
		t.Errorf("config.FromLookup: %v", err)
	}
	if _, err := transit.New(transit.Config{}); !errors.Is(err, sealerr.ErrConfig) {
		t.Errorf("transit.New: %v", err)
	}
	if _, err := tsa.New(tsa.Config{}); !errors.Is(err, sealerr.ErrConfig) {
		t.Errorf("tsa.New: %v", err)
	}
	if _, err := augment.New(augment.Config{}); !errors.Is(err, sealerr.ErrConfig) {
		t.Errorf("augment.New: %v", err)
	}
	if _, err := pades.New(nil, nil, nil, pades.Config{}); !errors.Is(err, sealerr.ErrConfig) {
		t.Errorf("pades.New: %v", err)
	}
	if _, err := seal.NewRecordSealer(nil, nil); !errors.Is(err, sealerr.ErrConfig) {
		t.Errorf("seal.NewRecordSealer: %v", err)
	}
	if _, err := seal.NewVerifier(nil, seal.VerifyOptions{}); !errors.Is(err, sealerr.ErrConfig) {
		t.Errorf("seal.NewVerifier: %v", err)
	}

	// The test helpers work for an adopter's own tests, and a bundle is a pkg/ type.
	ca := sealtest.NewCA(t)
	var _ *trust.Bundle = ca.SigningBundle
	if ca.SigningBundle == nil || ca.TSABundle == nil {
		t.Fatal("sealtest.NewCA returned no bundles")
	}
}
GO

go mod tidy
go vet ./...
go test -count=1 ./...
echo "consumer-smoke: the public API builds and fails closed from outside the module"
