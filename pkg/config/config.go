// Package config reads library configuration from the environment (LLD §12).
//
// It is an optional convenience: the library takes explicit Config structs, and
// FromEnv only fills them from the variable names Tender already uses plus the
// proposed ones of §12, so an adopter can keep its names.
package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/augment"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/pades"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/seal"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/transit"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/trust"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/tsa"
)

// Settings is everything FromEnv fills. The constructors validate it: FromEnv
// checks only that values parse and that what §12 marks required is present.
type Settings struct {
	Transit transit.Config
	TSA     tsa.Config
	Augment augment.Config
	// Pades is the PDF sealer's Config; PadesOptions carries the size limits.
	Pades        pades.Config
	PadesOptions []pades.Option
	// Verify is the PDF verifier's options (timestamp trust, signing bundle).
	Verify pades.VerifyOptions
	// TSATrust is the record verifier's timestamp trust, the same value as
	// Verify.TSA.
	TSATrust map[seal.TSAProfile]seal.TSATrust
	// Warnings lists deprecated variables that were used. The library does not
	// log them itself: the caller does, with its own logger.
	Warnings []string
}

// FromEnv reads the process environment. See FromLookup.
func FromEnv() (*Settings, error) {
	return FromLookup(os.LookupEnv)
}

// FromLookup is FromEnv over any variable source. A variable that is set and
// empty counts as unset. An error is ErrConfig and names the variable, never
// its value.
func FromLookup(lookup func(string) (string, bool)) (*Settings, error) {
	r := &reader{lookup: lookup}
	s := &Settings{}

	s.Transit = transit.Config{
		Addr:               r.str("OPENBAO_ADDR"),
		CAFile:             r.str("OPENBAO_CA_FILE"),
		Mount:              r.str("TRANSIT_MOUNT"),
		SealingKeyTemplate: r.str("TRANSIT_SEALING_KEY_TEMPLATE"),
		ChainPathTemplate:  r.str("TRANSIT_SEALING_CHAIN_PATH_TEMPLATE"),
		AuthRole:           r.str("OPENBAO_AUTH_ROLE"),
		TokenFile:          r.str("OPENBAO_TOKEN_FILE"),
		Timeout:            r.duration("TRANSIT_TIMEOUT"),
		Retries:            r.integer("TRANSIT_RETRIES"),
	}

	url, mesh, policy := r.str("TSA_URL"), r.boolean("TSA_MESH_MTLS"), r.str("TSA_POLICY_OID")
	skew := r.duration("TSA_MAX_CLOCK_SKEW")
	s.TSA = tsa.Config{
		URL: url, MeshMTLS: mesh, PolicyOID: policy, MaxClockSkew: skew,
		Timeout: r.duration("TSA_TIMEOUT"), Retries: r.integer("TSA_RETRIES"),
	}

	s.Augment = augment.Config{
		URL: r.str("AUGMENTER_URL"), MeshMTLS: r.boolean("AUGMENTER_MESH_MTLS"),
		Timeout: r.duration("AUGMENTER_TIMEOUT"), Retries: r.integer("AUGMENTER_RETRIES"),
		// The augmenter's own limit (its AUGMENTER_MAX_PDF_BYTES): SealPDF refuses a larger
		// PDF before signing or timestamping it.
		MaxBytes: int64(r.integer("AUGMENTER_MAX_PDF_BYTES")),
	}
	if s.Augment.URL == "" {
		r.fail("AUGMENTER_URL", "is required")
	}

	tsaRoots, tsaInter := r.str("TSA_TRUST_BUNDLE_ROOTS_FILE"), r.str("TSA_TRUST_BUNDLE_INTERMEDIATES_FILE")
	if legacy := r.str("TSA_TRUST_BUNDLE_FILE"); legacy != "" {
		if tsaRoots == "" {
			tsaRoots = legacy
			s.Warnings = append(s.Warnings, "TSA_TRUST_BUNDLE_FILE is deprecated: use TSA_TRUST_BUNDLE_ROOTS_FILE and TSA_TRUST_BUNDLE_INTERMEDIATES_FILE")
		} else {
			s.Warnings = append(s.Warnings, "TSA_TRUST_BUNDLE_FILE is ignored: TSA_TRUST_BUNDLE_ROOTS_FILE is set")
		}
	}
	var tsaBundle, sealBundle *trust.Bundle
	if tsaRoots == "" {
		r.fail("TSA_TRUST_BUNDLE_ROOTS_FILE", "is required")
	} else {
		tsaBundle = r.bundle("TSA_TRUST_BUNDLE_ROOTS_FILE", tsaRoots, tsaInter)
	}
	allowNoSigning := r.boolean("SEALING_ALLOW_NO_SIGNING_BUNDLE")
	if roots := r.str("SEALING_TRUST_BUNDLE_ROOTS_FILE"); roots != "" {
		sealBundle = r.bundle("SEALING_TRUST_BUNDLE_ROOTS_FILE", roots, r.str("SEALING_TRUST_BUNDLE_INTERMEDIATES_FILE"))
	} else if !allowNoSigning {
		r.fail("SEALING_TRUST_BUNDLE_ROOTS_FILE", "is required (SEALING_ALLOW_NO_SIGNING_BUNDLE=true is for local development only)")
	}
	if sealBundle != nil && allowNoSigning {
		s.Warnings = append(s.Warnings, "SEALING_ALLOW_NO_SIGNING_BUNDLE is ignored: SEALING_TRUST_BUNDLE_ROOTS_FILE is set")
	} else if allowNoSigning {
		s.Warnings = append(s.Warnings, "SEALING_ALLOW_NO_SIGNING_BUNDLE is set: the signer chain of a seal is not checked (local development only)")
	}
	s.TSA.Bundle = tsaBundle

	oids := []string{}
	if policy != "" {
		oids = append(oids, policy)
	}
	for _, o := range strings.Split(r.str("TSA_PREVIOUS_POLICY_OIDS"), ",") {
		if o = strings.TrimSpace(o); o != "" {
			oids = append(oids, o)
		}
	}
	if tsaBundle != nil {
		s.TSATrust = map[seal.TSAProfile]seal.TSATrust{seal.TSAPlatform: {Bundle: tsaBundle, PolicyOIDs: oids}}
	}
	s.Verify = pades.VerifyOptions{TSA: s.TSATrust, SigningBundle: sealBundle, AllowNoSigningBundle: allowNoSigning}

	s.Pades = pades.Config{
		TSAURL: url, TSAMeshMTLS: mesh, TSAPolicyOID: policy, TSABundle: tsaBundle, SigningBundle: sealBundle, AllowNoSigningBundle: allowNoSigning,
		MaxClockSkew: skew, SealTimeout: r.duration("SEALING_SEAL_TIMEOUT"),
	}
	if n := r.integer("SEALING_MAX_PDF_BYTES"); n != 0 {
		s.PadesOptions = append(s.PadesOptions, pades.WithMaxPDFSize(n))
	}
	if n := r.integer("SEALING_MAX_CONCURRENT_SEALS"); n != 0 {
		s.PadesOptions = append(s.PadesOptions, pades.WithMaxConcurrentSeals(n))
	}
	if n := r.integer("SEALING_MAX_MARK_BYTES"); n != 0 {
		s.PadesOptions = append(s.PadesOptions, pades.WithMaxMarkSize(n))
	}
	if n := r.integer("SEALING_FIELD_LIMIT_BYTES"); n != 0 {
		s.PadesOptions = append(s.PadesOptions, pades.WithFieldLimit(n))
	}

	if len(r.errs) > 0 {
		return nil, sealerr.New(sealerr.ErrConfig, "", fmt.Errorf("config: %w", errors.Join(r.errs...)))
	}
	return s, nil
}

type reader struct {
	lookup func(string) (string, bool)
	errs   []error
}

func (r *reader) fail(name, why string) {
	r.errs = append(r.errs, fmt.Errorf("%s %s", name, why))
}

func (r *reader) str(name string) string {
	v, _ := r.lookup(name)
	return strings.TrimSpace(v)
}

func (r *reader) boolean(name string) bool {
	v := r.str(name)
	if v == "" {
		return false
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		r.fail(name, "is not a boolean")
	}
	return b
}

func (r *reader) integer(name string) int {
	v := r.str(name)
	if v == "" {
		return 0
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		r.fail(name, "is not an integer")
	}
	return n
}

func (r *reader) duration(name string) time.Duration {
	v := r.str(name)
	if v == "" {
		return 0
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		r.fail(name, "is not a duration such as 2s")
	}
	return d
}

func (r *reader) bundle(name, roots, inter string) *trust.Bundle {
	b, err := trust.LoadBundle(roots, inter)
	if err != nil {
		r.errs = append(r.errs, fmt.Errorf("%s: %w", name, err))
		return nil
	}
	return b
}
