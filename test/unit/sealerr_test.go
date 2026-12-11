package unit

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
)

func TestSealerr_KindsAreDistinct(t *testing.T) {
	t.Parallel()
	kinds := []error{
		sealerr.ErrSealingUnavailable, sealerr.ErrTimestampUnavailable, sealerr.ErrRevocationUnavailable,
		sealerr.ErrInvalidInput, sealerr.ErrVerification, sealerr.ErrConfig,
	}
	for i, a := range kinds {
		for j, b := range kinds {
			if (i == j) != errors.Is(a, b) {
				t.Errorf("errors.Is(%v, %v) = %v", a, b, errors.Is(a, b))
			}
		}
	}
}

func TestSealerr_ErrorWrapsKindAndCause(t *testing.T) {
	t.Parallel()
	cause := fmt.Errorf("dial: %w", context.DeadlineExceeded)
	err := error(sealerr.New(sealerr.ErrSealingUnavailable, sealerr.ReasonTimeout, cause))

	if !errors.Is(err, sealerr.ErrSealingUnavailable) {
		t.Error("kind not matched")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Error("ctx.Err() not visible through the chain (LLD §5.1)")
	}
	if errors.Is(err, sealerr.ErrTimestampUnavailable) {
		t.Error("matches the wrong kind")
	}
	if got := sealerr.ReasonOf(err); got != "timeout" {
		t.Errorf("reason = %q", got)
	}
	for _, want := range []string{"sealing unavailable", "reason=timeout", "dial"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q missing from %q", want, err.Error())
		}
	}

	// Reason and cause are optional; an empty Error is still printable.
	if s := sealerr.New(sealerr.ErrConfig, "", nil).Error(); s != sealerr.ErrConfig.Error() {
		t.Errorf("unexpected text %q", s)
	}
	if s := (&sealerr.Error{}).Error(); s != "" {
		t.Errorf("zero Error() = %q", s)
	}
	if n := len((&sealerr.Error{}).Unwrap()); n != 0 {
		t.Errorf("zero Unwrap() has %d errors", n)
	}
}

func TestSealerr_VerifyError(t *testing.T) {
	t.Parallel()
	cause := errors.New("ecdsa: bad r,s")
	err := error(&sealerr.VerifyError{Reason: sealerr.ReasonSignatureInvalid, Err: cause})

	if !errors.Is(err, sealerr.ErrVerification) || !errors.Is(err, cause) {
		t.Fatal("VerifyError must match ErrVerification and its cause (§17.1)")
	}
	if ve, ok := errors.AsType[*sealerr.VerifyError](fmt.Errorf("wrapped: %w", err)); !ok || ve.Reason != "signature_invalid" {
		t.Fatalf("errors.As failed: %v %v", ve, ok)
	}
	if !strings.Contains(err.Error(), "signature_invalid") || !strings.Contains(err.Error(), "bad r,s") {
		t.Errorf("text = %q", err.Error())
	}
	if got := sealerr.ReasonOf(err); got != "signature_invalid" {
		t.Errorf("ReasonOf = %q", got)
	}

	noCause := &sealerr.VerifyError{Reason: sealerr.ReasonHashMismatch}
	if want := sealerr.ErrVerification.Error() + " (reason=hash_mismatch)"; noCause.Error() != want {
		t.Errorf("text with no cause = %q, want %q", noCause.Error(), want)
	}
	if u := noCause.Unwrap(); len(u) != 1 || !errors.Is(u[0], sealerr.ErrVerification) {
		t.Errorf("Unwrap = %v", u)
	}
}

func TestSealerr_ReasonOfNone(t *testing.T) {
	t.Parallel()
	if got := sealerr.ReasonOf(errors.New("plain")); got != "" {
		t.Errorf("ReasonOf(plain) = %q", got)
	}
	if got := sealerr.ReasonOf(nil); got != "" {
		t.Errorf("ReasonOf(nil) = %q", got)
	}
}

// TestVerify_OutageIsNotTamper pins the error-model half of the LLD §14.5
// test: key_unavailable is retryable and distinct from signature_invalid.
func TestVerify_OutageIsNotTamper(t *testing.T) {
	t.Parallel()
	outage := &sealerr.VerifyError{Reason: sealerr.ReasonKeyUnavailable, Err: errors.New("openbao down")}
	tamper := &sealerr.VerifyError{Reason: sealerr.ReasonSignatureInvalid}
	if !sealerr.IsRetryable(outage) {
		t.Error("key_unavailable must be retryable")
	}
	if sealerr.IsRetryable(tamper) {
		t.Error("signature_invalid must not be retryable")
	}
	if sealerr.ReasonOf(outage) == sealerr.ReasonOf(tamper) {
		t.Error("outage and tamper share a reason")
	}
}

func TestSealerr_IsRetryable(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"sealing unavailable", sealerr.New(sealerr.ErrSealingUnavailable, sealerr.ReasonKeyService, nil), true},
		{"augment invalid is not retried", sealerr.New(sealerr.ErrSealingUnavailable, sealerr.ReasonAugmentInvalid, nil), false},
		{"timestamp unavailable", sealerr.New(sealerr.ErrTimestampUnavailable, sealerr.ReasonTimestampUnreachable, nil), true},
		{"revocation unavailable", sealerr.New(sealerr.ErrRevocationUnavailable, sealerr.ReasonAugmenterUnavailable, nil), true},
		{"invalid input", sealerr.New(sealerr.ErrInvalidInput, sealerr.ReasonInvalidInput, nil), false},
		{"config", sealerr.New(sealerr.ErrConfig, "", nil), false},
		{"verification", &sealerr.VerifyError{Reason: sealerr.ReasonHashMismatch}, false},
		{"unrelated", errors.New("x"), false},
		{"nil", nil, false},
	}
	for _, tc := range tests {
		if got := sealerr.IsRetryable(tc.err); got != tc.want {
			t.Errorf("%s: IsRetryable = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// The reason constants are metric label values: they must stay the closed set
// of LLD §11.2, lower snake case.
func TestSealerr_ReasonsAreBounded(t *testing.T) {
	t.Parallel()
	want := map[string]bool{
		"key_service": true, "no_chain": true, "cert_expired": true, "cert_untrusted": true, "cert_revoked": true,
		"revocation_unavailable": true, "revocation_missing": true, "augmenter_unavailable": true, "augment_invalid": true,
		"timestamp_unreachable": true, "timestamp_refused": true, "timestamp_untrusted": true, "invalid_input": true,
		"timeout": true, "canceled": true, "hash_mismatch": true, "signature_invalid": true, "imprint_mismatch": true,
		"token_untrusted": true, "key_unavailable": true,
	}
	got := []string{
		sealerr.ReasonKeyService, sealerr.ReasonNoChain, sealerr.ReasonCertExpired, sealerr.ReasonCertUntrusted,
		sealerr.ReasonCertRevoked, sealerr.ReasonRevocationUnavailable, sealerr.ReasonRevocationMissing,
		sealerr.ReasonAugmenterUnavailable, sealerr.ReasonAugmentInvalid, sealerr.ReasonTimestampUnreachable,
		sealerr.ReasonTimestampRefused, sealerr.ReasonTimestampUntrusted, sealerr.ReasonInvalidInput, sealerr.ReasonTimeout,
		sealerr.ReasonCanceled, sealerr.ReasonHashMismatch, sealerr.ReasonSignatureInvalid, sealerr.ReasonImprintMismatch,
		sealerr.ReasonTokenUntrusted, sealerr.ReasonKeyUnavailable,
	}
	if len(got) != len(want) {
		t.Fatalf("%d reasons, want %d", len(got), len(want))
	}
	for _, r := range got {
		if !want[r] {
			t.Errorf("unexpected reason %q", r)
		}
	}
}
