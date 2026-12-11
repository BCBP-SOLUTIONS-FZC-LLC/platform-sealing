package sealerr

import (
	"errors"
	"strings"
)

// Error kinds (LLD §17.1). Callers test with errors.Is, for example
// errors.Is(err, sealerr.ErrSealingUnavailable). The library never returns an
// HTTP status.
var (
	// ErrSealingUnavailable: OpenBao unreachable or refusing, an unversioned
	// signature, a wrong key type, no chain, or a sealing certificate that is
	// expired or untrusted. Retryable as a whole operation.
	ErrSealingUnavailable = errors.New("platform-sealing: sealing unavailable")

	// ErrTimestampUnavailable: the timestamp service is unreachable or its
	// reply was refused (not granted, imprint, nonce, policy, skew, chain or
	// EKU). Retryable as a whole operation.
	ErrTimestampUnavailable = errors.New("platform-sealing: timestamp unavailable")

	// ErrRevocationUnavailable: the augmentation service is unreachable or
	// could not obtain OCSP or CRL evidence (§7.5.4). Retryable as a whole
	// operation.
	ErrRevocationUnavailable = errors.New("platform-sealing: revocation evidence unavailable")

	// ErrInvalidInput: a bad or oversized PDF, a recovered pdfsign panic, a
	// bad mark image, an un-marshalable value, an integer outside ±2^53, a
	// wrong digest length, an over-long field, or an unknown seal version or
	// TSA profile. Not retryable.
	ErrInvalidInput = errors.New("platform-sealing: invalid input")

	// ErrVerification: Verify, VerifyAnchor or VerifyPDF found a mismatch.
	// Always carried by a *VerifyError with a Reason. Not retryable, except
	// for ReasonKeyUnavailable, which is an outage.
	ErrVerification = errors.New("platform-sealing: verification failed")

	// ErrConfig: a constructor or loader was given bad configuration. Not
	// retryable; a startup failure (SL-INV-3).
	ErrConfig = errors.New("platform-sealing: invalid configuration")
)

// Error carries one of the kinds above with a bounded Reason (§11.2) and the
// underlying cause. It is what every non-verification failure returns, so a
// caller can both test the kind with errors.Is and read the Reason for
// metrics. Verification failures use *VerifyError instead.
//
// The text of a cause is for logs only and is never user-facing. A cause must
// never contain a signature, token, key or PDF byte (§10.3).
type Error struct {
	Kind   error  // one of the Err* kinds
	Reason string // one of the Reason* constants, or ""
	Err    error  // underlying cause, may be nil
}

// New returns an *Error of the given kind. reason should be one of the
// Reason* constants; cause may be nil.
func New(kind error, reason string, cause error) *Error {
	return &Error{Kind: kind, Reason: reason, Err: cause}
}

// Error implements the error interface.
func (e *Error) Error() string {
	var b strings.Builder
	if e.Kind != nil {
		b.WriteString(e.Kind.Error())
	}
	if e.Reason != "" {
		b.WriteString(" (reason=")
		b.WriteString(e.Reason)
		b.WriteString(")")
	}
	if e.Err != nil {
		b.WriteString(": ")
		b.WriteString(e.Err.Error())
	}
	return b.String()
}

// Unwrap returns the kind and the cause, so errors.Is matches either and a
// wrapped context.DeadlineExceeded or context.Canceled stays visible (§5.1).
func (e *Error) Unwrap() []error {
	return nonNil(e.Kind, e.Err)
}

// VerifyError is the error of every verification failure (§17.1). It matches
// ErrVerification and its underlying cause with errors.Is.
type VerifyError struct {
	// Reason is one of hash_mismatch, signature_invalid, imprint_mismatch,
	// token_untrusted, cert_untrusted, cert_revoked, revocation_missing,
	// key_unavailable (see the Reason* constants).
	Reason string
	// Err is the underlying cause, may be nil.
	Err error
}

// Error implements the error interface.
func (e *VerifyError) Error() string {
	s := ErrVerification.Error() + " (reason=" + e.Reason + ")"
	if e.Err != nil {
		s += ": " + e.Err.Error()
	}
	return s
}

// Unwrap returns ErrVerification and the cause (§17.1).
func (e *VerifyError) Unwrap() []error {
	return nonNil(ErrVerification, e.Err)
}

// ReasonOf returns the bounded reason carried by err (an *Error or a
// *VerifyError anywhere in its chain), or "" when it carries none.
func ReasonOf(err error) string {
	if ve, ok := errors.AsType[*VerifyError](err); ok {
		return ve.Reason
	}
	if e, ok := errors.AsType[*Error](err); ok {
		return e.Reason
	}
	return ""
}

// IsRetryable reports whether the caller may retry the whole operation:
// the three *Unavailable kinds, and a verification failure whose reason is
// ReasonKeyUnavailable (an outage, not tampering). The one exception is an
// ErrSealingUnavailable with ReasonAugmentInvalid: the augmenter refused the
// PDF (bad_input, including 413) or returned output that failed the checks, and
// the same request would be refused again (LLD §16: "no retry").
func IsRetryable(err error) bool {
	switch {
	case errors.Is(err, ErrSealingUnavailable):
		return ReasonOf(err) != ReasonAugmentInvalid
	case errors.Is(err, ErrTimestampUnavailable),
		errors.Is(err, ErrRevocationUnavailable):
		return true
	case errors.Is(err, ErrVerification):
		return ReasonOf(err) == ReasonKeyUnavailable
	}
	return false
}

func nonNil(errs ...error) []error {
	out := make([]error, 0, len(errs))
	for _, e := range errs {
		if e != nil {
			out = append(out, e)
		}
	}
	return out
}
