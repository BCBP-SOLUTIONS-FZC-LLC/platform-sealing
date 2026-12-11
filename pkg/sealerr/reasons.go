package sealerr

// Bounded reason values (LLD §11.2). They are metric label values and
// VerifyError reasons, so the set is closed: no tenant id, key name or tender
// id is ever a reason.
const (
	// ReasonKeyService: OpenBao refused or was unreachable.
	ReasonKeyService = "key_service"
	// ReasonNoChain: no key version has a valid chain in KV (§7.2).
	ReasonNoChain = "no_chain"
	// ReasonCertExpired: the sealing certificate is outside its validity.
	ReasonCertExpired = "cert_expired"
	// ReasonCertUntrusted: a certificate does not chain to the bundle.
	ReasonCertUntrusted = "cert_untrusted"
	// ReasonCertRevoked: a certificate in either chain is revoked or unknown.
	ReasonCertRevoked = "cert_revoked"
	// ReasonRevocationUnavailable: no OCSP or CRL evidence could be obtained.
	ReasonRevocationUnavailable = "revocation_unavailable"
	// ReasonRevocationMissing: the DSS lacks evidence for a certificate.
	ReasonRevocationMissing = "revocation_missing"
	// ReasonAugmenterUnavailable: the augmentation service is unreachable.
	ReasonAugmenterUnavailable = "augmenter_unavailable"
	// ReasonAugmentInvalid: the augmenter output failed the §7.5.4 checks.
	ReasonAugmentInvalid = "augment_invalid"
	// ReasonTimestampUnreachable: the timestamp service is unreachable.
	ReasonTimestampUnreachable = "timestamp_unreachable"
	// ReasonTimestampRefused: not granted, or imprint, nonce, policy or skew wrong.
	ReasonTimestampRefused = "timestamp_refused"
	// ReasonTimestampUntrusted: the token's chain or EKU is untrusted.
	ReasonTimestampUntrusted = "timestamp_untrusted"
	// ReasonInvalidInput: the caller's input was rejected.
	ReasonInvalidInput = "invalid_input"
	// ReasonTimeout: the context deadline ended the call.
	ReasonTimeout = "timeout"
	// ReasonCanceled: the context was cancelled.
	ReasonCanceled = "canceled"

	// ReasonHashMismatch: Seal.Hash is not SHA-256 of Seal.Canonical.
	ReasonHashMismatch = "hash_mismatch"
	// ReasonSignatureInvalid: the signature does not verify against the key.
	ReasonSignatureInvalid = "signature_invalid"
	// ReasonImprintMismatch: the token's imprint is not the expected digest.
	ReasonImprintMismatch = "imprint_mismatch"
	// ReasonTokenUntrusted: the token does not chain to the timestamp bundle.
	ReasonTokenUntrusted = "token_untrusted"
	// ReasonKeyUnavailable: the public key could not be read. An outage, not
	// tampering: retry later.
	ReasonKeyUnavailable = "key_unavailable"
)
