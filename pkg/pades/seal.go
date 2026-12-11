package pades

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/adapter/metrics"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/adapter/pdf"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/adapter/transit"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/internal/core/verify"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/seal"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/trust"
)

// The mark geometry is fixed: it is part of the sealed format and of byte
// compatibility with Tender (SL-INV-7, SL-P5). It is not configuration.
const (
	MarkX      = 360.0 // PDF points, on the last page
	MarkY      = 36.0
	MarkWidth  = 200.0
	MarkHeight = 70.0
)

const (
	defaultSealTimeout = 12 * time.Second
	defaultSkew        = 5 * time.Minute
	defaultReason      = "approved"
)

// Config configures a PDFSealer (LLD §5.5).
type Config struct {
	// SealTimeout bounds a whole seal, B-LT augmentation included; 0 means 12 s.
	SealTimeout time.Duration
	// TSAURL is where pdfsign sends its RFC 3161 request.
	TSAURL string
	// TSAMeshMTLS has the meaning of tsa.Config.MeshMTLS (SL-D-8).
	TSAMeshMTLS bool
	// TSAPolicyOID is the Platform TSA policy, dotted: required (§7.3 rule 4).
	TSAPolicyOID string
	// TSABundle is the timestamp bundle (§4.4): required.
	TSABundle *trust.Bundle
	// SigningBundle is the signing bundle (§4.4). It is required unless
	// AllowNoSigningBundle is set.
	SigningBundle *trust.Bundle
	// AllowNoSigningBundle lets New accept a nil SigningBundle, in which case
	// the signer chain of a seal is not checked. For local development only: it
	// is never inferred from an address (delta #57).
	AllowNoSigningBundle bool
	// MaxClockSkew bounds the token's genTime against the local clock; 0 means 5 min.
	MaxClockSkew time.Duration
}

// Augmenter extends a B-T PDF to B-LT (SL-D-7). The default is pkg/augment. Its
// output is never trusted: SealPDF checks it (§7.5.4).
type Augmenter interface {
	Extend(ctx context.Context, pdf []byte) ([]byte, error)
}

// PDFSeal is the input of SealPDF (LLD §4.2).
type PDFSeal struct {
	// PDF is the unsigned PDF.
	PDF []byte
	// Mark is a PNG or JPEG for the visible mark; empty means no mark.
	Mark []byte
	// SignerName, Location and Reason go to the signature dictionary. Callers
	// pass opaque ids, never personal names. An empty Reason is "approved".
	SignerName, Location, Reason string
	// Attributes are canonicalised (RFC 8785) into Contact, which the signature
	// covers. An empty map writes no Contact.
	Attributes map[string]string
}

// PDFSealed is the result of SealPDF (LLD §4.2).
type PDFSealed struct {
	PDF        []byte
	KeyVersion int
	// SealedAt is local metadata, not authoritative: the embedded RFC 3161
	// timestamp is the time evidence.
	SealedAt   time.Time
	TSAProfile seal.TSAProfile
	// Level is always LevelBLT.
	Level Level
}

// PDFSealer seals PDFs with the tenant's sealing key (LLD §8.2). Safe for
// concurrent use.
type PDFSealer struct {
	signer seal.Signer
	chains seal.ChainSource
	aug    Augmenter
	cfg    Config
	tsa    verify.TokenTrust
	policy []int
	sign   *pdf.Trust
	opts   options
	slots  chan struct{} // nil: no concurrency limit
}

// New validates cfg and returns a PDFSealer (LLD §6.2 step 4). Every failure is
// sealerr.ErrConfig: a nil signer, chain source or augmenter; an unusable TSA
// URL (http needs TSAMeshMTLS unless the host is loopback); a missing timestamp
// bundle or policy OID, or one that does not parse; a negative duration; and a
// missing signing bundle unless AllowNoSigningBundle is set (delta #57).
func New(s seal.Signer, c seal.ChainSource, a Augmenter, cfg Config, opts ...Option) (*PDFSealer, error) {
	bad := func(format string, args ...any) (*PDFSealer, error) {
		return nil, sealerr.New(sealerr.ErrConfig, "", fmt.Errorf("pades: "+format, args...))
	}
	switch {
	case s == nil:
		return bad("nil Signer")
	case c == nil:
		return bad("nil ChainSource")
	case a == nil:
		return bad("nil Augmenter")
	}
	u, err := url.Parse(cfg.TSAURL)
	if err != nil || u.Host == "" || u.Hostname() == "" || u.User != nil {
		return bad("TSAURL is not an absolute URL without credentials")
	}
	local := loopback(u.Hostname())
	switch u.Scheme {
	case "https":
	case "http":
		if !cfg.TSAMeshMTLS && !local {
			return bad("an http TSAURL needs TSAMeshMTLS outside local environments")
		}
	default:
		return bad("TSAURL scheme %q", u.Scheme)
	}
	if cfg.TSABundle == nil || cfg.TSABundle.Roots == nil {
		return bad("the timestamp bundle is missing or has no roots")
	}
	if cfg.SealTimeout < 0 || cfg.MaxClockSkew < 0 {
		return bad("negative SealTimeout or MaxClockSkew")
	}
	if cfg.TSAPolicyOID == "" {
		return bad("TSAPolicyOID is required")
	}
	oid, err := verify.ParseOID(cfg.TSAPolicyOID)
	if err != nil {
		return bad("TSAPolicyOID: %v", err)
	}
	tt, err := verify.NewTokenTrust(cfg.TSABundle.Roots, cfg.TSABundle.Intermediates, []string{cfg.TSAPolicyOID})
	if err != nil {
		return bad("%v", err)
	}
	p := &PDFSealer{signer: s, chains: c, aug: a, cfg: cfg, tsa: tt, policy: oid, opts: newOptions(opts)}
	if p.opts.maxSeals > 0 {
		p.slots = make(chan struct{}, p.opts.maxSeals)
	}
	switch {
	case cfg.SigningBundle != nil && cfg.SigningBundle.Roots == nil:
		return bad("the signing bundle has no roots")
	case cfg.SigningBundle != nil:
		p.sign = &pdf.Trust{Roots: cfg.SigningBundle.Roots, Intermediates: cfg.SigningBundle.Intermediates}
	case !cfg.AllowNoSigningBundle:
		return bad("a signing bundle is required (AllowNoSigningBundle is for local development only)")
	case p.opts.logger != nil:
		p.opts.logger.Warn("pades: no signing bundle: the signer chain of a seal is not checked (AllowNoSigningBundle)", nil)
	}
	if p.cfg.SealTimeout == 0 {
		p.cfg.SealTimeout = defaultSealTimeout
	}
	if p.cfg.MaxClockSkew == 0 {
		p.cfg.MaxClockSkew = defaultSkew
	}
	return p, nil
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func invalidInput(err error) error {
	return sealerr.New(sealerr.ErrInvalidInput, sealerr.ReasonInvalidInput, err)
}

// SealPDF signs in as a PAdES-B-LT PDF (LLD §8.2):
//
//  1. SealTimeout bounds the call;
//  2. the inputs are checked (§15.2) and the PDF is opened, so a bad input costs
//     no call to the key service;
//  3. the sealable version is chosen and pinned, SealedAt is recorded, and the
//     chain for it must certify the tenant's key, be valid now and chain to the
//     signing bundle (SL-INV-9);
//  4. pdfsign signs with that version, with pdfsign's own timestamp request;
//  5. the timestamp in the written PDF is re-verified here (§8.2 step 9);
//  6. the augmenter extends it to B-LT, and its output is accepted only after
//     the checks of §7.5.4 (SL-INV-13).
//
// Any failure returns an error and the zero PDFSealed (SL-INV-2). Errors:
// ErrInvalidInput; ErrSealingUnavailable (key service, chain, augmenter output,
// a revoked signer chain); ErrTimestampUnavailable (a timestamp that did not
// verify, a revoked TSA chain); ErrRevocationUnavailable (no revocation
// evidence).
func (p *PDFSealer) SealPDF(ctx context.Context, tenant uuid.UUID, in PDFSeal) (out PDFSealed, err error) {
	ctx, call := metrics.Start(ctx, "pdf")
	defer func() { call.End(err) }()
	return p.sealPDF(ctx, tenant, in)
}

func (p *PDFSealer) sealPDF(ctx context.Context, tenant uuid.UUID, in PDFSeal) (PDFSealed, error) {
	ctx, cancel := context.WithTimeout(ctx, p.cfg.SealTimeout)
	defer cancel()

	// Inputs first.
	contact, reason, err := p.checkInput(in)
	if err != nil {
		return PDFSealed{}, err
	}
	if p.slots != nil {
		select {
		case p.slots <- struct{}{}:
			defer func() { <-p.slots }()
		case <-ctx.Done():
			return PDFSealed{}, p.classify(ctx, errors.New("pades: no free sealing slot"), sealerr.ErrSealingUnavailable, sealerr.ReasonTimeout)
		}
	}
	doc, err := pdf.Open(in.PDF)
	if err != nil {
		return PDFSealed{}, invalidInput(err)
	}

	// Steps 2, 2a and 3: pin the version, take SealedAt, check the chain.
	version, err := p.chains.SealableVersion(ctx, tenant)
	if err != nil {
		return PDFSealed{}, p.classify(ctx, err, sealerr.ErrSealingUnavailable, sealerr.ReasonKeyService)
	}
	if version < 1 {
		return PDFSealed{}, sealerr.New(sealerr.ErrSealingUnavailable, sealerr.ReasonNoChain, errors.New("pades: no sealable key version"))
	}
	metrics.KeyVersion(ctx, version)
	sealedAt := p.clock().Now().UTC()
	chain, err := p.chains.Chain(ctx, tenant, version)
	if err != nil {
		return PDFSealed{}, p.classify(ctx, err, sealerr.ErrSealingUnavailable, sealerr.ReasonNoChain)
	}
	pub, err := p.signer.PublicKey(ctx, tenant, version)
	if err != nil {
		return PDFSealed{}, p.classify(ctx, err, sealerr.ErrSealingUnavailable, sealerr.ReasonKeyService)
	}
	if err := p.checkChain(chain, pub, sealedAt); err != nil {
		return PDFSealed{}, err
	}

	// Steps 4 to 8: sign with the pinned version.
	signer := transit.NewKeySigner(ctx, pub, func(ctx context.Context, digest []byte) ([]byte, error) {
		sig, signed, err := p.signer.Sign(ctx, tenant, version, digest)
		if err != nil {
			return nil, p.classify(ctx, err, sealerr.ErrSealingUnavailable, sealerr.ReasonKeyService)
		}
		if signed != version {
			return nil, sealerr.New(sealerr.ErrSealingUnavailable, sealerr.ReasonKeyService,
				fmt.Errorf("pades: key version %d signed, version %d was pinned", signed, version))
		}
		return sig, nil
	})
	spec := pdf.Spec{
		Signer: signer, Leaf: chain[0], Chain: chain[1:],
		Name: in.SignerName, Location: in.Location, Reason: reason, Contact: contact, TSAURL: p.cfg.TSAURL,
	}
	if len(in.Mark) > 0 {
		spec.Mark = pdf.Mark{Image: in.Mark, X: MarkX, Y: MarkY, Width: MarkWidth, Height: MarkHeight}
	}
	bt, err := doc.Sign(ctx, spec)
	switch {
	case errors.Is(err, pdf.ErrSyntax):
		return PDFSealed{}, invalidInput(err)
	case err != nil:
		return PDFSealed{}, err
	}

	// Step 9.
	if err := p.checkTimestamp(bt); err != nil {
		return PDFSealed{}, err
	}

	// Steps 10 and 11.
	ltpdf, err := p.aug.Extend(ctx, bt)
	if err != nil {
		return PDFSealed{}, p.classify(ctx, err, sealerr.ErrRevocationUnavailable, sealerr.ReasonAugmenterUnavailable)
	}
	if err := p.accept(ctx, tenant, version, pub, bt, ltpdf); err != nil {
		return PDFSealed{}, err
	}

	return PDFSealed{PDF: ltpdf, KeyVersion: version, SealedAt: sealedAt, TSAProfile: seal.TSAPlatform, Level: LevelBLT}, nil
}

// signedHeadroom is what signing adds to a PDF besides the mark: the signature
// dictionary, the CMS with its certificates and the timestamp token, the field
// and the cross-reference section. The signed revision of a plain PDF is about
// 25 KiB.
const signedHeadroom = 128 << 10

// checkInput applies the limits of §8.2 step 5 and returns the Contact text and
// the Reason to write.
func (p *PDFSealer) checkInput(in PDFSeal) (contact, reason string, err error) {
	switch {
	case len(in.PDF) == 0:
		return "", "", invalidInput(errors.New("pades: empty PDF"))
	case len(in.PDF) > p.opts.maxPDF:
		return "", "", invalidInput(fmt.Errorf("pades: PDF is %d bytes, over the %d limit", len(in.PDF), p.opts.maxPDF))
	}
	if lim, ok := p.aug.(interface{ MaxRequestBytes() int64 }); ok {
		// The B-T PDF is the input plus the signature, the timestamp and the mark.
		if need := int64(len(in.PDF)) + int64(len(in.Mark)) + signedHeadroom; need > lim.MaxRequestBytes() {
			return "", "", invalidInput(fmt.Errorf("pades: the PDF would be about %d bytes signed, over the augmenter's %d limit", need, lim.MaxRequestBytes()))
		}
	}
	if len(in.Mark) > 0 {
		if err := pdf.CheckMark(in.Mark, p.opts.maxMark); err != nil {
			return "", "", invalidInput(err)
		}
	}
	reason = in.Reason
	if reason == "" {
		reason = defaultReason
	}
	for name, v := range map[string]string{"SignerName": in.SignerName, "Location": in.Location, "Reason": reason} {
		if err := p.checkField(name, v); err != nil {
			return "", "", err
		}
	}
	for k, v := range in.Attributes {
		if err := p.checkField("an Attributes key", k); err != nil {
			return "", "", err
		}
		if err := p.checkField("an Attributes value", v); err != nil {
			return "", "", err
		}
	}
	if len(in.Attributes) > 0 {
		b, err := seal.Canonical(in.Attributes)
		if err != nil {
			return "", "", err
		}
		contact = string(b)
	}
	return contact, reason, nil
}

// checkField refuses a value that is too long, not UTF-8 or holds a control
// character (§15.2).
func (p *PDFSealer) checkField(what, v string) error {
	if len(v) > p.opts.fieldLimit {
		return invalidInput(fmt.Errorf("pades: %s is %d bytes, over the %d limit", what, len(v), p.opts.fieldLimit))
	}
	if !utf8.ValidString(v) {
		return invalidInput(fmt.Errorf("pades: %s is not valid UTF-8", what))
	}
	for _, r := range v {
		if unicode.IsControl(r) {
			return invalidInput(fmt.Errorf("pades: %s holds a control character", what))
		}
	}
	return nil
}

// checkChain applies §7.2 and §8.2 step 3 to the chain the source returned: the
// leaf certifies the tenant's key for the pinned version, is valid at now and
// chains to the signing bundle. The key source does these checks itself; they
// are repeated here because a ChainSource is an interface and SL-INV-9 must not
// depend on its implementation.
func (p *PDFSealer) checkChain(chain []*x509.Certificate, pub crypto.PublicKey, now time.Time) error {
	fail := func(reason string, err error) error { return sealerr.New(sealerr.ErrSealingUnavailable, reason, err) }
	if len(chain) == 0 || chain[0] == nil {
		return fail(sealerr.ReasonNoChain, errors.New("pades: the chain source returned no certificate"))
	}
	leaf := chain[0]
	want, ok := pub.(*ecdsa.PublicKey)
	have, ok2 := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || !ok2 || want.Curve != elliptic.P256() || !want.Equal(have) {
		return fail(sealerr.ReasonNoChain, errors.New("pades: the leaf certificate does not certify the tenant key"))
	}
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return fail(sealerr.ReasonCertExpired, errors.New("pades: the sealing certificate is outside its validity"))
	}
	if err := verify.CheckSealingLeaf(leaf); err != nil {
		return fail(sealerr.ReasonCertUntrusted, err)
	}
	if p.sign != nil {
		if err := pdf.CheckSignerChain(leaf, *p.sign, chain[1:], now); err != nil {
			return fail(sealerr.ReasonCertUntrusted, err)
		}
	}
	return nil
}

// checkTimestamp is §8.2 step 9: the written PDF must carry exactly one
// signature with exactly one time-stamp token that covers SHA-256 of the
// signature value, chains to the timestamp bundle with the critical EKU and
// meets the profile of §7.3 rule 4. It is what makes pdfsign's own timestamp
// request trustworthy.
func (p *PDFSealer) checkTimestamp(bt []byte) error {
	refused := func(reason string, err error) error {
		return sealerr.New(sealerr.ErrTimestampUnavailable, reason, err)
	}
	sig, err := pdf.ReadSignature(bt)
	if err != nil {
		return sealerr.New(sealerr.ErrSealingUnavailable, "", fmt.Errorf("pades: the signed PDF does not read back: %w", err))
	}
	cms, err := pdf.VerifyCMS(sig.Contents, sig.Covered)
	switch {
	case errors.Is(err, pdf.ErrToken):
		return refused(sealerr.ReasonTimestampRefused, err)
	case err != nil:
		return sealerr.New(sealerr.ErrSealingUnavailable, "", fmt.Errorf("pades: the signature does not verify: %w", err))
	}
	imprint := sha256.Sum256(cms.SignatureValue)
	tok, err := verify.CheckToken(cms.Token, imprint[:], p.tsa)
	switch {
	case errors.Is(err, verify.ErrImprint), errors.Is(err, verify.ErrPolicy):
		return refused(sealerr.ReasonTimestampRefused, err)
	case err != nil:
		return refused(sealerr.ReasonTimestampUntrusted, err)
	}
	if err := verify.CheckProfile(cms.Token, tok, p.policy, p.clock().Now(), p.cfg.MaxClockSkew); err != nil {
		return refused(sealerr.ReasonTimestampRefused, err)
	}
	return nil
}

// pinnedKey serves the one public key a seal already read.
type pinnedKey struct{ pub crypto.PublicKey }

// PublicKey returns the pinned key whatever the version asked for.
func (k pinnedKey) PublicKey(context.Context, uuid.UUID, int) (crypto.PublicKey, error) {
	return k.pub, nil
}

// accept is §7.5.4: the augmenter's output is trusted only if it is the input
// byte for byte plus one DSS-only update, within WithMaxDSSSize, and passes the
// LT rules of §7.5.3 offline against the library's bundles and the tenant's key.
func (p *PDFSealer) accept(ctx context.Context, tenant uuid.UUID, version int, pub crypto.PublicKey, bt, out []byte) error {
	invalid := func(err error) error {
		return sealerr.New(sealerr.ErrSealingUnavailable, sealerr.ReasonAugmentInvalid, err)
	}
	switch {
	case len(out) <= len(bt):
		return invalid(errors.New("pades: the augmenter returned no update"))
	case len(out)-len(bt) > p.opts.maxDSS:
		return invalid(fmt.Errorf("pades: the update is %d bytes, over the %d limit", len(out)-len(bt), p.opts.maxDSS))
	case !bytes.Equal(out[:len(bt)], bt):
		return invalid(errors.New("pades: the augmenter changed the signed revision"))
	}
	v := &Verifier{keys: pinnedKey{pub}, tsa: map[seal.TSAProfile]verify.TokenTrust{seal.TSAPlatform: p.tsa}, sign: p.sign, opts: p.opts}
	res, err := v.verifyPDF(ctx, tenant, version, out)
	if err != nil {
		// The cause is kept as text only. A *VerifyError in the chain would make
		// errors.Is(err, ErrVerification) true, and adopters treat that as an
		// integrity alarm; this is the augmenter misbehaving, not tampering
		// with evidence (§17.1).
		cause := errors.New(err.Error())
		if sealerr.ReasonOf(err) == sealerr.ReasonCertRevoked {
			return sealerr.New(sealerr.ErrSealingUnavailable, sealerr.ReasonCertRevoked, cause)
		}
		return invalid(cause)
	}
	if res.Level != LevelBLT {
		return invalid(errors.New("pades: the augmenter's output has no DSS"))
	}
	return nil
}

// classify makes err carry a sealerr kind: one that already has a kind passes
// unchanged; otherwise it becomes kind with reason, or timeout or canceled when
// the context ended the call, with ctx.Err() kept in the chain (§5.1).
func (p *PDFSealer) classify(ctx context.Context, err error, kind error, reason string) error {
	for _, k := range []error{
		sealerr.ErrSealingUnavailable, sealerr.ErrTimestampUnavailable, sealerr.ErrRevocationUnavailable,
		sealerr.ErrInvalidInput, sealerr.ErrVerification, sealerr.ErrConfig,
	} {
		if errors.Is(err, k) {
			return err
		}
	}
	if cerr := ctx.Err(); cerr != nil {
		reason = sealerr.ReasonCanceled
		if errors.Is(cerr, context.DeadlineExceeded) {
			reason = sealerr.ReasonTimeout
		}
		return sealerr.New(kind, reason, errors.Join(err, cerr))
	}
	return sealerr.New(kind, reason, err)
}

func (p *PDFSealer) clock() seal.Clock { return p.opts.clock }
