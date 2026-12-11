package pdf

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"image"
	_ "image/jpeg" // registers the JPEG decoder for CheckMark
	_ "image/png"  // registers the PNG decoder for CheckMark
	"io"

	"github.com/digitorus/pdfsign"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
)

// ErrMark: the visible mark is not a PNG or JPEG of acceptable size.
var ErrMark = errors.New("pdf: unusable mark image")

// maxMarkPixels bounds the decoded size of the mark. A small file can describe
// a huge picture, and pdfsign decodes it to embed it.
const maxMarkPixels = 16 << 20

// CheckMark requires b to be a PNG or JPEG of at most max bytes whose
// decoded size is sane (LLD §4.2). It decodes the header only.
func CheckMark(b []byte, max int) error {
	if len(b) > max {
		return fmt.Errorf("%w: %d bytes, over the %d limit", ErrMark, len(b), max)
	}
	cfg, format, err := image.DecodeConfig(bytes.NewReader(b))
	if err != nil {
		return fmt.Errorf("%w: not a PNG or JPEG: %w", ErrMark, err)
	}
	if format != "png" && format != "jpeg" {
		return fmt.Errorf("%w: format %q", ErrMark, format)
	}
	if cfg.Width < 1 || cfg.Height < 1 || cfg.Width*cfg.Height > maxMarkPixels {
		return fmt.Errorf("%w: %dx%d pixels", ErrMark, cfg.Width, cfg.Height)
	}
	return nil
}

// Signer is a crypto.Signer by shape: a key that signs in a key service and
// never holds the private half (SL-INV-6). If it also reports Signed and Err the
// wrapper can tell a signer failure from a later one (§8.2 step 8).
type Signer interface {
	Public() crypto.PublicKey
	Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error)
}

type tracked interface {
	Signed() bool
	Err() error
}

// Mark places the visible signature image (LLD §7.4, SL-INV-7).
type Mark struct {
	Image         []byte
	X, Y          float64
	Width, Height float64
}

// Spec is everything one B-T signature needs.
type Spec struct {
	Signer Signer
	// Leaf is the signing certificate; Chain are the certificates after it.
	Leaf  *x509.Certificate
	Chain []*x509.Certificate
	// Name, Location, Reason and Contact are the signature dictionary fields.
	// An empty Contact is not written.
	Name, Location, Reason, Contact string
	// Mark is the visible appearance on the last page; empty Image means none.
	Mark   Mark
	TSAURL string
}

// Document is a PDF opened for signing.
type Document struct{ doc *pdfsign.Document }

// Open parses pdf. A parse failure and a panic of the parser (SL-OQ-12) both
// wrap ErrSyntax.
func Open(pdf []byte) (d *Document, err error) {
	defer func() {
		if r := recover(); r != nil {
			d, err = nil, fmt.Errorf("%w: parser panic: %v", ErrSyntax, r)
		}
	}()
	doc, err := pdfsign.Open(bytes.NewReader(pdf), int64(len(pdf)))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSyntax, err)
	}
	return &Document{doc: doc}, nil
}

// Sign signs the document as an approval signature, PAdES-B-T, SHA-256, with
// pdfsign's own RFC 3161 request to spec.TSAURL, and returns the signed PDF
// (LLD §8.2 steps 6 to 8). The mark sits on the last page. The ctx bounds the
// timestamp request.
//
// Errors are classified by when they happened:
//   - the signer failed: its own error, unchanged;
//   - writing failed after a signature was made: ErrTimestampUnavailable, since
//     pdfsign's only external step after the signer returns is the timestamp
//     (an assumption about pdfsign to re-check on every upgrade, §8.2 step 8);
//   - writing failed before any signature: ErrSealingUnavailable;
//   - a parser panic: ErrSyntax, which the caller maps to ErrInvalidInput.
func (d *Document) Sign(ctx context.Context, spec Spec) (out []byte, err error) {
	defer func() {
		if r := recover(); r != nil {
			out, err = nil, fmt.Errorf("%w: pdfsign panic: %v", ErrSyntax, r)
		}
	}()
	sb := d.doc.Sign(spec.Signer, spec.Leaf, spec.Chain...).
		Type(pdfsign.ApprovalSignature).Format(pdfsign.PAdES_B_T).Digest(crypto.SHA256).
		SignerName(spec.Name).Location(spec.Location).Reason(spec.Reason)
	if spec.Contact != "" {
		sb.Contact(spec.Contact)
	}
	if len(spec.Mark.Image) > 0 {
		app := pdfsign.NewAppearance(spec.Mark.Width, spec.Mark.Height)
		app.Image(d.doc.AddImage("approver_signature", spec.Mark.Image)).Rect(0, 0, spec.Mark.Width, spec.Mark.Height).ScaleFit()
		sb.Appearance(app, spec.Mark.X, spec.Mark.Y).Page(d.doc.Reader().NumPage())
	}
	sb.Timestamp(spec.TSAURL).Context(ctx)

	var buf bytes.Buffer
	_, werr := d.doc.Write(&buf)
	t, _ := spec.Signer.(tracked)
	switch {
	case werr == nil:
		return buf.Bytes(), nil
	case t != nil && t.Err() != nil:
		return nil, t.Err()
	case ctx.Err() != nil:
		reason := sealerr.ReasonCanceled
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			reason = sealerr.ReasonTimeout
		}
		kind := sealerr.ErrSealingUnavailable
		if t != nil && t.Signed() {
			kind = sealerr.ErrTimestampUnavailable
		}
		return nil, sealerr.New(kind, reason, errors.Join(werr, ctx.Err()))
	case t != nil && t.Signed():
		return nil, sealerr.New(sealerr.ErrTimestampUnavailable, sealerr.ReasonTimestampUnreachable, werr)
	}
	return nil, sealerr.New(sealerr.ErrSealingUnavailable, "", werr)
}
