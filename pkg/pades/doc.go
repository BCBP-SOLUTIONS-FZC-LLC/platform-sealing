// Package pades seals PDFs as PAdES-B-LT and verifies them offline.
//
// Verifier.VerifyPDF (LLD §5.5, §8.6) is implemented. PDFSealer (SealPDF,
// §8.2) is not yet: it needs the pdfsign wrapper, which waits on the Tender
// golden fixtures (docs/lld-delta.md #25).
package pades
