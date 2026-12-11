// Package contract holds the byte-compat suite (LLD §14.3, SL-P5): the library's
// own output frozen at v0.1.0 (canonical vectors, the Seal and Anchor JSON
// forms, and the signed revision of the sealed Tender sample PDFs with the
// pdfsign-decided bytes masked), plus the EU DSS fixtures of SL-R-1. The golden
// fixtures from the Tender Service's own output are a separate, later activity
// (docs/lld-delta.md #50).
package contract
