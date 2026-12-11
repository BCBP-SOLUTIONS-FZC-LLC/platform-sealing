// Package tsa is the RFC 3161 Stamper.
//
// Specified in LLD §5.6, §7.3, §8.3. It extracts the timestamp client of the
// Tender Service: the request, the imprint and nonce checks and the Anchor
// method, with the token checks of §7.3 rules 3 and 4 added.
package tsa
