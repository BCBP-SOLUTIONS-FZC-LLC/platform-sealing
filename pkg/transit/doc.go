// Package transit is the OpenBao transit Signer, ChainSource and PublicKeySource.
//
// Specified in LLD §5.3, §7.1, §7.2. It extracts the sealing calls of the
// Tender Service's transit adapter: sign, key reads and the KV chain. It never
// holds a private key (SL-INV-6).
package transit
