// Package crypto holds the cryptographic side of IKEv2: algorithm suites, key exchange, key
// derivation, SK payload protection, AUTH signatures, and the hashes used for NAT detection,
// certificate requests and cookies. It contains no protocol state and no primitives of its
// own: everything is built from the Go standard library.
package crypto
