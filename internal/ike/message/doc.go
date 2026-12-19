// Package message encodes and decodes IKEv2 messages (RFC 7296 §3): the 28-byte header and
// the chain of payloads after it. It knows nothing about cryptography or state. Encrypted
// payloads (SK, SKF) are carried as opaque bytes; decrypting them is package crypto's job
// (Phase A4), which then hands the plaintext back to DecodePayloads.
//
// Design rules:
//
//   - Decoding never panics, whatever the input: every length is checked before it is used,
//     and malformed input returns an error that wraps ErrTruncated or ErrBadLength.
//   - Decoded payloads own their bytes (bytes.Clone), so they stay valid after the caller
//     reuses its receive buffer.
//   - Reserved fields are ignored when decoding and written as zero when encoding.
//   - The Next Payload fields and every Length field are computed by Encode. Callers never
//     set them.
//   - The critical bit (RFC 7296 §2.5) matters only for payload types this package does not
//     know: an unknown critical payload is an error, an unknown non-critical one is kept as
//     Unknown.
//   - SK and SKF are always the last payload. Their Next Payload field names the first payload
//     inside the encrypted data (FirstInner), not a following payload.
//
// Reading, in this order (copies in third_party/specs/rfc):
//
//   - RFC 7296 §3.1 (header) and §3.2 (generic payload header): the whole framing
//   - RFC 7296 §3.3 (SA, the hardest one), then §3.4–3.16 as you implement each payload
//   - RFC 7383 §2.5 (the SKF payload)
//   - go doc encoding/binary, go doc bytes.Clone, go doc net/netip.AddrFrom4
package message
