package crypto

import (
	"crypto/sha1"
	"crypto/x509"
	"encoding/binary"
	"net/netip"
)

// NATDetection is the hash in the NAT_DETECTION_*_IP notifies (RFC 7296 §2.23):
// SHA-1(SPIi | SPIr | address | port). SPIr is zero in the first request.
func NATDetection(spii, spir [8]byte, a netip.AddrPort) []byte {
	h := sha1.New()
	h.Write(spii[:])
	h.Write(spir[:])
	h.Write(a.Addr().Unmap().AsSlice())
	h.Write(binary.BigEndian.AppendUint16(nil, a.Port()))
	return h.Sum(nil)
}

// CertAuthorityHash identifies a trusted CA in a CERTREQ payload: the SHA-1 hash of its
// SubjectPublicKeyInfo (RFC 7296 §3.7).
func CertAuthorityHash(ca *x509.Certificate) []byte {
	sum := sha1.Sum(ca.RawSubjectPublicKeyInfo)
	return sum[:]
}
