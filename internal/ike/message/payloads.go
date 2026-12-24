package message

import (
	"bytes"
	"fmt"
	"net/netip"
)

// This file holds every payload type. The layouts in the comments show the BODY only:
// the bytes after the 4-byte generic header.

// ---------------------------------------------------------------------------------------------
// KE: Key Exchange, RFC 7296 §3.4.
//
//	|   Diffie-Hellman Group Num    |           RESERVED            |
//	|                       Key Exchange Data ~                     |

type KE struct {
	Group uint16 // KEECP256, ...
	Data  []byte // the public value
}

func (*KE) Type() PayloadType { return PayloadKE }

func (p *KE) decodeBody(body []byte) error {
	if len(body) < 4 {
		return fmt.Errorf("%w: KE needs 4 bytes, have %d", ErrTruncated, len(body))
	}
	p.Group = be16(body[0:2])
	// body[2:4] is reserved: ignored on input.
	p.Data = bytes.Clone(body[4:]) // copy: the caller may reuse its buffer
	return nil
}

func (p *KE) marshalBody(b []byte) ([]byte, error) {
	b = put16(b, int(p.Group))
	b = append(b, 0, 0) // reserved: always zero on output
	return append(b, p.Data...), nil
}

// ---------------------------------------------------------------------------------------------
// Nonce, RFC 7296 §3.9. The body is the nonce itself. (Its 16–256 byte size is checked by the
// exchange logic, not here: this package parses, it does not judge.)

type Nonce struct{ Data []byte }

func (*Nonce) Type() PayloadType                      { return PayloadNonce }
func (p *Nonce) decodeBody(body []byte) error         { p.Data = bytes.Clone(body); return nil }
func (p *Nonce) marshalBody(b []byte) ([]byte, error) { return append(b, p.Data...), nil }

// ---------------------------------------------------------------------------------------------
// Vendor ID, RFC 7296 §3.12, and EAP, §3.16: opaque data for this package.

type VendorID struct{ Data []byte }

func (*VendorID) Type() PayloadType                      { return PayloadVendorID }
func (p *VendorID) decodeBody(body []byte) error         { p.Data = bytes.Clone(body); return nil }
func (p *VendorID) marshalBody(b []byte) ([]byte, error) { return append(b, p.Data...), nil }

type EAP struct{ Data []byte }

func (*EAP) Type() PayloadType                      { return PayloadEAP }
func (p *EAP) decodeBody(body []byte) error         { p.Data = bytes.Clone(body); return nil }
func (p *EAP) marshalBody(b []byte) ([]byte, error) { return append(b, p.Data...), nil }

// ---------------------------------------------------------------------------------------------
// SK: Encrypted and Authenticated, RFC 7296 §3.14. Opaque here: IV, ciphertext and ICV are
// handled by package crypto. Always the last payload.

type Encrypted struct {
	FirstInner PayloadType // type of the first payload inside the encrypted data
	Body       []byte      // IV ‖ ciphertext ‖ ICV
}

func (*Encrypted) Type() PayloadType                      { return PayloadSK }
func (p *Encrypted) decodeBody(body []byte) error         { p.Body = bytes.Clone(body); return nil }
func (p *Encrypted) marshalBody(b []byte) ([]byte, error) { return append(b, p.Body...), nil }

// ---------------------------------------------------------------------------------------------
// Unknown: a payload type this package doesn't know, sent without the critical bit
// (RFC 7296 §2.5 says to skip it). Kept so the message still re-encodes unchanged.

type Unknown struct {
	PayloadType PayloadType
	Critical    bool
	Body        []byte
}

func (p *Unknown) Type() PayloadType                    { return p.PayloadType }
func (p *Unknown) decodeBody(body []byte) error         { p.Body = bytes.Clone(body); return nil }
func (p *Unknown) marshalBody(b []byte) ([]byte, error) { return append(b, p.Body...), nil }

// ---------------------------------------------------------------------------------------------
// SKF: Encrypted and Authenticated Fragment, RFC 7383 §2.5. Always the last payload.
//
//	|        Fragment Number        |        Total Fragments        |
//	|                  IV ‖ ciphertext ‖ ICV ~                      |

type EncryptedFragment struct {
	FirstInner PayloadType // fragment 1: first payload inside; other fragments: PayloadNone
	Number     uint16      // 1-based
	Total      uint16
	Body       []byte // IV ‖ ciphertext ‖ ICV
}

func (*EncryptedFragment) Type() PayloadType { return PayloadSKF }

func (p *EncryptedFragment) decodeBody(body []byte) error {
	if len(body) < 4 {
		return fmt.Errorf("%w: SKF needs 4 bytes, have %d", ErrTruncated, len(body))
	}
	p.Number = be16(body[0:2])
	p.Total = be16(body[2:4])
	p.Body = bytes.Clone(body[4:])
	return nil
}

func (p *EncryptedFragment) marshalBody(b []byte) ([]byte, error) {
	b = put16(b, int(p.Number))
	b = put16(b, int(p.Total))
	return append(b, p.Body...), nil
}

// ---------------------------------------------------------------------------------------------
// Notify, RFC 7296 §3.10.
//
//	|  Protocol ID  |   SPI Size    |      Notify Message Type      |
//	|                Security Parameter Index (SPI) ~               |   (SPI Size bytes)
//	|                       Notification Data ~                     |   (the rest)

type Notify struct {
	Protocol   ProtocolID // ProtocolNone for notifications about the IKE SA itself
	SPI        []byte     // empty unless the notification is about a Child SA
	NotifyType NotifyType
	Data       []byte
}

func (*Notify) Type() PayloadType { return PayloadNotify }

func (p *Notify) decodeBody(body []byte) error {
	if len(body) < 4 {
		return fmt.Errorf("%w: Notify needs 4 bytes, have %d", ErrTruncated, len(body))
	}
	p.Protocol = ProtocolID(body[0])
	spiEnd := 4 + int(body[1])
	p.NotifyType = NotifyType(be16(body[2:4]))
	if spiEnd > len(body) {
		return fmt.Errorf("%w: Notify SPI of %d bytes, %d left", ErrBadLength, body[1], len(body)-4)
	}
	p.SPI = bytes.Clone(body[4:spiEnd])
	p.Data = bytes.Clone(body[spiEnd:])
	return nil
}

func (p *Notify) marshalBody(b []byte) ([]byte, error) {
	if len(p.SPI) > 0xff {
		return nil, fmt.Errorf("%w: Notify SPI of %d bytes", ErrBadLength, len(p.SPI))
	}
	b = append(b, byte(p.Protocol), byte(len(p.SPI)))
	b = put16(b, int(p.NotifyType))
	b = append(b, p.SPI...)
	return append(b, p.Data...), nil
}

// ---------------------------------------------------------------------------------------------
// CERTREQ: Certificate Request, RFC 7296 §3.7. With encoding 4 the data is a list of 20-byte
// SHA-1 hashes, one per trusted CA (kept as one byte string here).
//
//	| Cert Encoding |                                               |
//	+-+-+-+-+-+-+-+-+    Certification Authority ~                  |

type CertReq struct {
	Encoding CertEncoding
	Data     []byte
}

func (*CertReq) Type() PayloadType { return PayloadCertReq }

func (p *CertReq) decodeBody(body []byte) error {
	if len(body) < 1 {
		return fmt.Errorf("%w: CERTREQ needs 1 byte", ErrTruncated)
	}
	p.Encoding = CertEncoding(body[0])
	p.Data = bytes.Clone(body[1:])
	return nil
}

func (p *CertReq) marshalBody(b []byte) ([]byte, error) {
	b = append(b, byte(p.Encoding))
	return append(b, p.Data...), nil
}

// ---------------------------------------------------------------------------------------------
// SA: Security Association, RFC 7296 §3.3. The hardest payload: three nested levels, each
// with its own length field. The body is a list of proposals.
//
// Proposal substructure (§3.3.1):
//
//	| Last Substruc |   RESERVED    |         Proposal Length       |   Last: 0 = last, 2 = more
//	| Proposal Num  |  Protocol ID  |    SPI Size   |Num  Transforms|
//	|                        SPI (variable) ~                       |   (SPI Size bytes)
//	|                        <Transforms> ~                         |   (Num Transforms of them)
//
// Transform substructure (§3.3.2):
//
//	| Last Substruc |   RESERVED    |        Transform Length       |   Last: 0 = last, 3 = more
//	|Transform Type |   RESERVED    |          Transform ID         |
//	|                      Transform Attributes ~                   |   (the rest of Transform Length)
//
// Transform attribute (§3.3.5): the top bit (AF) of the first 16 bits picks the format.
//
//	AF = 1, short form (TV): |1|  Attribute Type (15 bits)  |       Attribute Value (2 bytes)  |
//	AF = 0, long form (TLV): |0|  Attribute Type (15 bits)  |  Attribute Length  |  Value ~    |
//
// The only attribute IKEv2 uses is Key Length (AttrKeyLength, 14), always short form.

type SA struct {
	Proposals []Proposal
}

type Proposal struct {
	Number     uint8 // 1-based; the responder copies the number of the proposal it accepts
	Protocol   ProtocolID
	SPI        []byte // empty in IKE_SA_INIT; 4 bytes for ESP; 8 for an IKE SA rekey
	Transforms []Transform
}

type Transform struct {
	Type       TransformType
	ID         uint16
	Attributes []Attribute
}

type Attribute struct {
	Type  uint16 // without the AF bit
	TV    bool   // short form (AF = 1); then Value is exactly 2 bytes
	Value []byte
}

func (*SA) Type() PayloadType { return PayloadSA }

func (p *SA) decodeBody(body []byte) error {
	for len(body) > 0 {
		pr, n, err := decodeProposal(body)
		if err != nil {
			return fmt.Errorf("proposal %d: %w", len(p.Proposals)+1, err)
		}
		p.Proposals = append(p.Proposals, pr)
		body = body[n:]
	}
	return nil
}

func (p *SA) marshalBody(b []byte) ([]byte, error) {
	for i, pr := range p.Proposals {
		if len(pr.SPI) > 0xff || len(pr.Transforms) > 0xff {
			return nil, fmt.Errorf("%w: proposal %d has %d SPI bytes and %d transforms",
				ErrBadLength, pr.Number, len(pr.SPI), len(pr.Transforms))
		}
		start := len(b)
		b = append(b, lastSubstruc(i, len(p.Proposals), 2), 0, 0, 0,
			pr.Number, byte(pr.Protocol), byte(len(pr.SPI)), byte(len(pr.Transforms)))
		b = append(b, pr.SPI...)
		for j, t := range pr.Transforms {
			tStart := len(b)
			b = append(b, lastSubstruc(j, len(pr.Transforms), 3), 0, 0, 0, byte(t.Type), 0)
			b = put16(b, int(t.ID))
			for _, a := range t.Attributes {
				if a.TV {
					if len(a.Value) != 2 {
						return nil, fmt.Errorf("%w: TV attribute with %d bytes", ErrBadLength, len(a.Value))
					}
					b = put16(b, int(a.Type|0x8000))
				} else {
					if len(a.Value) > 0xffff {
						return nil, fmt.Errorf("%w: attribute of %d bytes", ErrBadLength, len(a.Value))
					}
					b = put16(b, int(a.Type&0x7fff))
					b = put16(b, len(a.Value))
				}
				b = append(b, a.Value...)
			}
			if err := setLen(b, tStart); err != nil {
				return nil, err
			}
		}
		if err := setLen(b, start); err != nil {
			return nil, err
		}
	}
	return b, nil
}

// decodeProposal reads one proposal at the start of b and returns its length.
func decodeProposal(b []byte) (Proposal, int, error) {
	if len(b) < 8 {
		return Proposal{}, 0, fmt.Errorf("%w: proposal needs 8 bytes, have %d", ErrTruncated, len(b))
	}
	n := int(be16(b[2:4]))
	spiEnd := 8 + int(b[6])
	if n < spiEnd || n > len(b) {
		return Proposal{}, 0, fmt.Errorf("%w: proposal length %d, %d bytes left", ErrBadLength, n, len(b))
	}
	pr := Proposal{Number: b[4], Protocol: ProtocolID(b[5]), SPI: bytes.Clone(b[8:spiEnd])}
	rest := b[spiEnd:n]
	for range int(b[7]) {
		t, tn, err := decodeTransform(rest)
		if err != nil {
			return Proposal{}, 0, err
		}
		pr.Transforms = append(pr.Transforms, t)
		rest = rest[tn:]
	}
	if len(rest) != 0 {
		return Proposal{}, 0, fmt.Errorf("%w: %d bytes after the last transform", ErrBadLength, len(rest))
	}
	return pr, n, nil
}

// decodeTransform reads one transform at the start of b and returns its length.
func decodeTransform(b []byte) (Transform, int, error) {
	if len(b) < 8 {
		return Transform{}, 0, fmt.Errorf("%w: transform needs 8 bytes, have %d", ErrTruncated, len(b))
	}
	n := int(be16(b[2:4]))
	if n < 8 || n > len(b) {
		return Transform{}, 0, fmt.Errorf("%w: transform length %d, %d bytes left", ErrBadLength, n, len(b))
	}
	t := Transform{Type: TransformType(b[4]), ID: be16(b[6:8])}
	for attrs := b[8:n]; len(attrs) > 0; {
		if len(attrs) < 4 {
			return Transform{}, 0, fmt.Errorf("%w: attribute needs 4 bytes, have %d", ErrTruncated, len(attrs))
		}
		raw, second := be16(attrs[0:2]), attrs[2:4]
		a := Attribute{Type: raw & 0x7fff, TV: raw&0x8000 != 0}
		if a.TV {
			a.Value, attrs = bytes.Clone(second), attrs[4:]
		} else {
			end := 4 + int(be16(second))
			if end > len(attrs) {
				return Transform{}, 0, fmt.Errorf("%w: attribute value past the transform", ErrBadLength)
			}
			a.Value, attrs = bytes.Clone(attrs[4:end]), attrs[end:]
		}
		t.Attributes = append(t.Attributes, a)
	}
	return t, n, nil
}

// lastSubstruc is the first byte of a proposal or transform: 0 for the last one, more otherwise.
func lastSubstruc(i, n int, more byte) byte {
	if i == n-1 {
		return 0
	}
	return more
}

// setLen writes the length of the structure that starts at b[start] and ends at len(b) into
// its bytes 2–3, where payloads, proposals and transforms all keep it.
func setLen(b []byte, start int) error {
	n := len(b) - start
	if n > 0xffff {
		return fmt.Errorf("%w: %d bytes do not fit a 16-bit length", ErrBadLength, n)
	}
	b[start+2], b[start+3] = byte(n>>8), byte(n)
	return nil
}

// ---------------------------------------------------------------------------------------------
// IDi / IDr: Identification, RFC 7296 §3.5. One struct for both; Initiator picks the type.
//
//	|   ID Type     |                 RESERVED                      |
//	|                   Identification Data ~                       |

type ID struct {
	Initiator bool // true: IDi (35), false: IDr (36)
	IDType    IDType
	Data      []byte // for IDFQDN: the name as ASCII, without a trailing dot or terminator
}

func (p *ID) Type() PayloadType {
	if p.Initiator {
		return PayloadIDi
	}
	return PayloadIDr
}

func (p *ID) decodeBody(body []byte) error {
	if len(body) < 4 {
		return fmt.Errorf("%w: ID needs 4 bytes, have %d", ErrTruncated, len(body))
	}
	p.IDType = IDType(body[0])
	p.Data = bytes.Clone(body[4:])
	return nil
}

func (p *ID) marshalBody(b []byte) ([]byte, error) {
	b = append(b, byte(p.IDType), 0, 0, 0)
	return append(b, p.Data...), nil
}

// ---------------------------------------------------------------------------------------------
// CERT: Certificate, RFC 7296 §3.6. With encoding 4 the data is one DER X.509 certificate.
//
//	| Cert Encoding |                                               |
//	+-+-+-+-+-+-+-+-+       Certificate Data ~                      |

type Cert struct {
	Encoding CertEncoding
	Data     []byte
}

func (*Cert) Type() PayloadType { return PayloadCert }

func (p *Cert) decodeBody(body []byte) error {
	if len(body) < 1 {
		return fmt.Errorf("%w: CERT needs 1 byte", ErrTruncated)
	}
	p.Encoding = CertEncoding(body[0])
	p.Data = bytes.Clone(body[1:])
	return nil
}

func (p *Cert) marshalBody(b []byte) ([]byte, error) {
	b = append(b, byte(p.Encoding))
	return append(b, p.Data...), nil
}

// ---------------------------------------------------------------------------------------------
// AUTH: Authentication, RFC 7296 §3.8. For method 14 (RFC 7427) the data starts with the
// algorithm identifier; package crypto parses that.
//
//	| Auth Method   |                RESERVED                       |
//	|                      Authentication Data ~                    |

type Auth struct {
	Method AuthMethod
	Data   []byte
}

func (*Auth) Type() PayloadType { return PayloadAuth }

func (p *Auth) decodeBody(body []byte) error {
	if len(body) < 4 {
		return fmt.Errorf("%w: AUTH needs 4 bytes, have %d", ErrTruncated, len(body))
	}
	p.Method = AuthMethod(body[0])
	p.Data = bytes.Clone(body[4:])
	return nil
}

func (p *Auth) marshalBody(b []byte) ([]byte, error) {
	b = append(b, byte(p.Method), 0, 0, 0)
	return append(b, p.Data...), nil
}

// ---------------------------------------------------------------------------------------------
// CP: Configuration, RFC 7296 §3.15. A list of attributes after a 4-byte header.
//
//	|   CFG Type    |                    RESERVED                   |
//	|                   Configuration Attributes ~                  |
//
// Attribute (§3.15.1); the top bit is reserved and must be ignored on input:
//
//	|R|         Attribute Type      |            Length             |
//	|                             Value ~                           |   (Length bytes; may be 0)

type CP struct {
	CFGType    CFGType
	Attributes []CPAttribute
}

type CPAttribute struct {
	Type  CPAttrType // without the reserved bit
	Value []byte     // empty in a request that asks "give me one"
}

func (*CP) Type() PayloadType { return PayloadCP }

func (p *CP) decodeBody(body []byte) error {
	if len(body) < 4 {
		return fmt.Errorf("%w: CP needs 4 bytes, have %d", ErrTruncated, len(body))
	}
	p.CFGType = CFGType(body[0])
	for body = body[4:]; len(body) > 0; {
		if len(body) < 4 {
			return fmt.Errorf("%w: CP attribute needs 4 bytes, have %d", ErrTruncated, len(body))
		}
		end := 4 + int(be16(body[2:4]))
		if end > len(body) {
			return fmt.Errorf("%w: CP attribute value past the payload", ErrBadLength)
		}
		p.Attributes = append(p.Attributes, CPAttribute{
			Type:  CPAttrType(be16(body[0:2]) & 0x7fff),
			Value: bytes.Clone(body[4:end]),
		})
		body = body[end:]
	}
	return nil
}

func (p *CP) marshalBody(b []byte) ([]byte, error) {
	b = append(b, byte(p.CFGType), 0, 0, 0)
	for _, a := range p.Attributes {
		if len(a.Value) > 0xffff {
			return nil, fmt.Errorf("%w: CP attribute of %d bytes", ErrBadLength, len(a.Value))
		}
		b = put16(b, int(a.Type&0x7fff))
		b = put16(b, len(a.Value))
		b = append(b, a.Value...)
	}
	return b, nil
}

// ---------------------------------------------------------------------------------------------
// TSi / TSr: Traffic Selector, RFC 7296 §3.13. One struct for both; Initiator picks the type.
//
//	| Number of TSs |                 RESERVED                      |
//	|                       <Traffic Selectors> ~                   |
//
// Traffic selector (§3.13.1):
//
//	|   TS Type     |IP Protocol ID |       Selector Length         |   whole selector, these 8 bytes included
//	|           Start Port          |           End Port            |
//	|                         Starting Address ~                    |   4 bytes (TS type 7) or 16 (type 8)
//	|                         Ending Address ~                      |

type TS struct {
	Initiator bool // true: TSi (44), false: TSr (45)
	Selectors []TrafficSelector
}

type TrafficSelector struct {
	TSType     TSType // TSIPv4AddrRange or TSIPv6AddrRange
	IPProtocol uint8  // 0 = any
	StartPort  uint16
	EndPort    uint16
	StartAddr  netip.Addr
	EndAddr    netip.Addr
}

func (p *TS) Type() PayloadType {
	if p.Initiator {
		return PayloadTSi
	}
	return PayloadTSr
}

func (p *TS) decodeBody(body []byte) error {
	if len(body) < 4 {
		return fmt.Errorf("%w: TS needs 4 bytes, have %d", ErrTruncated, len(body))
	}
	num, body := int(body[0]), body[4:]
	for range num {
		if len(body) < 8 {
			return fmt.Errorf("%w: traffic selector needs 8 bytes, have %d", ErrTruncated, len(body))
		}
		s := TrafficSelector{
			TSType:     TSType(body[0]),
			IPProtocol: body[1],
			StartPort:  be16(body[4:6]),
			EndPort:    be16(body[6:8]),
		}
		n := int(be16(body[2:4]))
		if n > len(body) {
			return fmt.Errorf("%w: selector length %d, %d bytes left", ErrBadLength, n, len(body))
		}
		switch {
		case s.TSType == TSIPv4AddrRange && n == 16:
			s.StartAddr = netip.AddrFrom4([4]byte(body[8:12]))
			s.EndAddr = netip.AddrFrom4([4]byte(body[12:16]))
		case s.TSType == TSIPv6AddrRange && n == 40:
			s.StartAddr = netip.AddrFrom16([16]byte(body[8:24]))
			s.EndAddr = netip.AddrFrom16([16]byte(body[24:40]))
		default:
			return fmt.Errorf("%w: selector type %d with length %d", ErrBadLength, s.TSType, n)
		}
		p.Selectors = append(p.Selectors, s)
		body = body[n:]
	}
	if len(body) != 0 {
		return fmt.Errorf("%w: %d bytes after the last selector", ErrBadLength, len(body))
	}
	return nil
}

func (p *TS) marshalBody(b []byte) ([]byte, error) {
	if len(p.Selectors) > 0xff {
		return nil, fmt.Errorf("%w: %d traffic selectors", ErrBadLength, len(p.Selectors))
	}
	b = append(b, byte(len(p.Selectors)), 0, 0, 0)
	for _, s := range p.Selectors {
		var start, end []byte
		switch {
		case s.TSType == TSIPv4AddrRange && s.StartAddr.Is4() && s.EndAddr.Is4():
			from, to := s.StartAddr.As4(), s.EndAddr.As4()
			start, end = from[:], to[:]
		case s.TSType == TSIPv6AddrRange && s.StartAddr.Is6() && s.EndAddr.Is6():
			from, to := s.StartAddr.As16(), s.EndAddr.As16()
			start, end = from[:], to[:]
		default:
			return nil, fmt.Errorf("ike: traffic selector type %d does not fit %v–%v",
				s.TSType, s.StartAddr, s.EndAddr)
		}
		b = append(b, byte(s.TSType), s.IPProtocol)
		b = put16(b, 8+2*len(start))
		b = put16(b, int(s.StartPort))
		b = put16(b, int(s.EndPort))
		b = append(b, start...)
		b = append(b, end...)
	}
	return b, nil
}

// ---------------------------------------------------------------------------------------------
// Delete, RFC 7296 §3.11. Deleting the IKE SA itself: protocol 1, SPI size 0, no SPIs.
// Deleting Child SAs: protocol 3 (ESP), SPI size 4, one or more SPIs.
//
//	| Protocol ID   |   SPI Size    |          Num of SPIs          |
//	|               Security Parameter Index(es) (SPI) ~            |   (Num × SPI Size bytes)

type Delete struct {
	Protocol ProtocolID
	SPISize  uint8 // stored, because it can't be inferred when there are no SPIs
	SPIs     [][]byte
}

func (*Delete) Type() PayloadType { return PayloadDelete }

func (p *Delete) decodeBody(body []byte) error {
	if len(body) < 4 {
		return fmt.Errorf("%w: Delete needs 4 bytes, have %d", ErrTruncated, len(body))
	}
	p.Protocol = ProtocolID(body[0])
	p.SPISize = body[1]
	num, size := int(be16(body[2:4])), int(p.SPISize)
	if len(body) != 4+num*size {
		return fmt.Errorf("%w: Delete with %d SPIs of %d bytes in %d bytes", ErrBadLength, num, size, len(body)-4)
	}
	if size == 0 {
		return nil // deletes the IKE SA; a count without SPIs carries nothing to keep
	}
	for off := 4; off < len(body); off += size {
		p.SPIs = append(p.SPIs, bytes.Clone(body[off:off+size]))
	}
	return nil
}

func (p *Delete) marshalBody(b []byte) ([]byte, error) {
	if len(p.SPIs) > 0xffff {
		return nil, fmt.Errorf("%w: %d SPIs", ErrBadLength, len(p.SPIs))
	}
	b = append(b, byte(p.Protocol), p.SPISize)
	b = put16(b, len(p.SPIs))
	for _, spi := range p.SPIs {
		if len(spi) != int(p.SPISize) {
			return nil, fmt.Errorf("%w: SPI of %d bytes, SPI size %d", ErrBadLength, len(spi), p.SPISize)
		}
		b = append(b, spi...)
	}
	return b, nil
}
