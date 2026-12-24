package message

import (
	"bytes"
	"fmt"
	"net/netip"
)

// This file holds every payload type. The layouts in the comments show the BODY only:
// the bytes after the 4-byte generic header.
//
// Worked examples: KE (fields + data), Nonce, VendorID, EAP, Encrypted, Unknown (data only).
// TODO, in the order of PLAN.md A2: EncryptedFragment (A2-3), Notify and CertReq (A2-4),
// SA (A2-5), ID, Cert and Auth (A2-6), CP and TS (A2-7), Delete (A2-8).

// ---------------------------------------------------------------------------------------------
// KE: Key Exchange, RFC 7296 §3.4. WORKED EXAMPLE.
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
// exchange logic in A3, not here: this package parses, it does not judge.)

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
// handled in Phase A4. Always the last payload.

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
	// TODO(A2-4): 4 fixed bytes, then SPI Size bytes of SPI (check they are there:
	// ErrBadLength otherwise), then the data. SPI Size is not stored: it is len(p.SPI).
	return fmt.Errorf("TODO(A2-4): Notify.decodeBody")
}

func (p *Notify) marshalBody(b []byte) ([]byte, error) {
	// TODO(A2-4)
	return nil, fmt.Errorf("TODO(A2-4): Notify.marshalBody")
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
	// TODO(A2-4): 1 byte, then the rest. Note: 1 byte, not 4: no reserved bytes here.
	return fmt.Errorf("TODO(A2-4): CertReq.decodeBody")
}

func (p *CertReq) marshalBody(b []byte) ([]byte, error) {
	// TODO(A2-4)
	return nil, fmt.Errorf("TODO(A2-4): CertReq.marshalBody")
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
	// TODO(A2-5): loop "while body is not empty" over proposals:
	//   - read 8 bytes of proposal header; Proposal Length must be >= 8 and fit in body
	//   - SPI Size bytes of SPI must fit inside the proposal
	//   - then exactly Num Transforms transforms; each has its own Transform Length (>= 8,
	//     must fit), and the bytes after its 8-byte header are its attributes
	//   - attributes: loop until the transform's attribute bytes are used up; AF bit decides
	//     TV (4 bytes in total) or TLV (4 + Attribute Length)
	//   - after the last transform nothing may be left in the proposal (ErrBadLength)
	//   - move body past the proposal
	// Tip: write small helpers (decodeProposal, decodeTransform) instead of one huge loop.
	// The "Last Substruc" bytes can be ignored on input: the lengths are what count.
	return fmt.Errorf("TODO(A2-5): SA.decodeBody")
}

func (p *SA) marshalBody(b []byte) ([]byte, error) {
	// TODO(A2-5): the mirror image. Write each length field as a placeholder first, remember
	// where it is, and fill it in once the proposal or transform is complete (the same trick
	// EncodePayloads uses for the generic header). Last Substruc: 0 for the last proposal
	// (2 otherwise); 0 for the last transform of a proposal (3 otherwise).
	return nil, fmt.Errorf("TODO(A2-5): SA.marshalBody")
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
	// TODO(A2-6): 1 byte type, 3 reserved bytes, then the data.
	return fmt.Errorf("TODO(A2-6): ID.decodeBody")
}

func (p *ID) marshalBody(b []byte) ([]byte, error) {
	// TODO(A2-6)
	return nil, fmt.Errorf("TODO(A2-6): ID.marshalBody")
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
	// TODO(A2-6): same shape as CertReq.
	return fmt.Errorf("TODO(A2-6): Cert.decodeBody")
}

func (p *Cert) marshalBody(b []byte) ([]byte, error) {
	// TODO(A2-6)
	return nil, fmt.Errorf("TODO(A2-6): Cert.marshalBody")
}

// ---------------------------------------------------------------------------------------------
// AUTH: Authentication, RFC 7296 §3.8. For method 14 (RFC 7427) the data starts with the
// algorithm identifier; that is parsed in Phase A4, not here.
//
//	| Auth Method   |                RESERVED                       |
//	|                      Authentication Data ~                    |

type Auth struct {
	Method AuthMethod
	Data   []byte
}

func (*Auth) Type() PayloadType { return PayloadAuth }

func (p *Auth) decodeBody(body []byte) error {
	// TODO(A2-6): same shape as ID.
	return fmt.Errorf("TODO(A2-6): Auth.decodeBody")
}

func (p *Auth) marshalBody(b []byte) ([]byte, error) {
	// TODO(A2-6)
	return nil, fmt.Errorf("TODO(A2-6): Auth.marshalBody")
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
	// TODO(A2-7): 4 bytes, then attributes until the body is used up. Mask the reserved bit
	// off the type (& 0x7fff). Each value must fit (ErrBadLength).
	return fmt.Errorf("TODO(A2-7): CP.decodeBody")
}

func (p *CP) marshalBody(b []byte) ([]byte, error) {
	// TODO(A2-7)
	return nil, fmt.Errorf("TODO(A2-7): CP.marshalBody")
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
	// TODO(A2-7): exactly "Number of TSs" selectors, nothing left after them. For each:
	// Selector Length must be 16 for type 7 and 40 for type 8; any other combination is an
	// error. Addresses: netip.AddrFrom4([4]byte(slice)) / netip.AddrFrom16([16]byte(slice)).
	return fmt.Errorf("TODO(A2-7): TS.decodeBody")
}

func (p *TS) marshalBody(b []byte) ([]byte, error) {
	// TODO(A2-7): addr.As4() / addr.As16() give arrays; slice them with [:].
	return nil, fmt.Errorf("TODO(A2-7): TS.marshalBody")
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
	// TODO(A2-8): the body length must be exactly 4 + Num × SPI Size.
	return fmt.Errorf("TODO(A2-8): Delete.decodeBody")
}

func (p *Delete) marshalBody(b []byte) ([]byte, error) {
	// TODO(A2-8): every SPI must be exactly SPISize bytes long (error otherwise).
	return nil, fmt.Errorf("TODO(A2-8): Delete.marshalBody")
}
