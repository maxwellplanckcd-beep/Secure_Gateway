package message

import (
	"encoding/binary"
	"fmt"
)

// genericHeaderLen is the size of the header every payload starts with (RFC 7296 §3.2):
//
//	 0                   1                   2                   3
//	 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	| Next Payload  |C|  RESERVED   |         Payload Length        |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//
// Payload Length includes these 4 bytes. C (the top bit of byte 1) is the critical bit.
const genericHeaderLen = 4

// Payload is one IKEv2 payload. The body is everything after the 4-byte generic header.
type Payload interface {
	// Type returns the payload type that goes into the previous Next Payload field.
	Type() PayloadType
	// marshalBody appends the body to b and returns the extended slice.
	marshalBody(b []byte) ([]byte, error)
	// decodeBody fills the payload from body. It must copy what it keeps.
	decodeBody(body []byte) error
}

// Message is a whole IKE message: header plus payloads, in order.
type Message struct {
	Header   Header
	Payloads []Payload
}

// Decode parses a complete IKE message, as received in one UDP datagram (without the
// non-ESP marker on port 4500).
func Decode(b []byte) (*Message, error) {
	h, err := ParseHeader(b)
	if err != nil {
		return nil, err
	}
	if h.MajorVersion() != 2 {
		return nil, fmt.Errorf("%w: %d", ErrUnsupportedVersion, h.MajorVersion())
	}
	if int(h.Length) != len(b) {
		return nil, fmt.Errorf("%w: header says %d bytes, message has %d", ErrBadLength, h.Length, len(b))
	}
	ps, err := DecodePayloads(h.NextPayload, b[HeaderLen:])
	if err != nil {
		return nil, err
	}
	return &Message{Header: h, Payloads: ps}, nil
}

// Encode serializes m. It computes the header's Next Payload and Length fields itself; the
// other header fields are taken from m.Header as they are.
func (m *Message) Encode() ([]byte, error) {
	first, body, err := EncodePayloads(m.Payloads)
	if err != nil {
		return nil, err
	}
	b := make([]byte, HeaderLen, HeaderLen+len(body))
	b = append(b, body...)
	h := m.Header
	h.NextPayload = first
	h.Length = uint32(len(b))
	h.put(b)
	return b, nil
}

// DecodePayloads parses a chain of payloads whose first payload has type first. Decode uses
// it for the payloads after the header; package sa also uses it on the plaintext of a
// decrypted SK payload.
func DecodePayloads(first PayloadType, b []byte) ([]Payload, error) {
	var ps []Payload
	next, off := first, 0 // type and start of the payload about to be read
	for next != PayloadNone {
		if len(b)-off < genericHeaderLen {
			return nil, fmt.Errorf("%v payload: %w", next, ErrTruncated)
		}
		following := PayloadType(b[off])
		critical := b[off+1]&0x80 != 0
		pl := int(be16(b[off+2:])) // Payload Length, generic header included
		if pl < genericHeaderLen || off+pl > len(b) {
			return nil, fmt.Errorf("%v payload: %w", next, ErrBadLength)
		}

		p, err := newPayload(next, critical)
		if err != nil {
			return nil, fmt.Errorf("%v payload: %w", next, err)
		}
		if err := p.decodeBody(b[off+genericHeaderLen : off+pl]); err != nil {
			return nil, fmt.Errorf("%v payload: %w", next, err)
		}
		ps = append(ps, p)
		off += pl

		// SK and SKF are always the last payload. Their Next Payload byte names the first
		// payload inside the encrypted data, so keep it and end the chain here.
		switch q := p.(type) {
		case *Encrypted:
			q.FirstInner, following = following, PayloadNone
		case *EncryptedFragment:
			q.FirstInner, following = following, PayloadNone
		}
		next = following
	}
	if off != len(b) {
		return nil, fmt.Errorf("%w: %d bytes after the last payload", ErrBadLength, len(b)-off)
	}
	return ps, nil
}

// EncodePayloads serializes ps and returns the type of the first payload (for the header,
// or for the Next Payload field of an SK payload) and the bytes.
func EncodePayloads(ps []Payload) (PayloadType, []byte, error) {
	if len(ps) == 0 {
		return PayloadNone, nil, nil
	}
	var b []byte
	for i, p := range ps {
		next, last := PayloadNone, i == len(ps)-1
		if !last {
			next = ps[i+1].Type()
		}
		var flags byte
		switch q := p.(type) {
		case *Encrypted:
			next = q.FirstInner
		case *EncryptedFragment:
			next = q.FirstInner
		case *Unknown:
			if q.Critical {
				flags = 0x80
			}
		}
		if t := p.Type(); (t == PayloadSK || t == PayloadSKF) && !last {
			return PayloadNone, nil, fmt.Errorf("ike: %v must be the last payload", t)
		}

		start := len(b)
		b = append(b, byte(next), flags, 0, 0) // the length is filled in below
		var err error
		if b, err = p.marshalBody(b); err != nil {
			return PayloadNone, nil, fmt.Errorf("%v payload: %w", p.Type(), err)
		}
		if err := setLen(b, start); err != nil {
			return PayloadNone, nil, fmt.Errorf("%v payload: %w", p.Type(), err)
		}
	}
	return ps[0].Type(), b, nil
}

// newPayload returns an empty payload of type t, ready for decodeBody.
func newPayload(t PayloadType, critical bool) (Payload, error) {
	switch t {
	case PayloadSA:
		return &SA{}, nil
	case PayloadKE:
		return &KE{}, nil
	case PayloadIDi:
		return &ID{Initiator: true}, nil
	case PayloadIDr:
		return &ID{}, nil
	case PayloadCert:
		return &Cert{}, nil
	case PayloadCertReq:
		return &CertReq{}, nil
	case PayloadAuth:
		return &Auth{}, nil
	case PayloadNonce:
		return &Nonce{}, nil
	case PayloadNotify:
		return &Notify{}, nil
	case PayloadDelete:
		return &Delete{}, nil
	case PayloadVendorID:
		return &VendorID{}, nil
	case PayloadTSi:
		return &TS{Initiator: true}, nil
	case PayloadTSr:
		return &TS{}, nil
	case PayloadSK:
		return &Encrypted{}, nil
	case PayloadCP:
		return &CP{}, nil
	case PayloadEAP:
		return &EAP{}, nil
	case PayloadSKF:
		return &EncryptedFragment{}, nil
	}
	if critical {
		return nil, &UnsupportedCriticalPayloadError{Type: t}
	}
	return &Unknown{PayloadType: t}, nil
}

// be16 reads a big-endian uint16; put16 appends one. Use them in the payload code.
func be16(b []byte) uint16         { return binary.BigEndian.Uint16(b) }
func put16(b []byte, v int) []byte { return binary.BigEndian.AppendUint16(b, uint16(v)) }
