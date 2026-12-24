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
// it for the payloads after the header; in Phase A4 it also parses the plaintext of a
// decrypted SK payload.
func DecodePayloads(first PayloadType, b []byte) ([]Payload, error) {
	var ps []Payload
	next, off := first, 0 // type and start of the payload about to be read
	for next != PayloadNone {
		if len(b)-off < genericHeaderLen {
			return nil, fmt.Errorf("%w: %v payload header has %d bytes, need %d", ErrTruncated, next, len(b)-off, genericHeaderLen)
		}
		l := int(be16(b[off+2 : off+4]))
		if l < genericHeaderLen {
			return nil, fmt.Errorf("%w: %v payload length is %d, need at least %d", ErrBadLength, next, l, genericHeaderLen)
		}
		if off+l > len(b) {
			return nil, fmt.Errorf("%w: %v payload length is %d, have %d bytes", ErrBadLength, next, l, len(b)-off)
		}
		p, err := newPayload(next, b[off+1]&0x80 != 0)
		if err != nil {
			return nil, fmt.Errorf("%v payload: %w", next, err)
		}
		if err := p.decodeBody(b[off+genericHeaderLen : off+l]); err != nil {
			return nil, fmt.Errorf("%v payload: %w", next, err)
		}
		ps = append(ps, p)
		next = PayloadType(b[off])
		switch q := p.(type) {
		case *Encrypted:
			q.FirstInner = next // remember what is inside
			next = PayloadNone  // nothing follows: stop the loop

		case *EncryptedFragment:
			q.FirstInner = next // remember what is inside
			next = PayloadNone  // nothing follows: stop the loop
		}

		off += l
	}
	if off != len(b) {
		return nil, fmt.Errorf("%w: %d bytes left after last payload", ErrBadLength, len(b)-off)
	}
	return ps, nil
}

// EncodePayloads serializes ps and returns the type of the first payload (for the header,
// or for the Next Payload field of an SK payload in Phase A4) and the bytes.
func EncodePayloads(ps []Payload) (PayloadType, []byte, error) {
	if len(ps) == 0 {
		return PayloadNone, nil, nil
	}
	var b []byte
	for i, p := range ps {
		// Leave a gap for the generic header, then write the body after it.
		start := len(b)
		b = append(b, 0, 0, 0, 0)
		var err error
		b, err = p.marshalBody(b[:])
		if err != nil {
			return PayloadNone, nil, fmt.Errorf("%v payload: %w", p.Type(), err)
		}

		// Which payload comes after this one?
		last := i == len(ps)-1
		next := PayloadNone
		if !last {
			next = ps[i+1].Type()
		}

		switch q := p.(type) {
		case *Encrypted:
			if !last {
				return PayloadNone, nil, fmt.Errorf("ike: %v payload must be last", p.Type())
			}
			next = q.FirstInner
		case *EncryptedFragment:
			if !last {
				return PayloadNone, nil, fmt.Errorf("ike: %v payload must be last", p.Type())
			}
			next = q.FirstInner
		case *Unknown:
			if q.Critical {
				b[start+1] = 0x80
			}
		}
		// Now the length is known: fill in the gap.
		l := len(b) - start
		if l > 0xFFFF {
			return PayloadNone, nil, fmt.Errorf("%w: %v payload length is %d, maximum is %d", ErrBadLength, p.Type(), l, 0xFFFF)
		}
		b[start] = byte(next)
		binary.BigEndian.PutUint16(b[start+2:], uint16(l))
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
