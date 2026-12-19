package message

import (
	"encoding/binary"
	"fmt"
)

// HeaderLen is the size of the IKE header (RFC 7296 §3.1).
const HeaderLen = 28

// Header is the fixed IKE header. This file is the worked example for the rest of the
// package: check the length first, then read fields at fixed offsets.
//
//	 0                   1                   2                   3
//	 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|                       IKE SA Initiator's SPI                  |
//	|                                                               |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|                       IKE SA Responder's SPI                  |
//	|                                                               |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|  Next Payload | MjVer | MnVer | Exchange Type |     Flags     |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|                          Message ID                           |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|                            Length                             |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
type Header struct {
	SPIi, SPIr  [8]byte
	NextPayload PayloadType // type of the first payload; set by Encode
	Version     uint8       // major version in the high 4 bits, minor in the low 4: 0x20 for IKEv2
	Exchange    ExchangeType
	Flags       Flags
	MessageID   uint32
	Length      uint32 // whole message, header included; set by Encode
}

// ParseHeader reads the header at the start of b. It does not check the version or the
// length against len(b); Decode does that.
func ParseHeader(b []byte) (Header, error) {
	if len(b) < HeaderLen {
		return Header{}, fmt.Errorf("%w: header needs %d bytes, have %d", ErrTruncated, HeaderLen, len(b))
	}
	var h Header
	copy(h.SPIi[:], b[0:8])
	copy(h.SPIr[:], b[8:16])
	h.NextPayload = PayloadType(b[16])
	h.Version = b[17]
	h.Exchange = ExchangeType(b[18])
	h.Flags = Flags(b[19])
	h.MessageID = binary.BigEndian.Uint32(b[20:24])
	h.Length = binary.BigEndian.Uint32(b[24:28])
	return h, nil
}

// MajorVersion returns the major version (2 for IKEv2).
func (h Header) MajorVersion() uint8 { return h.Version >> 4 }

// IsResponse reports whether the Response flag is set.
func (h Header) IsResponse() bool { return h.Flags&FlagResponse != 0 }

// IsInitiator reports whether the Initiator flag is set (sent by the original initiator).
func (h Header) IsInitiator() bool { return h.Flags&FlagInitiator != 0 }

// put writes h into the first HeaderLen bytes of b.
func (h Header) put(b []byte) {
	copy(b[0:8], h.SPIi[:])
	copy(b[8:16], h.SPIr[:])
	b[16] = byte(h.NextPayload)
	b[17] = h.Version
	b[18] = byte(h.Exchange)
	b[19] = byte(h.Flags)
	binary.BigEndian.PutUint32(b[20:24], h.MessageID)
	binary.BigEndian.PutUint32(b[24:28], h.Length)
}
