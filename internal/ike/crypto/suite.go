package crypto

import (
	"crypto"
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/message"
)

// Suite is one complete choice of IKE SA algorithms.
type Suite struct {
	Encr    uint16 // message.EncrAESGCM16 or message.EncrAESCBC
	KeyBits int    // 128 or 256
	Integ   uint16 // message.IntegNone with AES-GCM
	PRF     uint16
	KE      uint16
}

// ESPSuite is one complete choice of Child SA algorithms. KE groups are negotiated only when
// a Child SA is rekeyed with a fresh key exchange (PFS).
type ESPSuite struct {
	Encr    uint16
	KeyBits int
	Integ   uint16
}

var encrNames = map[string]struct {
	id   uint16
	bits int
}{
	"aes128gcm16": {message.EncrAESGCM16, 128},
	"aes256gcm16": {message.EncrAESGCM16, 256},
	"aes128":      {message.EncrAESCBC, 128},
	"aes256":      {message.EncrAESCBC, 256},
}

var integNames = map[string]uint16{"sha256": message.IntegHMACSHA2_256_128}

var prfNames = map[string]uint16{
	"prfsha256": message.PRFHMACSHA2_256,
	"prfsha384": message.PRFHMACSHA2_384,
	"prfsha512": message.PRFHMACSHA2_512,
}

var keNames = map[string]uint16{
	"ecp256": message.KEECP256, "ecp384": message.KEECP384, "ecp521": message.KEECP521,
	"x25519": message.KECurve25519, "modp2048": message.KEModp2048,
}

// ParseSuite reads an IKE proposal string: "aes128gcm16-prfsha256-ecp256", or with AES-CBC
// "aes128-sha256-prfsha256-ecp256". Unknown words are errors.
func ParseSuite(s string) (Suite, error) {
	parts := strings.Split(s, "-")
	enc, ok := encrNames[parts[0]]
	if !ok {
		return Suite{}, fmt.Errorf("proposal %q: unknown encryption %q", s, parts[0])
	}
	suite := Suite{Encr: enc.id, KeyBits: enc.bits}
	parts = parts[1:]
	if enc.id == message.EncrAESCBC {
		if len(parts) == 0 || integNames[parts[0]] == 0 {
			return Suite{}, fmt.Errorf("proposal %q: AES-CBC needs an integrity algorithm (sha256)", s)
		}
		suite.Integ = integNames[parts[0]]
		parts = parts[1:]
	}
	if len(parts) != 2 {
		return Suite{}, fmt.Errorf("proposal %q: want <encryption>[-<integrity>]-<prf>-<group>", s)
	}
	if suite.PRF, ok = prfNames[parts[0]]; !ok {
		return Suite{}, fmt.Errorf("proposal %q: unknown prf %q", s, parts[0])
	}
	if suite.KE, ok = keNames[parts[1]]; !ok {
		return Suite{}, fmt.Errorf("proposal %q: unknown group %q", s, parts[1])
	}
	return suite, nil
}

// ParseESPSuite reads an ESP proposal string: "aes128gcm16-noesn" or "aes128-sha256-noesn".
// Extended sequence numbers are not supported in v1, so "esn" is an error.
func ParseESPSuite(s string) (ESPSuite, error) {
	parts := strings.Split(s, "-")
	enc, ok := encrNames[parts[0]]
	if !ok {
		return ESPSuite{}, fmt.Errorf("proposal %q: unknown encryption %q", s, parts[0])
	}
	suite := ESPSuite{Encr: enc.id, KeyBits: enc.bits}
	parts = parts[1:]
	if enc.id == message.EncrAESCBC {
		if len(parts) == 0 || integNames[parts[0]] == 0 {
			return ESPSuite{}, fmt.Errorf("proposal %q: AES-CBC needs an integrity algorithm (sha256)", s)
		}
		suite.Integ = integNames[parts[0]]
		parts = parts[1:]
	}
	if len(parts) != 1 || parts[0] != "noesn" {
		return ESPSuite{}, fmt.Errorf("proposal %q: want <encryption>[-<integrity>]-noesn", s)
	}
	return suite, nil
}

// KeymatLen is the number of KEYMAT bytes one ESP SA (one direction) takes: the encryption
// key, then the salt (AES-GCM, RFC 4106 §8.1) or the integrity key (RFC 7296 §2.17).
func (s ESPSuite) KeymatLen() int {
	if s.Encr == message.EncrAESGCM16 {
		return s.KeyBits/8 + 4
	}
	return s.KeyBits/8 + 32
}

func encrTransform(encr uint16, bits int) message.Transform {
	return message.Transform{Type: message.TransformENCR, ID: encr, Attributes: []message.Attribute{{
		Type: message.AttrKeyLength, TV: true, Value: binary.BigEndian.AppendUint16(nil, uint16(bits)),
	}}}
}

// Transforms returns the transforms of s, as sent in an SA payload.
func (s Suite) Transforms() []message.Transform {
	ts := []message.Transform{encrTransform(s.Encr, s.KeyBits)}
	if s.Integ != message.IntegNone {
		ts = append(ts, message.Transform{Type: message.TransformINTEG, ID: s.Integ})
	}
	return append(ts,
		message.Transform{Type: message.TransformPRF, ID: s.PRF},
		message.Transform{Type: message.TransformKE, ID: s.KE})
}

// Transforms returns the transforms of s. ke is the group of a rekey with PFS, or 0.
func (s ESPSuite) Transforms(ke uint16) []message.Transform {
	ts := []message.Transform{encrTransform(s.Encr, s.KeyBits)}
	if s.Integ != message.IntegNone {
		ts = append(ts, message.Transform{Type: message.TransformINTEG, ID: s.Integ})
	}
	if ke != 0 {
		ts = append(ts, message.Transform{Type: message.TransformKE, ID: ke})
	}
	return append(ts, message.Transform{Type: message.TransformESN, ID: message.ESNNo})
}

// keyLength returns the Key Length attribute of t in bits, or 0 if there is none.
func keyLength(t message.Transform) int {
	for _, a := range t.Attributes {
		if a.Type == message.AttrKeyLength && len(a.Value) == 2 {
			return int(binary.BigEndian.Uint16(a.Value))
		}
	}
	return 0
}

// offers reports whether p contains the transform want. A transform with an attribute we do
// not know is never a match (RFC 7296 §3.3.6).
func offers(p message.Proposal, want message.Transform) bool {
	for _, t := range p.Transforms {
		if t.Type != want.Type || t.ID != want.ID || keyLength(t) != keyLength(want) {
			continue
		}
		known := true
		for _, a := range t.Attributes {
			known = known && a.Type == message.AttrKeyLength
		}
		if known {
			return true
		}
	}
	return false
}

// hasType reports whether p offers any transform of type tt other than "none" (ID 0).
func hasType(p message.Proposal, tt message.TransformType) bool {
	for _, t := range p.Transforms {
		if t.Type == tt && t.ID != 0 {
			return true
		}
	}
	return false
}

// onlyTypes reports whether every transform type in p is in allowed. A proposal with a type
// we don't understand must not be chosen (RFC 7296 §3.3.6).
func onlyTypes(p message.Proposal, allowed ...message.TransformType) bool {
	for _, t := range p.Transforms {
		found := false
		for _, a := range allowed {
			found = found || t.Type == a
		}
		if !found {
			return false
		}
	}
	return true
}

// SelectIKE picks the first of the peer's proposals that matches one of ours, and returns the
// suite with that proposal (its number and SPI are needed for the answer). keGroup is the
// group of the KE payload: among equal choices the suite that uses it wins, which saves a
// round trip.
func SelectIKE(offered []message.Proposal, ours []Suite, keGroup uint16) (Suite, message.Proposal, bool) {
	for _, p := range offered {
		if p.Protocol != message.ProtocolIKE || !onlyTypes(p, message.TransformENCR,
			message.TransformPRF, message.TransformINTEG, message.TransformKE) {
			continue
		}
		var match *Suite
		for i, s := range ours {
			if s.Integ == message.IntegNone && hasType(p, message.TransformINTEG) {
				continue // an AEAD must not be combined with an integrity algorithm (RFC 5282 §8)
			}
			ok := true
			for _, t := range s.Transforms() {
				ok = ok && offers(p, t)
			}
			if ok && s.KE == keGroup {
				return s, p, true
			}
			if ok && match == nil {
				match = &ours[i]
			}
		}
		if match != nil {
			return *match, p, true
		}
	}
	return Suite{}, message.Proposal{}, false
}

// SelectESP picks the first ESP proposal that matches one of ours. groups are the key
// exchange groups we accept for PFS. ke is the chosen group, or 0 for none: a proposal that
// offers only groups we don't accept is skipped. prefer is the group of the KE payload, if any.
func SelectESP(offered []message.Proposal, ours []ESPSuite, groups []uint16, prefer uint16) (s ESPSuite, p message.Proposal, ke uint16, ok bool) {
	for _, p := range offered {
		if p.Protocol != message.ProtocolESP || len(p.SPI) != 4 || !onlyTypes(p, message.TransformENCR,
			message.TransformINTEG, message.TransformKE, message.TransformESN) {
			continue
		}
		// "No ESN" must be offered; a missing ESN transform means the same (RFC 7296 §3.3.3).
		if !offers(p, message.Transform{Type: message.TransformESN, ID: message.ESNNo}) &&
			hasType(p, message.TransformESN) {
			continue
		}
		ke, keOK := selectGroup(p, groups, prefer)
		if !keOK {
			continue
		}
		for _, s := range ours {
			if s.Integ == message.IntegNone && hasType(p, message.TransformINTEG) {
				continue
			}
			if offers(p, encrTransform(s.Encr, s.KeyBits)) && (s.Integ == message.IntegNone ||
				offers(p, message.Transform{Type: message.TransformINTEG, ID: s.Integ})) {
				return s, p, ke, true
			}
		}
	}
	return ESPSuite{}, message.Proposal{}, 0, false
}

func selectGroup(p message.Proposal, groups []uint16, prefer uint16) (uint16, bool) {
	if !hasType(p, message.TransformKE) {
		return 0, true
	}
	var first uint16
	for _, g := range groups {
		if !offers(p, message.Transform{Type: message.TransformKE, ID: g}) {
			continue
		}
		if g == prefer {
			return g, true
		}
		if first == 0 {
			first = g
		}
	}
	return first, first != 0
}

// prfHash returns the hash function under an HMAC PRF.
func prfHash(prf uint16) crypto.Hash {
	switch prf {
	case message.PRFHMACSHA2_384:
		return crypto.SHA384
	case message.PRFHMACSHA2_512:
		return crypto.SHA512
	}
	return crypto.SHA256
}

// ParseGroup reads the name of a key exchange group, for example "ecp256".
func ParseGroup(s string) (uint16, error) {
	g, ok := keNames[s]
	if !ok {
		return 0, fmt.Errorf("unknown group %q", s)
	}
	return g, nil
}
