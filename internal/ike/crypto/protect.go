package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/message"
)

// ErrAuthFailed means the ICV of an encrypted payload is wrong. The message must be dropped
// without an answer: anyone could have sent it.
var ErrAuthFailed = errors.New("ike: message authentication failed")

// Protector encrypts or decrypts SK and SKF payloads in one direction of an IKE SA.
//
//	AES-GCM (RFC 5282):  body = IV (8) ‖ ciphertext ‖ ICV (16)
//	AES-CBC + HMAC:      body = IV (16) ‖ ciphertext ‖ ICV (16), encrypt-then-MAC
//
// The plaintext is the inner payloads, padding, and a Pad Length byte. It is not safe for
// concurrent use: each belongs to one IKE SA actor.
type Protector struct {
	aead  cipher.AEAD
	salt  []byte
	iv    uint64 // AES-GCM: a counter, so an IV never repeats under one key
	block cipher.Block
	integ []byte
}

// NewProtector creates the protection for one direction from its SK_e and SK_a keys.
func NewProtector(s Suite, ek, ak []byte) (*Protector, error) {
	keyLen := s.KeyBits / 8
	if len(ek) < keyLen {
		return nil, fmt.Errorf("ike: encryption key of %d bytes", len(ek))
	}
	block, err := aes.NewCipher(ek[:keyLen])
	if err != nil {
		return nil, err
	}
	if s.Encr != message.EncrAESGCM16 {
		return &Protector{block: block, integ: ak}, nil
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Protector{aead: aead, salt: ek[keyLen:]}, nil
}

const (
	gcmIVLen  = 8
	icvLen    = 16
	cbcMACLen = 16 // HMAC-SHA2-256-128
)

// sealedLen returns the body length for n bytes of inner payloads.
func (p *Protector) sealedLen(n int) int {
	if p.aead != nil {
		return gcmIVLen + n + 1 + icvLen
	}
	padded := (n + 1 + aes.BlockSize - 1) / aes.BlockSize * aes.BlockSize
	return aes.BlockSize + padded + cbcMACLen
}

// maxPlain returns how many bytes of inner payloads fit a body of n bytes.
func (p *Protector) maxPlain(n int) int {
	if p.aead != nil {
		return n - gcmIVLen - 1 - icvLen
	}
	return (n-aes.BlockSize-cbcMACLen)/aes.BlockSize*aes.BlockSize - 1
}

// seal appends the protected body to prefix, which is everything from the start of the IKE
// header to the end of the SK header, with its length fields already final.
func (p *Protector) seal(prefix, plain []byte) ([]byte, error) {
	if p.aead != nil {
		iv := binary.BigEndian.AppendUint64(nil, p.iv)
		p.iv++
		pt := append(append(make([]byte, 0, len(plain)+1), plain...), 0) // Pad Length 0
		out := append(prefix[:len(prefix):len(prefix)], iv...)
		return p.aead.Seal(out, append(append([]byte{}, p.salt...), iv...), pt, prefix), nil
	}
	pad := p.sealedLen(len(plain)) - aes.BlockSize - cbcMACLen - len(plain) - 1
	pt := append(append(append([]byte{}, plain...), make([]byte, pad)...), byte(pad))
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	cipher.NewCBCEncrypter(p.block, iv).CryptBlocks(pt, pt)
	out := append(append(prefix[:len(prefix):len(prefix)], iv...), pt...)
	mac := hmac.New(sha256.New, p.integ)
	mac.Write(out)
	return append(out, mac.Sum(nil)[:cbcMACLen]...), nil
}

// open checks and decrypts body and returns the inner payloads without padding. prefix is
// everything in the message before body.
func (p *Protector) open(prefix, body []byte) ([]byte, error) {
	var pt []byte
	if p.aead != nil {
		if len(body) < gcmIVLen+1+icvLen {
			return nil, ErrAuthFailed
		}
		nonce := append(append([]byte{}, p.salt...), body[:gcmIVLen]...)
		var err error
		if pt, err = p.aead.Open(nil, nonce, body[gcmIVLen:], prefix); err != nil {
			return nil, ErrAuthFailed
		}
	} else {
		n := len(body) - aes.BlockSize - cbcMACLen
		if n < aes.BlockSize || n%aes.BlockSize != 0 {
			return nil, ErrAuthFailed
		}
		mac := hmac.New(sha256.New, p.integ)
		mac.Write(prefix)
		mac.Write(body[:aes.BlockSize+n])
		// Constant time, and before decrypting: no padding oracle.
		if !hmac.Equal(mac.Sum(nil)[:cbcMACLen], body[aes.BlockSize+n:]) {
			return nil, ErrAuthFailed
		}
		pt = make([]byte, n)
		cipher.NewCBCDecrypter(p.block, body[:aes.BlockSize]).CryptBlocks(pt, body[aes.BlockSize:aes.BlockSize+n])
	}
	pad := int(pt[len(pt)-1])
	if pad+1 > len(pt) {
		return nil, fmt.Errorf("%w: pad length %d in %d bytes", message.ErrBadLength, pad, len(pt))
	}
	return pt[:len(pt)-1-pad], nil
}

// Seal encodes h and ps as one protected message. When maxLen is not 0 and the message would
// be longer, it is split into SKF fragments of at most maxLen bytes each (RFC 7383).
func (p *Protector) Seal(h message.Header, ps []message.Payload, maxLen int) ([][]byte, error) {
	first, plain, err := message.EncodePayloads(ps)
	if err != nil {
		return nil, err
	}
	const skHeader = 4
	if n := message.HeaderLen + skHeader + p.sealedLen(len(plain)); maxLen == 0 || n <= maxLen {
		b, err := p.sealOne(h, &message.Encrypted{FirstInner: first}, plain)
		return [][]byte{b}, err
	}
	chunk := p.maxPlain(maxLen - message.HeaderLen - skHeader - 4)
	total := (len(plain) + chunk - 1) / max(chunk, 1)
	if chunk < 1 || total > 0xffff {
		return nil, fmt.Errorf("ike: cannot fragment %d bytes into messages of %d", len(plain), maxLen)
	}
	var out [][]byte
	for i := range total {
		inner := message.PayloadNone
		if i == 0 {
			inner = first
		}
		part := plain[i*chunk : min((i+1)*chunk, len(plain))]
		b, err := p.sealOne(h, &message.EncryptedFragment{FirstInner: inner, Number: uint16(i + 1), Total: uint16(total)}, part)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}

// sealOne encodes the message with a body of zeros to get every length field right, then
// replaces that body with the protected one.
func (p *Protector) sealOne(h message.Header, box message.Payload, plain []byte) ([]byte, error) {
	n := p.sealedLen(len(plain))
	switch q := box.(type) {
	case *message.Encrypted:
		q.Body = make([]byte, n)
	case *message.EncryptedFragment:
		q.Body = make([]byte, n)
	}
	b, err := (&message.Message{Header: h, Payloads: []message.Payload{box}}).Encode()
	if err != nil {
		return nil, err
	}
	return p.seal(b[:len(b)-n], plain)
}

// Open decrypts the SK payload of raw, whose decoded form is sk, and returns its payloads.
func (p *Protector) Open(raw []byte, sk *message.Encrypted) ([]message.Payload, error) {
	plain, err := p.open(raw[:len(raw)-len(sk.Body)], sk.Body)
	if err != nil {
		return nil, err
	}
	return message.DecodePayloads(sk.FirstInner, plain)
}

// OpenFragment decrypts one SKF payload and returns its piece of the plaintext.
func (p *Protector) OpenFragment(raw []byte, skf *message.EncryptedFragment) ([]byte, error) {
	return p.open(raw[:len(raw)-len(skf.Body)], skf.Body)
}
