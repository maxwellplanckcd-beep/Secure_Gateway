package crypto

import (
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"

	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/message"
)

// ErrInvalidKE reports a peer public value that must be rejected (RFC 6989).
var ErrInvalidKE = errors.New("ike: invalid key exchange value")

// KeyExchange is our half of one Diffie-Hellman exchange. Use it once.
type KeyExchange struct {
	group uint16
	ec    *ecdh.PrivateKey // NIST curves and X25519
	x     *big.Int         // MODP: the private exponent
}

// modp2048 is group 14 (RFC 3526 §3); its generator is 2.
var modp2048 = func() *big.Int {
	p, ok := new(big.Int).SetString("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"+
		"29024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"+
		"4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5"+
		"AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"+
		"83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C"+
		"32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"+
		"3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)
	if !ok {
		panic("bad MODP-2048 constant")
	}
	return p
}()

const modp2048Len = 256

func curve(group uint16) ecdh.Curve {
	switch group {
	case message.KEECP256:
		return ecdh.P256()
	case message.KEECP384:
		return ecdh.P384()
	case message.KEECP521:
		return ecdh.P521()
	case message.KECurve25519:
		return ecdh.X25519()
	}
	return nil
}

// NewKeyExchange generates a key pair for group.
func NewKeyExchange(group uint16) (*KeyExchange, error) {
	if c := curve(group); c != nil {
		k, err := c.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return &KeyExchange{group: group, ec: k}, nil
	}
	if group == message.KEModp2048 {
		// 256 random bits are more than twice the ~112-bit strength of the group.
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return nil, err
		}
		buf[0] |= 0x80
		return &KeyExchange{group: group, x: new(big.Int).SetBytes(buf)}, nil
	}
	return nil, fmt.Errorf("ike: unsupported key exchange group %d", group)
}

// Public returns our public value in the encoding of the KE payload.
func (k *KeyExchange) Public() []byte {
	if k.ec == nil {
		return new(big.Int).Exp(big.NewInt(2), k.x, modp2048).FillBytes(make([]byte, modp2048Len))
	}
	b := k.ec.PublicKey().Bytes()
	if k.group == message.KECurve25519 {
		return b
	}
	return b[1:] // RFC 5903 sends X ‖ Y without the leading 0x04
}

// Shared returns the shared secret g^ir for the peer's KE data.
func (k *KeyExchange) Shared(peer []byte) ([]byte, error) {
	if k.ec == nil {
		y := new(big.Int).SetBytes(peer)
		max := new(big.Int).Sub(modp2048, big.NewInt(1))
		if len(peer) != modp2048Len || y.Cmp(big.NewInt(1)) <= 0 || y.Cmp(max) >= 0 {
			return nil, ErrInvalidKE
		}
		return y.Exp(y, k.x, modp2048).FillBytes(make([]byte, modp2048Len)), nil
	}
	if k.group != message.KECurve25519 {
		peer = append([]byte{4}, peer...)
	}
	pub, err := k.ec.Curve().NewPublicKey(peer) // rejects points that are not on the curve
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKE, err)
	}
	secret, err := k.ec.ECDH(pub) // rejects X25519 values that give an all-zero secret
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKE, err)
	}
	return secret, nil
}
