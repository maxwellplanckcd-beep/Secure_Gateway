package crypto

import (
	"crypto/hmac"

	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/message"
)

// Keys are the seven keys of an IKE SA (RFC 7296 §2.14).
type Keys struct {
	D, Ai, Ar, Ei, Er, Pi, Pr []byte
}

// PRF is prf(key, data) for an HMAC PRF. The data may come in several pieces.
func PRF(prf uint16, key []byte, data ...[]byte) []byte {
	m := hmac.New(prfHash(prf).New, key)
	for _, d := range data {
		m.Write(d)
	}
	return m.Sum(nil)
}

// PRFPlus is prf+ (RFC 7296 §2.13): n bytes, T1 | T2 | … with Ti = prf(key, Ti-1 | seed | i).
// n is limited to 255 blocks, far more than any suite here needs.
func PRFPlus(prf uint16, key, seed []byte, n int) []byte {
	var out, t []byte
	for i := byte(1); len(out) < n; i++ {
		if i == 0 {
			panic("ike: prf+ output too long")
		}
		t = PRF(prf, key, t, seed, []byte{i})
		out = append(out, t...)
	}
	return out[:n]
}

// SKEYSEED is the first step of the key derivation for a new IKE SA: prf(Ni | Nr, g^ir).
func SKEYSEED(prf uint16, ni, nr, shared []byte) []byte {
	return PRF(prf, concat(ni, nr), shared)
}

// RekeySKEYSEED is the same step for an IKE SA rekey: prf(SK_d(old), g^ir | Ni | Nr), with the
// prf of the old IKE SA (RFC 7296 §2.18).
func RekeySKEYSEED(oldPRF uint16, oldD, shared, ni, nr []byte) []byte {
	return PRF(oldPRF, oldD, shared, ni, nr)
}

// DeriveKeys stretches SKEYSEED into the keys of an IKE SA.
func DeriveKeys(s Suite, skeyseed, ni, nr []byte, spii, spir [8]byte) Keys {
	prfLen := prfHash(s.PRF).Size()
	encLen, integLen := s.KeyBits/8, 0
	if s.Encr == message.EncrAESGCM16 {
		encLen += 4 // the salt (RFC 5282 §7.1)
	} else {
		integLen = 32
	}
	mat := PRFPlus(s.PRF, skeyseed, concat(ni, nr, spii[:], spir[:]), 3*prfLen+2*integLen+2*encLen)
	next := func(n int) []byte {
		k := mat[:n:n]
		mat = mat[n:]
		return k
	}
	return Keys{
		D: next(prfLen), Ai: next(integLen), Ar: next(integLen),
		Ei: next(encLen), Er: next(encLen), Pi: next(prfLen), Pr: next(prfLen),
	}
}

// ChildKeymat derives the keys of a Child SA (RFC 7296 §2.17). in protects traffic from the
// initiator to the responder, out the other direction. shared is nil without PFS.
func ChildKeymat(prf uint16, skd, shared, ni, nr []byte, esp ESPSuite) (i2r, r2i []byte) {
	n := esp.KeymatLen()
	mat := PRFPlus(prf, skd, concat(shared, ni, nr), 2*n)
	return mat[:n:n], mat[n:]
}

func concat(bs ...[]byte) []byte {
	var out []byte
	for _, b := range bs {
		out = append(out, b...)
	}
	return out
}
