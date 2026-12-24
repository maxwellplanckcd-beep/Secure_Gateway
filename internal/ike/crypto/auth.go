package crypto

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	_ "crypto/sha512" // SHA-384 and SHA-512 for signatures and PRFs
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"

	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/message"
)

// Errors of VerifyAuth.
var (
	ErrBadSignature      = errors.New("ike: AUTH signature does not verify")
	ErrUnsupportedMethod = errors.New("ike: unsupported authentication method")
)

// SignedOctets builds what an AUTH payload signs (RFC 7296 §2.15):
//
//	RealMessage | NonceOfTheOtherSide | prf(SK_p, ID payload body)
//
// realMessage is the signer's own IKE_SA_INIT message, byte for byte as it was on the wire.
func SignedOctets(prf uint16, realMessage, otherNonce, skp []byte, id *message.ID) []byte {
	body := append([]byte{byte(id.IDType), 0, 0, 0}, id.Data...)
	return concat(realMessage, otherNonce, PRF(prf, skp, body))
}

// Hash algorithm numbers of the SIGNATURE_HASH_ALGORITHMS notify (RFC 7427 §7).
const (
	SigHashSHA256 uint16 = 2
	SigHashSHA384 uint16 = 3
	SigHashSHA512 uint16 = 4
)

// SignatureHashes is the notify data that announces the hashes VerifyAuth accepts.
func SignatureHashes() []byte {
	var b []byte
	for _, h := range []uint16{SigHashSHA256, SigHashSHA384, SigHashSHA512} {
		b = binary.BigEndian.AppendUint16(b, h)
	}
	return b
}

var (
	oidRSA    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1}
	oidPSS    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	oidMGF1   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}
	oidECDSA2 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3}
	oidSHA2   = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2}
)

// The AlgorithmIdentifiers we send (RFC 7427 appendix A).
var (
	algRSASHA256   = []byte{0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00}
	algECDSASHA256 = []byte{0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02}
	algECDSASHA384 = []byte{0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03}
)

// Sign makes our AUTH payload. digitalSignature says that the peer announced RFC 7427
// support for SHA-256; without it only the older methods are possible, and RSA with SHA-1
// only if allowSHA1 is set.
func Sign(key crypto.Signer, octets []byte, digitalSignature, allowSHA1 bool) (*message.Auth, error) {
	switch pub := key.Public().(type) {
	case *rsa.PublicKey:
		if digitalSignature {
			sig, err := key.Sign(rand.Reader, digest(crypto.SHA256, octets), crypto.SHA256)
			return rfc7427(algRSASHA256, sig), err
		}
		if !allowSHA1 {
			return nil, fmt.Errorf("%w: the peer supports only RSA with SHA-1", ErrUnsupportedMethod)
		}
		sig, err := key.Sign(rand.Reader, digest(crypto.SHA1, octets), crypto.SHA1)
		return &message.Auth{Method: message.AuthRSASignature, Data: sig}, err
	case *ecdsa.PublicKey:
		h, alg, method := crypto.SHA256, algECDSASHA256, message.AuthECDSA256
		if pub.Curve == elliptic.P384() {
			h, alg, method = crypto.SHA384, algECDSASHA384, message.AuthECDSA384
		} else if pub.Curve != elliptic.P256() {
			return nil, fmt.Errorf("%w: ECDSA curve %s", ErrUnsupportedMethod, pub.Curve.Params().Name)
		}
		sig, err := key.Sign(rand.Reader, digest(h, octets), h)
		if err != nil || digitalSignature {
			return rfc7427(alg, sig), err
		}
		raw, err := rawECDSA(sig, (pub.Curve.Params().BitSize+7)/8)
		return &message.Auth{Method: method, Data: raw}, err
	}
	return nil, fmt.Errorf("%w: key type %T", ErrUnsupportedMethod, key.Public())
}

func rfc7427(alg, sig []byte) *message.Auth {
	return &message.Auth{Method: message.AuthDigitalSignature, Data: concat([]byte{byte(len(alg))}, alg, sig)}
}

// rawECDSA converts a DER signature to r ‖ s, the format of methods 9 to 11 (RFC 4754 §7).
func rawECDSA(der []byte, size int) ([]byte, error) {
	var sig struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &sig); err != nil {
		return nil, err
	}
	return append(sig.R.FillBytes(make([]byte, size)), sig.S.FillBytes(make([]byte, size))...), nil
}

// VerifyAuth checks the peer's AUTH payload with the public key from its certificate. Shared
// keys (method 2) are never accepted (TS 33.320 §7.2.5.1).
func VerifyAuth(pub crypto.PublicKey, a *message.Auth, octets []byte, allowSHA1 bool) error {
	switch a.Method {
	case message.AuthDigitalSignature:
		return verifyRFC7427(pub, a.Data, octets)
	case message.AuthRSASignature:
		k, ok := pub.(*rsa.PublicKey)
		if !ok || !allowSHA1 {
			return fmt.Errorf("%w: RSA with SHA-1", ErrUnsupportedMethod)
		}
		return result(rsa.VerifyPKCS1v15(k, crypto.SHA1, digest(crypto.SHA1, octets), a.Data) == nil)
	case message.AuthECDSA256:
		return verifyRawECDSA(pub, elliptic.P256(), crypto.SHA256, a.Data, octets)
	case message.AuthECDSA384:
		return verifyRawECDSA(pub, elliptic.P384(), crypto.SHA384, a.Data, octets)
	case message.AuthECDSA521:
		return verifyRawECDSA(pub, elliptic.P521(), crypto.SHA512, a.Data, octets)
	}
	return fmt.Errorf("%w: %d", ErrUnsupportedMethod, a.Method)
}

func verifyRawECDSA(pub crypto.PublicKey, c elliptic.Curve, h crypto.Hash, sig, octets []byte) error {
	k, ok := pub.(*ecdsa.PublicKey)
	size := (c.Params().BitSize + 7) / 8
	if !ok || k.Curve != c || len(sig) != 2*size {
		return ErrBadSignature
	}
	r, s := new(big.Int).SetBytes(sig[:size]), new(big.Int).SetBytes(sig[size:])
	der, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
	return result(err == nil && ecdsa.VerifyASN1(k, digest(h, octets), der))
}

// verifyRFC7427 checks data = length ‖ AlgorithmIdentifier ‖ signature.
func verifyRFC7427(pub crypto.PublicKey, data, octets []byte) error {
	if len(data) < 1 || len(data) < 1+int(data[0]) {
		return fmt.Errorf("%w: truncated algorithm identifier", ErrBadSignature)
	}
	algDER, sig := data[1:1+int(data[0])], data[1+int(data[0]):]
	var alg pkix.AlgorithmIdentifier
	if rest, err := asn1.Unmarshal(algDER, &alg); err != nil || len(rest) != 0 {
		return fmt.Errorf("%w: malformed algorithm identifier", ErrBadSignature)
	}

	switch k := pub.(type) {
	case *rsa.PublicKey:
		if alg.Algorithm.Equal(oidPSS) {
			return verifyPSS(k, alg.Parameters.FullBytes, sig, octets)
		}
		// 1.2.840.113549.1.1.{11,12,13} = sha{256,384,512}WithRSAEncryption
		if h, ok := lastArc(alg.Algorithm, oidRSA, 11); ok {
			return result(rsa.VerifyPKCS1v15(k, h, digest(h, octets), sig) == nil)
		}
	case *ecdsa.PublicKey:
		// 1.2.840.10045.4.3.{2,3,4} = ecdsa-with-SHA{256,384,512}
		if h, ok := lastArc(alg.Algorithm, oidECDSA2, 2); ok {
			return result(ecdsa.VerifyASN1(k, digest(h, octets), sig))
		}
	}
	return fmt.Errorf("%w: signature algorithm %v with %T", ErrUnsupportedMethod, alg.Algorithm, pub)
}

// lastArc matches oid = prefix.{first, first+1, first+2} and returns SHA-256, -384 or -512.
func lastArc(oid, prefix asn1.ObjectIdentifier, first int) (crypto.Hash, bool) {
	if len(oid) != len(prefix)+1 || !oid[:len(prefix)].Equal(prefix) {
		return 0, false
	}
	switch oid[len(prefix)] - first {
	case 0:
		return crypto.SHA256, true
	case 1:
		return crypto.SHA384, true
	case 2:
		return crypto.SHA512, true
	}
	return 0, false
}

func verifyPSS(k *rsa.PublicKey, params, sig, octets []byte) error {
	var p struct {
		Hash pkix.AlgorithmIdentifier `asn1:"explicit,optional,tag:0"`
		MGF  pkix.AlgorithmIdentifier `asn1:"explicit,optional,tag:1"`
		Salt int                      `asn1:"explicit,optional,tag:2,default:20"`
	}
	if rest, err := asn1.Unmarshal(params, &p); err != nil || len(rest) != 0 {
		return fmt.Errorf("%w: malformed PSS parameters", ErrBadSignature)
	}
	// An absent hash means SHA-1, which is not accepted.
	h, ok := lastArc(p.Hash.Algorithm, oidSHA2, 1)
	if !ok || !p.MGF.Algorithm.Equal(oidMGF1) || p.Salt < 0 {
		return fmt.Errorf("%w: PSS with unsupported parameters", ErrUnsupportedMethod)
	}
	var mgfHash pkix.AlgorithmIdentifier
	if _, err := asn1.Unmarshal(p.MGF.Parameters.FullBytes, &mgfHash); err != nil || !mgfHash.Algorithm.Equal(p.Hash.Algorithm) {
		return fmt.Errorf("%w: PSS with a different MGF1 hash", ErrUnsupportedMethod)
	}
	return result(rsa.VerifyPSS(k, h, digest(h, octets), sig, &rsa.PSSOptions{SaltLength: p.Salt, Hash: h}) == nil)
}

func result(ok bool) error {
	if !ok {
		return ErrBadSignature
	}
	return nil
}

func digest(h crypto.Hash, b []byte) []byte {
	d := h.New()
	d.Write(b)
	return d.Sum(nil)
}
