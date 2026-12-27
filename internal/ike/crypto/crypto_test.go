package crypto

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/message"
)

// The golden values come from the lab's strongSwan session testdata/ref/nat-rsa: its level-4
// log prints every key, and message/testdata holds its messages.

const refLog = "../../../testdata/ref/nat-rsa.charon.log"

var dumpLine = regexp.MustCompile(`\[IKE\] +\d+: ((?:[0-9A-F]{2} )+)`)

// golden returns the first value logged under label.
func golden(t testing.TB, label string) []byte {
	t.Helper()
	f, err := os.Open(refLog)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []byte
	on := false
	for sc := bufio.NewScanner(f); sc.Scan(); {
		if !on {
			on = strings.Contains(sc.Text(), "] "+label+" => ")
			continue
		}
		m := dumpLine.FindStringSubmatch(sc.Text())
		if m == nil {
			break
		}
		b, err := hex.DecodeString(strings.ReplaceAll(m[1], " ", ""))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, b...)
	}
	if len(out) == 0 {
		t.Fatalf("no %q in %s", label, refLog)
	}
	return out
}

func raw(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("../message/testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func decode(t testing.TB, b []byte) *message.Message {
	t.Helper()
	m, err := message.Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func find[T message.Payload](t testing.TB, ps []message.Payload) T {
	t.Helper()
	for _, p := range ps {
		if q, ok := p.(T); ok {
			return q
		}
	}
	var zero T
	t.Fatalf("no %T", zero)
	return zero
}

var refSuite = Suite{Encr: message.EncrAESGCM16, KeyBits: 128, PRF: message.PRFHMACSHA2_256, KE: message.KEECP256}

func refKeys(t testing.TB) (Keys, []byte, []byte) {
	req, resp := decode(t, raw(t, "ike_sa_init_req.bin")), decode(t, raw(t, "ike_sa_init_resp.bin"))
	ni, nr := find[*message.Nonce](t, req.Payloads).Data, find[*message.Nonce](t, resp.Payloads).Data
	seed := SKEYSEED(refSuite.PRF, ni, nr, golden(t, "key exchange secret"))
	if !bytes.Equal(seed, golden(t, "SKEYSEED")) {
		t.Fatalf("SKEYSEED = %x", seed)
	}
	return DeriveKeys(refSuite, seed, ni, nr, resp.Header.SPIi, resp.Header.SPIr), ni, nr
}

func TestGoldenKeys(t *testing.T) {
	k, ni, nr := refKeys(t)
	for label, got := range map[string][]byte{
		"Sk_d secret": k.D, "Sk_ei secret": k.Ei, "Sk_er secret": k.Er,
		"Sk_pi secret": k.Pi, "Sk_pr secret": k.Pr,
	} {
		if want := golden(t, label); !bytes.Equal(got, want) {
			t.Errorf("%s = %x, want %x", label, got, want)
		}
	}
	if len(k.Ai)+len(k.Ar) != 0 {
		t.Error("AES-GCM must not have SK_a keys")
	}
	// Checked by decrypting the captured ESP packets with these keys (lab/show.sh).
	in, out := ChildKeymat(refSuite.PRF, k.D, nil, ni, nr, ESPSuite{Encr: message.EncrAESGCM16, KeyBits: 128})
	if hex.EncodeToString(in) != "16304f1736db95fe4b0adad071c82bf2aff73ffd" ||
		hex.EncodeToString(out) != "6d4241cb75fc1fc7d298d22a049cb79aa7f315b5" {
		t.Errorf("child keymat = %x, %x", in, out)
	}
}

func TestGoldenDecrypt(t *testing.T) {
	k, _, _ := refKeys(t)
	for _, tt := range []struct {
		side string
		key  []byte
	}{{"req", k.Ei}, {"resp", k.Er}} {
		p, err := NewProtector(refSuite, tt.key, nil)
		if err != nil {
			t.Fatal(err)
		}
		var plain []byte
		for _, f := range []string{"1", "2"} {
			b := raw(t, "ike_auth_"+tt.side+"_frag"+f+".bin")
			part, err := p.OpenFragment(b, find[*message.EncryptedFragment](t, decode(t, b).Payloads))
			if err != nil {
				t.Fatalf("%s fragment %s: %v", tt.side, f, err)
			}
			plain = append(plain, part...)
			b[20] ^= 1 // one flipped header bit must be noticed
			if _, err := p.OpenFragment(b, find[*message.EncryptedFragment](t, decode(t, b).Payloads)); !errors.Is(err, ErrAuthFailed) {
				t.Errorf("changed header: %v, want ErrAuthFailed", err)
			}
		}
		if !bytes.Equal(plain, raw(t, "ike_auth_"+tt.side+"_inner.bin")) {
			t.Errorf("%s: wrong plaintext", tt.side)
		}
	}
}

// TestGoldenAuth verifies both strongSwan signatures from the reference session.
func TestGoldenAuth(t *testing.T) {
	k, ni, nr := refKeys(t)
	for _, tt := range []struct {
		name      string
		first     message.PayloadType
		msg, n, p []byte
	}{
		{"req", message.PayloadIDi, raw(t, "ike_sa_init_req.bin"), nr, k.Pi},
		{"resp", message.PayloadIDr, raw(t, "ike_sa_init_resp.bin"), ni, k.Pr},
	} {
		ps, err := message.DecodePayloads(tt.first, raw(t, "ike_auth_"+tt.name+"_inner.bin"))
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(find[*message.Cert](t, ps).Data)
		if err != nil {
			t.Fatal(err)
		}
		octets := SignedOctets(refSuite.PRF, tt.msg, tt.n, tt.p, ps[0].(*message.ID))
		auth := find[*message.Auth](t, ps)
		if err := VerifyAuth(cert.PublicKey, auth, octets, false); err != nil {
			t.Errorf("%s: %v", tt.name, err)
		}
		octets[3] ^= 1
		if err := VerifyAuth(cert.PublicKey, auth, octets, false); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s with changed octets: %v", tt.name, err)
		}
	}
}

func TestGoldenHashes(t *testing.T) {
	req, resp := decode(t, raw(t, "ike_sa_init_req.bin")), decode(t, raw(t, "ike_sa_init_resp.bin"))
	notify := func(m *message.Message, nt message.NotifyType) []byte {
		for _, p := range m.Payloads {
			if n, ok := p.(*message.Notify); ok && n.NotifyType == nt {
				return n.Data
			}
		}
		return nil
	}
	h := req.Header
	if got := NATDetection(h.SPIi, h.SPIr, netip.MustParseAddrPort("192.168.100.2:500")); !bytes.Equal(got, notify(req, message.NotifyNATDetectionSourceIP)) {
		t.Errorf("NAT detection source = %x", got)
	}
	h = resp.Header
	if got := NATDetection(h.SPIi, h.SPIr, netip.MustParseAddrPort("198.51.100.1:500")); !bytes.Equal(got, notify(resp, message.NotifyNATDetectionSourceIP)) {
		t.Errorf("NAT detection response source = %x", got)
	}
}

func TestKeyExchange(t *testing.T) {
	sizes := map[string]int{"ecp256": 64, "ecp384": 96, "ecp521": 132, "x25519": 32, "modp2048": 256}
	for name, group := range keNames {
		t.Run(name, func(t *testing.T) {
			a, err := NewKeyExchange(group)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := NewKeyExchange(group)
			if len(a.Public()) != sizes[name] {
				t.Errorf("public value has %d bytes, want %d", len(a.Public()), sizes[name])
			}
			s1, err1 := a.Shared(b.Public())
			s2, err2 := b.Shared(a.Public())
			if err1 != nil || err2 != nil || !bytes.Equal(s1, s2) {
				t.Errorf("shared secrets differ (%v, %v)", err1, err2)
			}
			bad := map[string][]byte{"empty": nil, "zero": make([]byte, sizes[name]), "short": a.Public()[1:]}
			for what, v := range bad {
				if _, err := a.Shared(v); !errors.Is(err, ErrInvalidKE) {
					t.Errorf("%s peer value: %v, want ErrInvalidKE", what, err)
				}
			}
		})
	}
	if _, err := NewKeyExchange(1); err == nil {
		t.Error("group 1 accepted")
	}
}

func TestSealOpen(t *testing.T) {
	big := &message.VendorID{Data: bytes.Repeat([]byte("segw"), 700)}
	small := &message.VendorID{Data: []byte("x")}
	for _, name := range []string{"aes128gcm16-prfsha256-ecp256", "aes256gcm16-prfsha384-ecp384",
		"aes128-sha256-prfsha256-ecp256", "aes256-sha256-prfsha512-x25519"} {
		t.Run(name, func(t *testing.T) {
			s, err := ParseSuite(name)
			if err != nil {
				t.Fatal(err)
			}
			keys := DeriveKeys(s, []byte("seed"), []byte("ni"), []byte("nr"), [8]byte{1}, [8]byte{2})
			enc, err := NewProtector(s, keys.Ei, keys.Ai)
			if err != nil {
				t.Fatal(err)
			}
			dec, _ := NewProtector(s, keys.Ei, keys.Ai)
			h := message.Header{Version: 0x20, Exchange: message.ExchangeInformational, MessageID: 7}
			for _, ps := range [][]message.Payload{nil, {small}, {big, small}} {
				out, err := enc.Seal(h, ps, 0)
				if err != nil || len(out) != 1 {
					t.Fatalf("Seal: %d messages, %v", len(out), err)
				}
				sk := find[*message.Encrypted](t, decode(t, out[0]).Payloads)
				got, err := dec.Open(out[0], sk)
				if err != nil || len(got) != len(ps) || (len(ps) > 0 && !reflect.DeepEqual(got, ps)) {
					t.Fatalf("Open: %v, %v", got, err)
				}
				for _, i := range []int{0, 20, 30, 40, len(out[0]) - 1} {
					bad := bytes.Clone(out[0])
					bad[i] ^= 0x01
					m, err := message.Decode(bad)
					if err != nil {
						continue
					}
					if e, ok := m.Payloads[0].(*message.Encrypted); ok {
						if _, err := dec.Open(bad, e); !errors.Is(err, ErrAuthFailed) {
							t.Errorf("flipped byte %d: %v", i, err)
						}
					}
				}
			}
			frags, err := enc.Seal(h, []message.Payload{big, small}, 1248)
			if err != nil || len(frags) != 3 {
				t.Fatalf("fragments: %d, %v", len(frags), err)
			}
			var plain []byte
			var first message.PayloadType
			for i, f := range frags {
				if len(f) > 1248 {
					t.Errorf("fragment %d has %d bytes", i+1, len(f))
				}
				skf := find[*message.EncryptedFragment](t, decode(t, f).Payloads)
				if i == 0 {
					first = skf.FirstInner
				} else if skf.FirstInner != message.PayloadNone {
					t.Errorf("fragment %d names an inner payload", i+1)
				}
				part, err := dec.OpenFragment(f, skf)
				if err != nil {
					t.Fatal(err)
				}
				plain = append(plain, part...)
			}
			got, err := message.DecodePayloads(first, plain)
			if err != nil || !reflect.DeepEqual(got, []message.Payload{big, small}) {
				t.Errorf("reassembled payloads differ: %v", err)
			}
			if _, err := enc.Seal(h, []message.Payload{big}, 50); err == nil {
				t.Error("impossible fragment size accepted")
			}
		})
	}
}

func TestSignVerify(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	octets := []byte("signed octets")
	for _, tt := range []struct {
		name    string
		key     crypto.Signer
		digital bool
		method  message.AuthMethod
	}{
		{"RSA RFC 7427", rsaKey, true, message.AuthDigitalSignature},
		{"RSA SHA-1", rsaKey, false, message.AuthRSASignature},
		{"P-256 RFC 7427", p256, true, message.AuthDigitalSignature},
		{"P-256 method 9", p256, false, message.AuthECDSA256},
		{"P-384 RFC 7427", p384, true, message.AuthDigitalSignature},
		{"P-384 method 10", p384, false, message.AuthECDSA384},
	} {
		a, err := Sign(tt.key, octets, tt.digital, true)
		if err != nil || a.Method != tt.method {
			t.Errorf("%s: %+v, %v", tt.name, a, err)
			continue
		}
		if err := VerifyAuth(tt.key.Public(), a, octets, true); err != nil {
			t.Errorf("%s: %v", tt.name, err)
		}
		if err := VerifyAuth(tt.key.Public(), a, []byte("other"), true); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s, other octets: %v", tt.name, err)
		}
		other := crypto.Signer(p256)
		if tt.key == p256 {
			other = p384
		}
		if err := VerifyAuth(other.Public(), a, octets, true); err == nil {
			t.Errorf("%s: verified with another key", tt.name)
		}
	}
	if _, err := Sign(rsaKey, octets, false, false); !errors.Is(err, ErrUnsupportedMethod) {
		t.Errorf("SHA-1 signing without permission: %v", err)
	}
	a, _ := Sign(rsaKey, octets, false, true)
	if err := VerifyAuth(rsaKey.Public(), a, octets, false); !errors.Is(err, ErrUnsupportedMethod) {
		t.Errorf("SHA-1 verification without permission: %v", err)
	}
	if err := VerifyAuth(rsaKey.Public(), &message.Auth{Method: message.AuthSharedKeyMIC, Data: make([]byte, 32)}, octets, true); !errors.Is(err, ErrUnsupportedMethod) {
		t.Errorf("shared key method: %v", err)
	}
	for _, data := range [][]byte{nil, {200, 1}, {2, 0x30, 0x80}, {0}} {
		if VerifyAuth(rsaKey.Public(), &message.Auth{Method: message.AuthDigitalSignature, Data: data}, octets, true) == nil {
			t.Errorf("malformed data %x accepted", data)
		}
	}
}

func TestVerifyPSS(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	octets := []byte("pss")
	sig, err := rsa.SignPSS(rand.Reader, key, crypto.SHA256, digest(crypto.SHA256, octets), &rsa.PSSOptions{SaltLength: 32})
	if err != nil {
		t.Fatal(err)
	}
	// RSASSA-PSS with SHA-256, MGF1-SHA-256, salt 32 (RFC 7427 appendix A.4.3)
	alg, _ := hex.DecodeString("304106092a864886f70d01010a3034a00f300d06096086480165030402010500" +
		"a11c301a06092a864886f70d010108300d06096086480165030402010500a203020120")
	var check asn1.RawValue
	if _, err := asn1.Unmarshal(alg, &check); err != nil {
		t.Fatal(err)
	}
	a := &message.Auth{Method: message.AuthDigitalSignature, Data: concat([]byte{byte(len(alg))}, alg, sig)}
	if err := VerifyAuth(key.Public(), a, octets, false); err != nil {
		t.Error(err)
	}
	if err := VerifyAuth(key.Public(), a, []byte("x"), false); !errors.Is(err, ErrBadSignature) {
		t.Errorf("other octets: %v", err)
	}
}

func TestProposals(t *testing.T) {
	for _, bad := range []string{"", "aes128", "aes128-prfsha256-ecp256", "aes128gcm16-prfsha256", "des-prfsha256-ecp256",
		"aes128gcm16-prfmd5-ecp256", "aes128gcm16-prfsha256-ecp1", "aes128gcm16-prfsha256-ecp256-x"} {
		if _, err := ParseSuite(bad); err == nil {
			t.Errorf("ParseSuite(%q) accepted", bad)
		}
	}
	for _, bad := range []string{"", "aes128gcm16", "aes128gcm16-esn", "aes128-noesn", "aes128gcm16-noesn-x"} {
		if _, err := ParseESPSuite(bad); err == nil {
			t.Errorf("ParseESPSuite(%q) accepted", bad)
		}
	}
	gcm256, _ := ParseSuite("aes128gcm16-prfsha256-ecp256")
	gcmX, _ := ParseSuite("aes128gcm16-prfsha256-x25519")
	cbc, _ := ParseSuite("aes128-sha256-prfsha256-ecp256")
	prop := func(n uint8, suites ...Suite) message.Proposal {
		p := message.Proposal{Number: n, Protocol: message.ProtocolIKE}
		for _, s := range suites {
			p.Transforms = append(p.Transforms, s.Transforms()...)
		}
		return p
	}
	ours := []Suite{gcm256, gcmX, cbc}
	for _, tt := range []struct {
		name    string
		offered []message.Proposal
		group   uint16
		want    Suite
		num     uint8
		ok      bool
	}{
		{"exact", []message.Proposal{prop(1, gcm256)}, message.KEECP256, gcm256, 1, true},
		{"prefers the group already sent", []message.Proposal{prop(1, gcm256, gcmX)}, message.KECurve25519, gcmX, 1, true},
		{"our first choice otherwise", []message.Proposal{prop(1, gcmX, gcm256)}, message.KEECP384, gcm256, 1, true},
		{"second proposal", []message.Proposal{{Number: 1, Protocol: message.ProtocolIKE}, prop(2, cbc)}, message.KEECP256, cbc, 2, true},
		{"AEAD with integrity is refused", []message.Proposal{{Number: 1, Protocol: message.ProtocolIKE, Transforms: append(gcm256.Transforms(),
			message.Transform{Type: message.TransformINTEG, ID: message.IntegHMACSHA2_256_128})}}, message.KEECP256, Suite{}, 0, false},
		{"unknown transform type", []message.Proposal{{Number: 1, Protocol: message.ProtocolIKE, Transforms: append(gcm256.Transforms(),
			message.Transform{Type: 99, ID: 1})}}, message.KEECP256, Suite{}, 0, false},
		{"ESP proposal", []message.Proposal{{Number: 1, Protocol: message.ProtocolESP, Transforms: gcm256.Transforms()}}, message.KEECP256, Suite{}, 0, false},
		{"nothing", nil, 0, Suite{}, 0, false},
	} {
		got, p, ok := SelectIKE(tt.offered, ours, tt.group)
		if got != tt.want || p.Number != tt.num || ok != tt.ok {
			t.Errorf("%s: %+v, proposal %d, %v", tt.name, got, p.Number, ok)
		}
	}

	esp, _ := ParseESPSuite("aes128gcm16-noesn")
	espCBC, _ := ParseESPSuite("aes128-sha256-noesn")
	groups := []uint16{message.KEECP256}
	spi := []byte{1, 2, 3, 4}
	espProp := func(ts []message.Transform) []message.Proposal {
		return []message.Proposal{{Number: 1, Protocol: message.ProtocolESP, SPI: spi, Transforms: ts}}
	}
	for _, tt := range []struct {
		name    string
		offered []message.Proposal
		want    ESPSuite
		ke      uint16
		ok      bool
	}{
		{"gcm", espProp(esp.Transforms(0)), esp, 0, true},
		{"cbc", espProp(espCBC.Transforms(0)), espCBC, 0, true},
		{"pfs", espProp(esp.Transforms(message.KEECP256)), esp, message.KEECP256, true},
		{"pfs with another group", espProp(esp.Transforms(message.KEECP384)), ESPSuite{}, 0, false},
		{"no ESN transform", espProp([]message.Transform{encrTransform(esp.Encr, 128)}), esp, 0, true}, // strongSwan 5.9.1
		{"only ESN", espProp([]message.Transform{encrTransform(esp.Encr, 128), {Type: message.TransformESN, ID: message.ESNYes}}), ESPSuite{}, 0, false},
		{"other key length", espProp([]message.Transform{encrTransform(esp.Encr, 256), {Type: message.TransformESN}}), ESPSuite{}, 0, false},
		{"bad SPI size", []message.Proposal{{Protocol: message.ProtocolESP, SPI: spi[:2], Transforms: esp.Transforms(0)}}, ESPSuite{}, 0, false},
	} {
		got, _, ke, ok := SelectESP(tt.offered, []ESPSuite{esp, espCBC}, groups, 0)
		if got != tt.want || ke != tt.ke || ok != tt.ok {
			t.Errorf("%s: %+v, group %d, %v", tt.name, got, ke, ok)
		}
	}
}

func FuzzOpen(f *testing.F) {
	gcm, _ := NewProtector(refSuite, make([]byte, 20), nil)
	cbc, _ := NewProtector(Suite{Encr: message.EncrAESCBC, KeyBits: 128}, make([]byte, 16), make([]byte, 32))
	f.Add([]byte("prefix"), make([]byte, 64))
	f.Fuzz(func(t *testing.T, prefix, body []byte) {
		for _, p := range []*Protector{gcm, cbc} {
			if _, err := p.open(prefix, body); err == nil {
				t.Skip("a forged ICV would be a miracle")
			}
		}
	})
}
