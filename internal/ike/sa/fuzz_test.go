package sa

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"log/slog"
	"math/big"
	"net/netip"
	"testing"
	"time"

	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/auth"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/dataplane"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/dataplane/fake"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/crypto"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/message"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/metrics"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/pool"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/registry"
)

// FuzzPayloads feeds decrypted payloads to the three handlers. Anyone who completes the key
// exchange can send these: encryption doesn't mean that the sender is trusted.
func FuzzPayloads(f *testing.F) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	suite, _ := crypto.ParseSuite("aes128gcm16-prfsha256-ecp256")
	esp, _ := crypto.ParseESPSuite("aes128gcm16-noesn")
	kex, _ := crypto.NewKeyExchange(message.KEECP256)
	inner := netip.MustParseAddr("10.0.0.1")
	const oldOut = 0x11223344

	any4 := []message.TrafficSelector{tsRange(netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("255.255.255.255"))}
	rekey := []message.Payload{
		&message.Notify{Protocol: message.ProtocolESP, SPI: []byte{0x11, 0x22, 0x33, 0x44}, NotifyType: message.NotifyRekeySA},
		&message.SA{Proposals: []message.Proposal{{Number: 1, Protocol: message.ProtocolESP, SPI: []byte{9, 9, 9, 9}, Transforms: esp.Transforms(message.KEECP256)}}},
		&message.Nonce{Data: make([]byte, 32)}, &message.KE{Group: message.KEECP256, Data: kex.Public()},
		&message.TS{Initiator: true, Selectors: any4}, &message.TS{Selectors: any4},
	}
	for kind, ps := range [][]message.Payload{
		{&message.ID{Initiator: true, IDType: message.IDFQDN, Data: []byte("a.test")}, &message.Cert{Encoding: 4, Data: []byte("x")},
			&message.Auth{Method: 14, Data: []byte{1, 2, 3}}, &message.CP{CFGType: 1, Attributes: []message.CPAttribute{{Type: 1}}},
			rekey[1], rekey[4], rekey[5]},
		rekey,
		{&message.SA{Proposals: []message.Proposal{{Number: 1, Protocol: message.ProtocolIKE, SPI: make([]byte, 8), Transforms: suite.Transforms()}}},
			rekey[2], rekey[3]},
		{&message.Delete{Protocol: message.ProtocolESP, SPISize: 4, SPIs: [][]byte{{0x11, 0x22, 0x33, 0x44}}}},
		{&message.Delete{Protocol: message.ProtocolIKE}},
	} {
		first, b, err := message.EncodePayloads(ps)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(uint8(kind), uint8(first), b)
	}

	f.Fuzz(func(t *testing.T, kind, first uint8, b []byte) {
		ps, err := message.DecodePayloads(message.PayloadType(first), b)
		if err != nil {
			return
		}
		p, err := pool.New(netip.MustParsePrefix("10.0.0.0/29"), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		dp := fake.New()
		cfg := &Config{
			Local: netip.MustParseAddr("192.0.2.1"), ID: &message.ID{IDType: message.IDFQDN, Data: []byte("segw")}, Key: key,
			Auth: &auth.Authenticator{MaxCerts: 4, Allow: []string{"*"}}, IKE: []crypto.Suite{suite}, ESP: []crypto.ESPSuite{esp},
			PFSGroups: []uint16{message.KEECP256}, Core: []netip.Prefix{netip.MustParsePrefix("172.16.0.0/24")},
			Pool: p, Registry: registry.New(), Dataplane: dp, ChildHard: time.Hour, IKEHard: time.Hour,
			SwitchDelay: time.Second, Overlap: time.Second,
			Metrics: NewMetrics(&metrics.Registry{}), Log: slog.New(slog.DiscardHandler),
		}
		sa, err := newIKESA(suite, make([]byte, 32), make([]byte, 32), make([]byte, 32), [8]byte{1}, [8]byte{2}, time.Now().Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		s := &Session{cfg: cfg, tr: &recorder{}, log: cfg.Log, ikes: []*ikeSA{sa}, done: make(chan struct{}),
			peer: netip.MustParseAddrPort("192.0.2.9:4500"), inner: inner, identity: "a.test"}

		var resp []message.Payload
		if kind%3 == 0 {
			var ok bool
			if resp, ok = s.handleAuth(context.Background(), sa, ps); ok {
				t.Fatal("authenticated without a trusted CA")
			}
		} else {
			s.state, s.chain = established, []*x509.Certificate{{SerialNumber: big.NewInt(1)}}
			for _, d := range []dataplane.Dir{dataplane.In, dataplane.Out} {
				if err := dp.AddSA(context.Background(), dataplane.SA{SPI: oldOut, Dir: d, Inner: inner}); err != nil {
					t.Fatal(err)
				}
			}
			c := &child{in: oldOut, out: oldOut, hard: time.Now().Add(time.Hour)}
			s.children = []*child{c}
			if kind%3 == 1 {
				resp = s.handleCreateChild(sa, ps)
			} else {
				resp, _ = s.handleInformational(sa, ps)
			}
			// Every SA the session knows is in the data plane, and no others.
			if in, out := len(dp.SAs(dataplane.In)), len(dp.SAs(dataplane.Out)); in != len(s.children) || out != len(s.children) || in > 2 {
				t.Fatalf("%d children, %d inbound and %d outbound SAs", len(s.children), in, out)
			}
		}
		if _, err := sa.out.Seal(sa.header(message.ExchangeInformational, 1, true), resp, 0); err != nil {
			t.Fatalf("the answer can't be encoded: %v", err)
		}
	})
}
