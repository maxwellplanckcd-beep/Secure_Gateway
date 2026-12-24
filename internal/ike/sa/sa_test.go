package sa

import (
	"bytes"
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/dataplane"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/crypto"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/message"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/metrics"
)

// The exchanges are tested in package server, over real sockets. Here are the parts that
// need exact control over order, time or input.

// recorder is a Transport that writes down what happens.
type recorder struct {
	mu    sync.Mutex
	calls []string
	sent  [][]byte
}

func (r *recorder) note(s string) { r.mu.Lock(); defer r.mu.Unlock(); r.calls = append(r.calls, s) }

func (r *recorder) Send(b []byte, _ netip.AddrPort, _ bool) {
	r.note("send")
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sent = append(r.sent, b)
}
func (r *recorder) NewSPI(*Session) ([8]byte, error)              { r.note("spi"); return [8]byte{1}, nil }
func (r *recorder) DropSPI([8]byte)                               {}
func (r *recorder) AddChild(uint32, dataplane.Dir, *Session) bool { return true }
func (r *recorder) DropChild(uint32, dataplane.Dir)               {}
func (r *recorder) Established(*Session)                          {}
func (r *recorder) Remove(*Session)                               { r.note("remove") }

// TestRefusalOrder: a HeNB that is refused may try again within microseconds, with the same
// SPI. So the server must have forgotten the first try before the answer is sent.
func TestRefusalOrder(t *testing.T) {
	suite, err := crypto.ParseSuite("aes128gcm16-prfsha256-ecp256")
	if err != nil {
		t.Fatal(err)
	}
	other := suite
	other.KE = message.KECurve25519
	both := []message.Proposal{{Number: 1, Protocol: message.ProtocolIKE, Transforms: append(suite.Transforms(), other.Transforms()...)}}
	for name, tt := range map[string]struct {
		offer []message.Proposal
		group uint16
		want  message.NotifyType
	}{
		"group":    {both, message.KECurve25519, message.NotifyInvalidKEPayload},
		"proposal": {[]message.Proposal{{Number: 1, Protocol: message.ProtocolIKE, Transforms: other.Transforms()}}, message.KECurve25519, message.NotifyNoProposalChosen},
		"KE value": {both, message.KEECP256, message.NotifyInvalidSyntax},
	} {
		req, err := (&message.Message{
			Header: message.Header{SPIi: [8]byte{9}, Version: 0x20, Exchange: message.ExchangeIKESAInit, Flags: message.FlagInitiator},
			Payloads: []message.Payload{&message.SA{Proposals: tt.offer}, &message.KE{Group: tt.group, Data: make([]byte, 64)},
				&message.Nonce{Data: make([]byte, 32)}},
		}).Encode()
		if err != nil {
			t.Fatal(err)
		}
		r, wg := &recorder{}, sync.WaitGroup{}
		cfg := &Config{IKE: []crypto.Suite{suite}, Metrics: NewMetrics(&metrics.Registry{}), Log: slog.New(slog.DiscardHandler)}
		Start(context.Background(), &wg, cfg, r, Packet{Data: req, From: netip.MustParseAddrPort("192.0.2.1:500")})
		wg.Wait()
		if len(r.calls) < 2 || r.calls[0] != "remove" || r.calls[1] != "send" || len(r.sent) != 1 {
			t.Fatalf("%s: calls %v", name, r.calls)
		}
		m, err := message.Decode(r.sent[0])
		if err != nil {
			t.Fatal(err)
		}
		if n, ok := m.Payloads[0].(*message.Notify); !ok || n.NotifyType != tt.want || m.Header.SPIr != [8]byte{} {
			t.Errorf("%s: answer %+v", name, m)
		}
	}
}

func TestNarrow(t *testing.T) {
	addr := netip.MustParseAddr
	r := func(from, to string) message.TrafficSelector { return tsRange(addr(from), addr(to)) }
	all := []message.TrafficSelector{r("0.0.0.0", "255.255.255.255")}
	tcp := r("0.0.0.0", "255.255.255.255")
	tcp.IPProtocol = 6
	port := r("0.0.0.0", "255.255.255.255")
	port.StartPort = 80
	v6 := message.TrafficSelector{TSType: message.TSIPv6AddrRange, EndPort: 0xffff, StartAddr: addr("::"), EndAddr: addr("ffff::")}
	core := []netip.Prefix{netip.MustParsePrefix("172.16.0.0/24"), netip.MustParsePrefix("172.18.0.0/16")}
	whole := []message.TrafficSelector{r("172.16.0.0", "172.16.0.255"), r("172.18.0.0", "172.18.255.255")}
	inner := addr("10.0.0.5")

	for _, tt := range []struct {
		name string
		i, r []message.TrafficSelector
		want []message.TrafficSelector // TSr; nil = refused
	}{
		{"everything", all, all, whole},
		{"exactly", []message.TrafficSelector{r("10.0.0.5", "10.0.0.5")}, whole, whole},
		{"one core prefix", all, whole[:1], whole[:1]},
		{"part of a prefix", all, []message.TrafficSelector{r("172.16.0.128", "172.17.0.0")}, []message.TrafficSelector{r("172.16.0.128", "172.16.0.255")}},
		{"the same twice", all, []message.TrafficSelector{all[0], all[0]}, whole},
		{"specific first, general second", append([]message.TrafficSelector{tcp}, all...), append([]message.TrafficSelector{port}, all...), whole},
		{"other inner address", []message.TrafficSelector{r("10.0.0.6", "10.0.0.9")}, all, nil},
		{"no core prefix", all, []message.TrafficSelector{r("8.8.8.8", "8.8.8.8")}, nil},
		{"only TCP", []message.TrafficSelector{tcp}, all, nil},
		{"only some ports", all, []message.TrafficSelector{port}, nil},
		{"IPv6", []message.TrafficSelector{v6}, []message.TrafficSelector{v6}, nil},
		{"nothing", nil, nil, nil},
	} {
		tsi, tsr := narrow(tt.i, tt.r, inner, core)
		if !slices.Equal(tsr, tt.want) || (tt.want != nil) != (len(tsi) == 1 && tsi[0] == tsRange(inner, inner)) {
			t.Errorf("%s: got %v and %v", tt.name, tsi, tsr)
		}
	}
}

func TestFragments(t *testing.T) {
	now := time.Unix(1000, 0)
	frag := func(n, total int) *message.EncryptedFragment {
		q := &message.EncryptedFragment{Number: uint16(n), Total: uint16(total)}
		if n == 1 {
			q.FirstInner = message.PayloadIDi
		}
		return q
	}
	type step struct {
		id    uint32
		n     int
		total int
		part  string
		after time.Duration
		want  string // "" = not complete
	}
	for name, steps := range map[string][]step{
		"in order":            {{1, 1, 2, "ab", 0, ""}, {1, 2, 2, "cd", 0, "abcd"}},
		"out of order":        {{1, 3, 3, "ef", 0, ""}, {1, 1, 3, "ab", 0, ""}, {1, 2, 3, "cd", 0, "abcdef"}},
		"twice":               {{1, 1, 2, "ab", 0, ""}, {1, 1, 2, "xx", 0, ""}, {1, 2, 2, "cd", 0, "abcd"}},
		"smaller pieces":      {{1, 1, 2, "ab", 0, ""}, {1, 1, 3, "a", 0, ""}, {1, 2, 2, "cd", 0, ""}, {1, 2, 3, "b", 0, ""}, {1, 3, 3, "c", 0, "abc"}},
		"new message ID":      {{1, 1, 2, "ab", 0, ""}, {2, 2, 2, "cd", 0, ""}, {2, 1, 2, "ab", 0, "abcd"}},
		"too late":            {{1, 1, 2, "ab", 0, ""}, {1, 2, 2, "cd", time.Minute, ""}, {1, 1, 2, "ab", 0, "abcd"}},
		"number zero":         {{1, 0, 1, "ab", 0, ""}},
		"number above total":  {{1, 3, 2, "ab", 0, ""}},
		"too many":            {{1, 1, maxFragments + 1, "ab", 0, ""}},
		"an empty last piece": {{1, 1, 2, "ab", 0, ""}, {1, 2, 2, "", 0, "ab"}},
	} {
		var f fragments
		at := now
		for i, s := range steps {
			at = at.Add(s.after)
			whole, first := f.add(s.id, frag(s.n, s.total), []byte(s.part), at)
			if string(whole) != s.want || (whole != nil && first != message.PayloadIDi) {
				t.Errorf("%s, step %d: got %q (%v), want %q", name, i+1, whole, first, s.want)
			}
		}
	}
	var f fragments
	big := bytes.Repeat([]byte{1}, maxReassembled/2+1)
	f.add(1, frag(1, 2), big, now)
	if whole, _ := f.add(1, frag(2, 2), big, now); whole != nil {
		t.Error("accepted a message above the size limit")
	}
}
