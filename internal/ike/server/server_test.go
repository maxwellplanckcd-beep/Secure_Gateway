package server

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/auth"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/dataplane"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/dataplane/fake"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/crypto"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/message"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/peer"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/sa"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/metrics"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/pool"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/registry"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/testpki"
)

// gw is a complete control plane on the loopback interface, with a fake data plane.
type gw struct {
	t        *testing.T
	cfg      *sa.Config
	dp       *fake.Fake
	srv      *Server
	vendor   *testpki.ID // the CA of the HeNBs
	inter    *testpki.ID
	operator *testpki.ID // the CA of the SeGW
	stop     func()
}

var loopback = netip.MustParseAddr("127.0.0.1")

func freePort(t *testing.T) uint16 {
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return uint16(c.LocalAddr().(*net.UDPAddr).Port)
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func start(t *testing.T, edit func(*sa.Config, *Config)) *gw {
	t.Helper()
	g := &gw{t: t, dp: fake.New()}
	g.vendor = testpki.Issue(t, "vendor-root", nil, true, nil)
	g.inter = testpki.Issue(t, "vendor-int", g.vendor, true, nil)
	g.operator = testpki.Issue(t, "operator-root", nil, true, nil)
	segw := testpki.IssueRSA(t, "segw.operator.test", 2048, g.operator)
	deny := must(auth.LoadDenyList(""))

	var out io.Writer = io.Discard
	if os.Getenv("SEGW_TEST_LOG") != "" {
		out = os.Stderr
	}
	g.cfg = &sa.Config{
		Local: loopback, IKEPort: freePort(t), NATTPort: freePort(t),
		ID: &message.ID{IDType: message.IDFQDN, Data: []byte("segw.operator.test")}, Certs: [][]byte{segw.Cert.Raw},
		Key: segw.Key, PeerCAs: crypto.CertAuthorityHash(g.vendor.Cert),
		Auth:      &auth.Authenticator{Roots: []*x509.Certificate{g.vendor.Cert}, MaxCerts: 4, Allow: []string{"*.vendor.test"}, Deny: deny},
		RequireCP: true,
		IKE:       []crypto.Suite{must(crypto.ParseSuite("aes128gcm16-prfsha256-ecp256")), must(crypto.ParseSuite("aes256-sha256-prfsha384-ecp384"))},
		ESP:       []crypto.ESPSuite{must(crypto.ParseESPSuite("aes128gcm16-noesn")), must(crypto.ParseESPSuite("aes128-sha256-noesn"))},
		PFSGroups: []uint16{message.KEECP256},
		Core:      []netip.Prefix{netip.MustParsePrefix("172.16.0.0/24")},
		Pool:      must(pool.New(netip.MustParsePrefix("10.200.0.0/29"), nil, time.Minute)),
		Registry:  registry.New(), Dataplane: g.dp,
		FragmentSize: 1280, HalfOpenTimeout: 10 * time.Second, DPDDelay: time.Minute, RetransmitWait: 40 * time.Millisecond,
		RetransmitBase: 1.2, RetransmitTries: 3, ChildHard: time.Hour, ChildHardPackets: 0xffff0000, IKEHard: 8 * time.Hour,
		Overlap: 10 * time.Second, SwitchDelay: 10 * time.Second,
		Metrics: sa.NewMetrics(&metrics.Registry{}), Log: slog.New(slog.NewTextHandler(out, &slog.HandlerOptions{Level: slog.LevelDebug})),
	}
	sc := Config{CookieThreshold: 30, CookieThresholdIP: 30, MaxHalfOpen: 100, MaxSessions: 100, InitRate: 1000}
	if edit != nil {
		edit(g.cfg, &sc)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var err error
	if g.srv, err = Listen(ctx, sc, g.cfg); err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- g.srv.Serve(ctx) }()
	stopped := false
	g.stop = func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		select {
		case err := <-ended:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("the server doesn't stop")
		}
	}
	t.Cleanup(func() {
		g.stop()
		// Whatever the test did: nothing may be left over.
		if n := len(g.dp.SAs(dataplane.In)) + len(g.dp.SAs(dataplane.Out)); n != 0 {
			t.Errorf("%d SAs are left in the data plane", n)
		}
		if n := g.cfg.Pool.Used(); n != 0 {
			t.Errorf("%d inner addresses are still in use", n)
		}
		if len(g.srv.recs)+len(g.srv.bySPI)+len(g.srv.byInit)+len(g.srv.byChild)+g.srv.halfOpen+len(g.srv.halfOpenIP) != 0 {
			t.Errorf("the server still knows a session")
		}
		if n := g.cfg.Metrics.Panics.Value(); n != 0 && !strings.Contains(t.Name(), "Panic") {
			t.Errorf("%d panics", n)
		}
	})
	return g
}

// henb makes a client with a valid certificate for name.
func (g *gw) henb(name string, edit func(*peer.Config)) *peer.Client {
	g.t.Helper()
	return g.client(testpki.Issue(g.t, name, g.inter, false, nil), name, edit)
}

func (g *gw) client(id *testpki.ID, name string, edit func(*peer.Config)) *peer.Client {
	g.t.Helper()
	cfg := peer.Config{Server: loopback, IKEPort: g.cfg.IKEPort, NATTPort: g.cfg.NATTPort, Local: "127.0.0.1",
		Identity: name, Key: id.Key, Certs: [][]byte{id.Cert.Raw}, Roots: []*x509.Certificate{g.operator.Cert}}
	for _, c := range id.Chain {
		cfg.Certs = append(cfg.Certs, c.Raw)
	}
	if edit != nil {
		edit(&cfg)
	}
	c, err := peer.New(cfg)
	if err != nil {
		g.t.Fatal(err)
	}
	g.t.Cleanup(c.Close)
	return c
}

func (g *gw) connect(c *peer.Client) {
	g.t.Helper()
	if err := c.Connect(g.t.Context()); err != nil {
		g.t.Fatalf("connect: %v", err)
	}
}

func (g *gw) ok(what string, err error) {
	g.t.Helper()
	if err != nil {
		g.t.Fatalf("%s: %v", what, err)
	}
}

// eventually waits for something that happens in another goroutine.
func (g *gw) eventually(what string, f func() bool) {
	g.t.Helper()
	for end := time.Now().Add(5 * time.Second); !f(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(end) {
			g.t.Fatalf("never happened: %s", what)
		}
	}
}

func (g *gw) refused(what string, err error, want message.NotifyType) {
	g.t.Helper()
	var n *peer.NotifyError
	if !errors.As(err, &n) || n.Type != want {
		g.t.Errorf("%s: got %v, want %v", what, err, want)
	}
}

// checkTunnel compares the data plane with what the HeNB knows about its newest Child SA.
func (g *gw) checkTunnel(c *peer.Client) {
	g.t.Helper()
	found := 0
	for _, sa := range g.dp.SAs(dataplane.In) {
		if sa.SPI == c.Child.Out {
			found++
			if !bytes.Equal(sa.Keymat, c.Child.KeymatOut) || sa.Inner != c.Inner {
				g.t.Errorf("inbound SA has other keys or another inner address: %+v", sa)
			}
		}
	}
	for _, sa := range g.dp.SAs(dataplane.Out) {
		if sa.SPI == c.Child.In {
			found++
			if !bytes.Equal(sa.Keymat, c.Child.KeymatIn) || sa.Remote.Port() != c.LocalPort() {
				g.t.Errorf("outbound SA has other keys or another peer: %+v", sa)
			}
		}
	}
	if found != 2 {
		g.t.Errorf("found %d of the 2 SAs", found)
	}
}

func (g *gw) route(c *peer.Client) uint32 {
	spi, _ := g.dp.Route(c.Inner)
	return spi
}

const name = "henb-1.vendor.test"

func TestConnect(t *testing.T) {
	for _, tt := range []struct {
		name  string
		edit  func(*peer.Config)
		rsa   bool
		encap bool
	}{
		{name: "plain"},
		{name: "NAT", edit: func(c *peer.Config) { c.NAT = true }, encap: true},
		{name: "AES-CBC", edit: func(c *peer.Config) { c.IKE, c.ESP = "aes256-sha256-prfsha384-ecp384", "aes128-sha256-noesn" }},
		{name: "no ESN transform", edit: func(c *peer.Config) { c.NoESN = true }},
		{name: "RSA certificate", rsa: true},
		{name: "fragments", edit: func(c *peer.Config) { c.Fragment, c.NAT = 400, true }, encap: true},
		{name: "no fragmentation", edit: func(c *peer.Config) { c.NoFragExt = true }},
		{name: "other group first", edit: func(c *peer.Config) { c.KEGroup = message.KECurve25519 }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := start(t, nil)
			c := g.henb(name, tt.edit)
			if tt.rsa {
				c = g.client(testpki.IssueRSA(t, name, 2048, g.inter), name, tt.edit)
			}
			g.connect(c)
			// By the time the HeNB has the answer everything must be in place, in this order.
			if calls := g.dp.Calls(); !slices.Equal(calls, []string{"AddSA(in)", "AddSA(out)", "SetRoute"}) {
				t.Errorf("data plane calls: %v", calls)
			}
			g.checkTunnel(c)
			if g.route(c) != c.Child.In {
				t.Error("no route")
			}
			if sas := g.dp.SAs(dataplane.In); sas[0].Encap != tt.encap {
				t.Errorf("Encap = %v", sas[0].Encap)
			}
			i, ok := g.cfg.Registry.ByInner(c.Inner)
			if !ok || i.Identity != name || i.NAT != tt.encap || i.Outer.Port() != c.LocalPort() {
				t.Errorf("binding = %+v, %v", i, ok)
			}
			if len(c.Child.TSi) != 1 || c.Child.TSi[0].StartAddr != c.Inner || c.Child.TSr[0].EndAddr.String() != "172.16.0.255" {
				t.Errorf("selectors: %v, %v", c.Child.TSi, c.Child.TSr)
			}
			if g.srv.HalfOpen() != 0 || g.cfg.Metrics.Auth.Value("ok") != 1 {
				t.Error("still half-open, or not counted")
			}
			g.ok("ping", c.Ping(t.Context()))
			g.ok("delete", c.Delete(t.Context()))
			g.eventually("session gone", func() bool { return len(g.cfg.Registry.List()) == 0 && len(g.dp.SAs(dataplane.In)) == 0 })
		})
	}
}

// TestX2: only the HeNBs on the list may reach the others, also after rekeys.
func TestX2(t *testing.T) {
	g := start(t, func(c *sa.Config, _ *Config) {
		c.X2 = netip.MustParsePrefix("10.200.0.0/29")
		c.Auth.X2 = []string{"henb-1.*", "henb-3.vendor.test"}
	})
	check := func(c *peer.Client, x2 bool) {
		t.Helper()
		var got []string
		for _, s := range c.Child.TSr {
			got = append(got, s.StartAddr.String()+"-"+s.EndAddr.String())
		}
		want := []string{"172.16.0.0-172.16.0.255"}
		if x2 {
			want = append(want, "10.200.0.0-10.200.0.7")
		}
		if !slices.Equal(got, want) {
			t.Errorf("selectors: %v, want %v", got, want)
		}
		if i, _ := g.cfg.Registry.ByInner(c.Inner); i.X2 != x2 {
			t.Errorf("the registry says X2 = %v", i.X2)
		}
		spi, _ := g.dp.Route(c.Inner)
		for _, s := range g.dp.SAs(dataplane.Out) {
			if s.SPI == spi && s.X2 != x2 {
				t.Errorf("the SA says X2 = %v", s.X2)
			}
		}
	}
	for i, x2 := range []bool{true, false, true} {
		c := g.henb(fmt.Sprintf("henb-%d.vendor.test", i+1), nil)
		g.connect(c)
		check(c, x2)
		g.ok("rekey", c.RekeyChild(t.Context(), 0))
		check(c, x2)
		g.ok("rekey IKE", c.RekeyIKE(t.Context(), true))
		g.ok("rekey under the new IKE SA", c.RekeyChild(t.Context(), 0))
		check(c, x2)
	}
}

// drop removes payloads for which f is true.
func drop(ps []message.Payload, f func(message.Payload) bool) []message.Payload {
	var out []message.Payload
	for _, p := range ps {
		if !f(p) {
			out = append(out, p)
		}
	}
	return out
}

// TestRefusals is the negative matrix of PLAN.md §12.3, as far as it doesn't need a kernel.
func TestRefusals(t *testing.T) {
	g := start(t, nil)
	good := testpki.Issue(t, name, g.inter, false, nil)
	other := testpki.Issue(t, name, g.inter, false, nil)
	failed := message.NotifyAuthenticationFailed
	auths := func(f func([]message.Payload) []message.Payload) func(*peer.Config) {
		return func(c *peer.Config) { c.EditAuth = f }
	}
	for _, tt := range []struct {
		name   string
		result string
		notify message.NotifyType
		id     *testpki.ID
		edit   func(*peer.Config)
	}{
		{"N1 PSK", "psk_rejected", failed, good, auths(func(ps []message.Payload) []message.Payload {
			for _, p := range ps {
				if a, ok := p.(*message.Auth); ok {
					a.Method, a.Data = message.AuthSharedKeyMIC, make([]byte, 32)
				}
			}
			return ps
		})},
		{"N2 unknown CA", "unknown_ca", failed, testpki.Issue(t, name, testpki.Issue(t, "rogue", nil, true, nil), false, nil), nil},
		{"N3 expired", "expired", failed, testpki.Issue(t, name, g.inter, false, func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Second) }), nil},
		{"N3 not yet valid", "expired", failed, testpki.Issue(t, name, g.inter, false, func(c *x509.Certificate) { c.NotBefore = time.Now().Add(time.Hour) }), nil},
		{"N4 IDi is not the SAN", "id_mismatch", failed, good, func(c *peer.Config) { c.Identity = "henb-2.vendor.test" }},
		{"N5 IDi type", "bad_id", failed, good, auths(func(ps []message.Payload) []message.Payload {
			ps[0].(*message.ID).IDType = message.IDRFC822Addr
			return ps
		})},
		{"N6 five certificates", "too_many_certs", failed, good, func(c *peer.Config) {
			c.Certs = append(c.Certs, g.inter.Cert.Raw, g.inter.Cert.Raw, g.vendor.Cert.Raw)
		}},
		{"N7 bad signature", "bad_signature", failed, good, func(c *peer.Config) { c.Key = other.Key }},
		{"N9 not allowed", "not_allowed", failed, good, func(c *peer.Config) { c.Identity = "henb-1.other.test" }},
		{"N10 no CP", "no_cp", message.NotifyFailedCPRequired, good, auths(func(ps []message.Payload) []message.Payload {
			return drop(ps, func(p message.Payload) bool { return p.Type() == message.PayloadCP })
		})},
		{"N11 ESP proposal", "no_proposal", message.NotifyNoProposalChosen, good, func(c *peer.Config) { c.ESP = "aes256gcm16-noesn" }},
		{"N13 traffic selectors", "ts_unacceptable", message.NotifyTSUnacceptable, good, auths(func(ps []message.Payload) []message.Payload {
			for _, p := range ps {
				if ts, ok := p.(*message.TS); ok && !ts.Initiator {
					ts.Selectors[0].EndAddr = netip.MustParseAddr("10.0.0.1")
				}
			}
			return ps
		})},
		{"no AUTH (EAP)", "no_auth", failed, good, auths(func(ps []message.Payload) []message.Payload {
			return drop(ps, func(p message.Payload) bool { return p.Type() == message.PayloadAuth })
		})},
		{"RSA with SHA-1", "bad_signature", failed, testpki.IssueRSA(t, name, 2048, g.inter), func(c *peer.Config) { c.SHA1 = true }},
		{"unknown critical payload", "malformed", message.NotifyUnsupportedCriticalPayload, good, auths(func(ps []message.Payload) []message.Payload {
			return append(ps, &message.Unknown{PayloadType: 200, Critical: true})
		})},
	} {
		t.Run(tt.name, func(t *testing.T) {
			before := g.cfg.Metrics.Auth.Value(tt.result)
			g.refused(tt.name, g.client(tt.id, name, tt.edit).Connect(t.Context()), tt.notify)
			g.eventually("counted", func() bool { return g.cfg.Metrics.Auth.Value(tt.result) == before+1 })
			if len(g.dp.SAs(dataplane.In)) != 0 || len(g.cfg.Registry.List()) != 0 {
				t.Error("something was installed")
			}
		})
	}
	t.Run("N11 IKE proposal", func(t *testing.T) {
		g.refused("connect", g.client(good, name, func(c *peer.Config) { c.IKE = "aes256gcm16-prfsha256-ecp256" }).Connect(t.Context()), message.NotifyNoProposalChosen)
	})
	t.Run("N9 deny list", func(t *testing.T) {
		g.cfg.Auth.Deny.Set(name, true)
		defer g.cfg.Auth.Deny.Set(name, false)
		g.refused("connect", g.client(good, name, nil).Connect(t.Context()), failed)
	})
	t.Run("bad KE value", func(t *testing.T) {
		g.refused("connect", g.client(good, name, func(c *peer.Config) {
			c.EditInit = func(ps []message.Payload) []message.Payload {
				for _, p := range ps {
					if ke, ok := p.(*message.KE); ok {
						clear(ke.Data)
					}
				}
				return ps
			}
		}).Connect(t.Context()), message.NotifyInvalidSyntax)
	})
}

// TestLargeChain connects with an RSA-4096 certificate and three CAs: about 5 kB in fragments.
func TestLargeChain(t *testing.T) {
	g := start(t, nil)
	ca := testpki.Issue(t, "int-2", testpki.Issue(t, "int-1", g.inter, true, nil), true, nil)
	c := g.client(testpki.IssueRSA(t, name, 4096, ca), name, func(c *peer.Config) { c.Fragment = 548 })
	g.connect(c)
	g.checkTunnel(c)
}

// TestNoLeak checks that nothing keeps running for sessions that are gone.
func TestNoLeak(t *testing.T) {
	g := start(t, nil)
	id := testpki.Issue(t, name, g.inter, false, nil)
	round := func() {
		c := g.client(id, name, nil)
		g.connect(c)
		g.ok("child rekey", c.RekeyChild(t.Context(), 0))
		g.ok("IKE rekey", c.RekeyIKE(t.Context(), true))
		g.ok("delete", c.Delete(t.Context()))
		c.Close()
	}
	round()
	before := runtime.NumGoroutine()
	for range 50 {
		round()
	}
	g.eventually("goroutines ended", func() bool { return runtime.NumGoroutine() <= before })
}

type authorizeHook func()

func (h authorizeHook) Authorize(context.Context, string, *x509.Certificate) error { h(); return nil }

type routeHook struct {
	dataplane.Dataplane
	hook func()
}

func (h routeHook) SetRoute(ctx context.Context, inner netip.Addr, spi uint32) error {
	h.hook()
	return h.Dataplane.SetRoute(ctx, inner, spi)
}

// TestDenyDuringLogin blocks a HeNB while it is logging in: after the deny list was checked, but
// before its session shows up in the list of sessions. It must not stay connected.
func TestDenyDuringLogin(t *testing.T) {
	deny := func(c *sa.Config) func() { // what the API does
		return func() {
			if err := c.Auth.Deny.Set(name, true); err != nil {
				t.Error(err)
			}
			c.Registry.Kick(name, "denied")
		}
	}
	t.Run("before the session is registered", func(t *testing.T) {
		g := start(t, func(c *sa.Config, _ *Config) { c.Auth.Authorizer = authorizeHook(deny(c)) })
		g.refused("denied", g.henb(name, nil).Connect(t.Context()), message.NotifyAuthenticationFailed)
	})
	t.Run("after it is registered", func(t *testing.T) {
		g := start(t, func(c *sa.Config, _ *Config) { c.Dataplane = routeHook{c.Dataplane, deny(c)} })
		c := g.henb(name, nil)
		g.connect(c)
		select { // it got through, and must be thrown out at once
		case <-c.Closed():
		case <-time.After(5 * time.Second):
			t.Fatal("a HeNB on the deny list stays connected")
		}
		g.eventually("the session is gone", func() bool { return len(g.dp.SAs(dataplane.In)) == 0 })
	})
}

func TestReplace(t *testing.T) { // N17
	g := start(t, nil)
	a, b := g.henb(name, nil), g.henb(name, nil)
	g.connect(a)
	g.connect(b)
	if a.Inner != b.Inner {
		t.Errorf("inner address changed from %v to %v", a.Inner, b.Inner)
	}
	select {
	case <-a.Closed():
	case <-time.After(2 * time.Second):
		t.Error("the old session got no Delete")
	}
	if len(g.dp.SAs(dataplane.In)) != 1 || len(g.cfg.Registry.List()) != 1 {
		t.Error("the old session is still there")
	}
	g.checkTunnel(b)
	if g.cfg.Metrics.Deletes.Value("local", "replaced") != 1 {
		t.Error("not counted")
	}
}

func TestRekeyChild(t *testing.T) {
	for _, tt := range []struct {
		group uint16
		noESN bool
	}{{0, false}, {message.KEECP256, false}, {0, true}, {message.KEECP256, true}} {
		group := tt.group
		g := start(t, nil)
		c := g.henb(name, func(c *peer.Config) { c.NoESN = tt.noESN })
		g.connect(c)
		old := c.Child
		g.ok("rekey", c.RekeyChild(t.Context(), group))
		g.checkTunnel(c)
		if len(g.dp.SAs(dataplane.In)) != 2 {
			t.Error("the old SA must still accept packets")
		}
		if g.route(c) != old.In {
			t.Error("switched to the new SA before the HeNB can have it")
		}
		deleted, err := c.DeleteChild(t.Context(), old.In)
		g.ok("delete", err)
		if len(deleted) != 1 || deleted[0] != old.Out {
			t.Errorf("the SeGW deleted %x, want %x", deleted, old.Out)
		}
		if g.route(c) != c.Child.In || len(g.dp.SAs(dataplane.In)) != 1 || len(g.dp.SAs(dataplane.Out)) != 1 {
			t.Error("not switched, or the old SA is still there")
		}
	}
}

func TestRekeySwitch(t *testing.T) {
	t.Run("on first use", func(t *testing.T) {
		g := start(t, nil)
		c := g.henb(name, nil)
		g.connect(c)
		g.ok("rekey", c.RekeyChild(t.Context(), 0))
		g.dp.Emit(dataplane.Event{Type: dataplane.FirstUse, SPI: c.Child.Out, Dir: dataplane.In})
		g.eventually("switch", func() bool { return g.route(c) == c.Child.In })
	})
	t.Run("after the delay, and the old one goes", func(t *testing.T) {
		g := start(t, func(c *sa.Config, _ *Config) { c.SwitchDelay, c.Overlap = 50*time.Millisecond, 200*time.Millisecond })
		c := g.henb(name, nil)
		g.connect(c)
		g.ok("rekey", c.RekeyChild(t.Context(), 0))
		g.eventually("switch", func() bool { return g.route(c) == c.Child.In })
		g.eventually("old SA removed", func() bool { return len(g.dp.SAs(dataplane.In)) == 1 })
		g.checkTunnel(c)
		g.ok("ping", c.Ping(t.Context()))
	})
}

func TestCreateChildRefusals(t *testing.T) {
	g := start(t, nil)
	c := g.henb(name, nil)
	g.connect(c)
	real := c.Child
	g.refused("second Child SA", c.NewChild(t.Context()), message.NotifyNoAdditionalSAs)
	g.refused("unsupported PFS group", c.RekeyChild(t.Context(), message.KEECP384), message.NotifyNoProposalChosen)
	c.Child.In++
	g.refused("unknown Child SA", c.RekeyChild(t.Context(), 0), message.NotifyChildSANotFound)
	c.Child = real

	// A HeNB that has deleted its only Child SA may create a new one.
	_, err := c.DeleteChild(t.Context(), c.Child.In)
	g.ok("delete", err)
	if _, ok := g.dp.Route(c.Inner); ok || len(g.dp.SAs(dataplane.In)) != 0 {
		t.Error("the tunnel is still there")
	}
	g.ok("new child", c.NewChild(t.Context()))
	g.checkTunnel(c)
	if g.route(c) != c.Child.In {
		t.Error("no route")
	}
}

func TestRequirePFS(t *testing.T) {
	g := start(t, func(c *sa.Config, _ *Config) { c.RequirePFS = true })
	c := g.henb(name, nil)
	g.connect(c)
	g.refused("rekey without PFS", c.RekeyChild(t.Context(), 0), message.NotifyNoProposalChosen)
	g.ok("rekey with PFS", c.RekeyChild(t.Context(), message.KEECP256))
}

func TestRekeyIKE(t *testing.T) {
	g := start(t, func(c *sa.Config, _ *Config) { c.Overlap = 200 * time.Millisecond })
	c := g.henb(name, nil)
	g.connect(c)
	before, _, _ := g.cfg.Registry.Get(name)
	for _, del := range []bool{true, false} { // false: a HeNB that forgets the Delete
		g.ok("IKE rekey", c.RekeyIKE(t.Context(), del))
		g.ok("ping on the new SA", c.Ping(t.Context()))
		g.ok("child rekey on the new SA", c.RekeyChild(t.Context(), message.KEECP256))
		g.checkTunnel(c)
	}
	after, _, _ := g.cfg.Registry.Get(name)
	if before.SPIr == after.SPIr || after.LastRekey.IsZero() {
		t.Error("the registry has the old SPI")
	}
	g.eventually("old IKE SAs forgotten", func() bool {
		g.srv.mu.Lock()
		defer g.srv.mu.Unlock()
		return len(g.srv.bySPI) == 1
	})
	g.ok("ping", c.Ping(t.Context()))
	g.ok("delete", c.Delete(t.Context()))
}

func TestDPD(t *testing.T) {
	g := start(t, func(c *sa.Config, _ *Config) { c.DPDDelay = 60 * time.Millisecond })
	c := g.henb(name, nil)
	g.connect(c)
	g.eventually("probes", func() bool { return c.Probes() >= 3 })
	if i, _, ok := g.cfg.Registry.Get(name); !ok || i.LastDPD.IsZero() {
		t.Error("alive, but not shown so")
	}

	// ESP traffic makes probes unnecessary.
	stop := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Millisecond):
				g.dp.SetStats(c.Child.Out, dataplane.In, dataplane.Stats{LastUsed: time.Now()})
			}
		}
	}()
	time.Sleep(150 * time.Millisecond)
	n := c.Probes()
	time.Sleep(300 * time.Millisecond)
	if d := c.Probes() - n; d > 1 {
		t.Errorf("%d probes although there is traffic", d)
	}
	close(stop)
	<-stopped

	c.Mute() // N18
	g.eventually("dead peer removed", func() bool { return len(g.cfg.Registry.List()) == 0 && len(g.dp.SAs(dataplane.Out)) == 0 })
	if g.cfg.Metrics.DPDTimeouts.Value() != 1 || g.cfg.Metrics.Deletes.Value("local", "dpd_timeout") != 1 {
		t.Error("not counted")
	}
}

func TestAddressChange(t *testing.T) {
	g := start(t, nil)
	c := g.henb(name, func(c *peer.Config) { c.NAT = true })
	g.connect(c)
	g.ok("rebind", c.Rebind())
	g.ok("ping from the new port", c.Ping(t.Context()))
	g.checkTunnel(c) // compares the port
	if i, _, _ := g.cfg.Registry.Get(name); i.Outer.Port() != c.LocalPort() {
		t.Error("the registry has the old port")
	}
	moved := netip.MustParseAddrPort("127.0.0.1:9")
	g.dp.Emit(dataplane.Event{Type: dataplane.Mapping, SPI: c.Child.Out, Dir: dataplane.In, Remote: moved})
	g.eventually("ESP moved", func() bool { return g.dp.SAs(dataplane.Out)[0].Remote == moved })
	g.ok("ping", c.Ping(t.Context()))
	g.checkTunnel(c)
}

// TestReplay sends recorded messages again. The answer to the last request is repeated, but
// nothing is processed twice and the peer address doesn't move.
func TestReplay(t *testing.T) {
	g := start(t, nil)
	recorded := make(chan []byte, 100)
	relay, err := net.ListenPacket("udp4", "127.0.0.1:0") // between the HeNB and the SeGW
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	var client net.Addr
	server := net.UDPAddrFromAddrPort(netip.AddrPortFrom(loopback, g.cfg.IKEPort))
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := relay.ReadFrom(buf)
			if err != nil {
				return
			}
			if from.String() == server.String() {
				relay.WriteTo(buf[:n], client)
				continue
			}
			client = from
			recorded <- bytes.Clone(buf[:n])
			relay.WriteTo(buf[:n], server)
		}
	}()
	c := g.henb(name, func(pc *peer.Config) { pc.IKEPort = uint16(relay.LocalAddr().(*net.UDPAddr).Port) })
	g.connect(c)
	g.ok("rekey", c.RekeyChild(t.Context(), 0))
	g.dp.Calls() // forget the calls so far
	outer, _, _ := g.cfg.Registry.Get(name)

	attacker, err := net.Dial("udp4", server.String())
	if err != nil {
		t.Fatal(err)
	}
	defer attacker.Close()
	// answers returns the exchange types of everything the attacker gets.
	answers := func() (got []message.ExchangeType) {
		buf := make([]byte, 65535)
		for {
			attacker.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			n, err := attacker.Read(buf)
			if err != nil {
				return got
			}
			h, err := message.ParseHeader(buf[:n])
			g.ok("header", err)
			got = append(got, h.Exchange)
		}
	}
	var last []byte
	for len(recorded) > 0 {
		last = <-recorded
		attacker.Write(last)
	}
	// IKE_SA_INIT from a new address is a new half-open SA. IKE_AUTH is too old to be repeated.
	// Only the answer to the last request is sent again.
	got := answers()
	slices.Sort(got)
	if !slices.Equal(got, []message.ExchangeType{message.ExchangeIKESAInit, message.ExchangeCreateChildSA}) {
		t.Errorf("answers to the replay: %v", got)
	}
	last[len(last)-1] ^= 1
	attacker.Write(last)
	if got := answers(); len(got) != 0 {
		t.Errorf("answered a forged retransmission: %v", got)
	}
	g.ok("ping", c.Ping(t.Context()))
	if calls := g.dp.Calls(); len(calls) != 0 {
		t.Errorf("a replay changed the data plane: %v", calls)
	}
	if now, _, _ := g.cfg.Registry.Get(name); now.Outer != outer.Outer {
		t.Error("a replay moved the peer")
	}
}

func TestLifetimes(t *testing.T) {
	for reason, edit := range map[string]func(*sa.Config){
		"child_expired": func(c *sa.Config) { c.ChildHard = 100 * time.Millisecond },
		"ike_expired":   func(c *sa.Config) { c.IKEHard = 100 * time.Millisecond },
		"auth_expired":  func(c *sa.Config) { c.AuthLifetime = 1100 * time.Millisecond },
	} {
		t.Run(reason, func(t *testing.T) {
			t.Parallel()
			g := start(t, func(c *sa.Config, _ *Config) { edit(c) })
			c := g.henb(name, nil)
			g.connect(c)
			if reason == "auth_expired" {
				if c.AuthLifetime != time.Second {
					t.Errorf("AUTH_LIFETIME = %v", c.AuthLifetime)
				}
				// A rekey must not extend it.
				g.ok("IKE rekey", c.RekeyIKE(t.Context(), true))
			}
			select {
			case <-c.Closed():
			case <-time.After(3 * time.Second):
				t.Fatal("not deleted")
			}
			g.eventually("counted", func() bool { return g.cfg.Metrics.Deletes.Value("local", reason) == 1 })
		})
	}
	t.Run("data plane limit", func(t *testing.T) {
		g := start(t, nil)
		c := g.henb(name, nil)
		g.connect(c)
		g.dp.Emit(dataplane.Event{Type: dataplane.Expire, SPI: c.Child.In, Dir: dataplane.Out})
		<-c.Closed()
	})
}

func TestTerminate(t *testing.T) {
	g := start(t, nil)
	kicked, silent, last := g.henb(name, nil), g.henb("henb-2.vendor.test", nil), g.henb("henb-3.vendor.test", nil)
	g.connect(kicked)
	g.connect(silent)
	g.connect(last)
	_, s, _ := g.cfg.Registry.Get(name)
	s.Terminate("admin")
	<-kicked.Closed()
	<-s.Done()

	silent.Mute() // the Delete gets no answer, but the tunnel goes at once
	_, s, _ = g.cfg.Registry.Get("henb-2.vendor.test")
	s.Terminate("admin")
	<-s.Done()
	g.eventually("two sessions gone", func() bool { return len(g.dp.SAs(dataplane.In)) == 1 })

	g.stop()
	select {
	case <-last.Closed():
	case <-time.After(2 * time.Second):
		t.Error("no Delete at shutdown")
	}
}

func TestDataplaneFailures(t *testing.T) {
	for _, call := range []string{"AddSA", "SetRoute"} {
		g := start(t, nil)
		g.dp.FailOn(call, errors.New("broken"))
		g.refused(call, g.henb(name, nil).Connect(t.Context()), message.NotifyTemporaryFailure)
		g.dp.FailOn("", nil)
	}
	t.Run("pool exhausted", func(t *testing.T) {
		g := start(t, nil)
		for _, n := range []string{"a", "b", "c", "d", "e", "f"} {
			g.connect(g.henb(n+".vendor.test", nil))
		}
		g.refused("seventh", g.henb("g.vendor.test", nil).Connect(t.Context()), message.NotifyInternalAddressFailure)
	})
}

type panicky struct{ dataplane.Dataplane }

func (panicky) SetRoute(context.Context, netip.Addr, uint32) error { panic("bug") }

func TestPanicIsContained(t *testing.T) {
	g := start(t, func(c *sa.Config, _ *Config) { c.Dataplane = panicky{c.Dataplane} })
	c := g.henb(name, func(c *peer.Config) { c.Timeout = 300 * time.Millisecond })
	if err := c.Connect(t.Context()); !errors.Is(err, peer.ErrTimeout) {
		t.Errorf("got %v", err)
	}
	if g.cfg.Metrics.Panics.Value() != 1 || len(g.dp.SAs(dataplane.In)) != 0 {
		t.Error("not counted, or not cleaned up")
	}
}

func TestFlood(t *testing.T) { // N19
	t.Run("cookies", func(t *testing.T) {
		g := start(t, func(_ *sa.Config, c *Config) { c.CookieThresholdIP = 3 })
		for range 3 {
			g.ok("half-open", g.henb(name, nil).Init(t.Context()))
		}
		c := g.henb(name, nil)
		g.connect(c)
		if c.Cookies != 1 || g.srv.HalfOpen() != 3 {
			t.Errorf("%d cookies, %d half-open", c.Cookies, g.srv.HalfOpen())
		}
		// A flood without cookies costs no state.
		for range 200 {
			req := bytes.Clone(c.FirstRequest)
			for i := range 8 {
				req[i] = byte(rand.Uint32())
			}
			g.ok("send", c.SendRaw(req, false))
		}
		g.ok("ping during the flood", c.Ping(t.Context()))
		if n := g.srv.HalfOpen(); n != 3 {
			t.Errorf("%d half-open SAs", n)
		}
	})
	t.Run("timeout", func(t *testing.T) {
		g := start(t, func(c *sa.Config, _ *Config) { c.HalfOpenTimeout = 50 * time.Millisecond })
		g.ok("half-open", g.henb(name, nil).Init(t.Context()))
		g.eventually("forgotten", func() bool { return g.srv.HalfOpen() == 0 })
	})
	t.Run("rate limit", func(t *testing.T) {
		g := start(t, func(_ *sa.Config, c *Config) { c.InitRate = 2 })
		for range 10 {
			g.henb(name, func(c *peer.Config) { c.Timeout = time.Millisecond }).Init(t.Context())
		}
		g.eventually("dropped", func() bool { return g.cfg.Metrics.Init.Value("dropped") >= 4 })
	})
}

func TestGarbage(t *testing.T) { // N20
	g := start(t, nil)
	c := g.henb(name, nil)
	g.connect(c)
	send := func(b []byte) {
		c.SendRaw(b, false)
		c.SendRaw(b, true)
		c.SendRaw(append(make([]byte, 4), b...), true)
	}
	send(nil)
	send([]byte{0xff})
	r := rand.New(rand.NewPCG(1, 2))
	for range 2000 {
		b := bytes.Clone(c.FirstRequest)
		for range r.IntN(8) {
			b[r.IntN(len(b))] = byte(r.Uint32())
		}
		send(b[:r.IntN(len(b)+1)])
		noise := make([]byte, r.IntN(200))
		for i := range noise {
			noise[i] = byte(r.Uint32())
		}
		send(noise)
	}
	// An IKE header alone, and a newer major version.
	bare := bytes.Clone(c.FirstRequest[:28])
	bare[16], bare[26], bare[27] = 0, 0, 28
	send(bare)
	bare[17] = 0x30
	send(bare)
	g.ok("still alive", c.Ping(t.Context()))
	g.connect(g.henb("henb-2.vendor.test", nil))
}

func TestCookieJar(t *testing.T) {
	now := time.Unix(1e9, 0)
	j := newCookieJar()
	j.now = func() time.Time { return now }
	j.changed = now
	ip, spi, ni := netip.MustParseAddr("192.0.2.1"), [8]byte{1}, []byte("nonce")
	c := j.make(ni, ip, spi)
	if !j.valid(c, ni, ip, spi) {
		t.Error("fresh cookie refused")
	}
	if j.valid(c, []byte("other"), ip, spi) || j.valid(c, ni, ip.Next(), spi) || j.valid(c, ni, ip, [8]byte{2}) || j.valid(nil, ni, ip, spi) {
		t.Error("cookie accepted for another request")
	}
	now = now.Add(cookieLifetime)
	if !j.valid(c, ni, ip, spi) {
		t.Error("cookie refused after one change of the secret")
	}
	now = now.Add(cookieLifetime)
	if j.valid(c, ni, ip, spi) {
		t.Error("old cookie accepted")
	}
	now = now.Add(1000 * time.Hour)
	if c := j.make(ni, ip, spi); !j.valid(c, ni, ip, spi) {
		t.Error("broken after a long pause")
	}
}
