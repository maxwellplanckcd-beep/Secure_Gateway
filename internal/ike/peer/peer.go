// Package peer is an IKEv2 initiator for tests: it plays the HeNB. It can do everything a
// HeNB does towards the SeGW, and, unlike a real one, everything it must not do. It makes no
// ESP: a test compares the keys it derived with those the SeGW installed.
//
// It is test equipment. Don't use it as a client.
package peer

import (
	"context"
	gocrypto "crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/crypto"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/message"
)

// Config describes the HeNB and its faults.
type Config struct {
	Server            netip.Addr
	IKEPort, NATTPort uint16
	Local             string // local address; "" = any

	Identity string
	Certs    [][]byte // leaf first
	Key      gocrypto.Signer
	Roots    []*x509.Certificate // check the SeGW's certificate and signature against these; nil = don't

	IKE       string // "" = aes128gcm16-prfsha256-ecp256
	ESP       string // "" = aes128gcm16-noesn
	NoESN     bool   // leave the ESN transform out of ESP offers, as strongSwan 5.9.1 does without esp_proposals
	NAT       bool   // pretend that there is a NAT
	KEGroup   uint16 // send a KE payload for this group instead of the one in IKE
	Fragment  int    // split messages into pieces of this size; 0 = never
	NoFragExt bool   // don't announce fragmentation support
	SHA1      bool   // don't announce RFC 7427 support

	// EditInit and EditAuth may change the payloads of the first two requests.
	EditInit, EditAuth func([]message.Payload) []message.Payload

	Timeout time.Duration // for one exchange; 0 = 5 s
}

// NotifyError is an error notification from the SeGW.
type NotifyError struct {
	Type message.NotifyType
	Data []byte
}

func (e *NotifyError) Error() string { return fmt.Sprintf("peer: the SeGW answered %v", e.Type) }

// ErrTimeout means that no answer came.
var ErrTimeout = errors.New("peer: no answer")

// Child is a Child SA as this side sees it.
type Child struct {
	In, Out             uint32 // SPIs
	KeymatIn, KeymatOut []byte
	TSi, TSr            []message.TrafficSelector
}

type ike struct {
	spii, spir [8]byte
	suite      crypto.Suite
	keys       crypto.Keys
	in, out    *crypto.Protector
	next       uint32 // our next message ID
	expect     uint32 // the SeGW's next message ID
}

type answer struct {
	sa  *ike
	id  uint32
	ps  []message.Payload
	raw []byte
}

// Client is one simulated HeNB. Its methods must be called one at a time.
type Client struct {
	cfg     Config
	ikeS    crypto.Suite
	espS    crypto.ESPSuite
	answers chan answer
	closed  chan struct{} // closed when the SeGW deletes the IKE SA
	once    sync.Once

	mu     sync.Mutex
	conn   *net.UDPConn
	natt   bool
	sas    []*ike
	mute   bool
	probes int

	Inner        netip.Addr
	Child        Child
	AuthLifetime time.Duration
	Cookies      int // cookies the SeGW asked for
	FirstRequest []byte
	init         initState
}

// New prepares a client without sending anything.
func New(cfg Config) (*Client, error) {
	if cfg.IKE == "" {
		cfg.IKE = "aes128gcm16-prfsha256-ecp256"
	}
	if cfg.ESP == "" {
		cfg.ESP = "aes128gcm16-noesn"
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 5 * time.Second
	}
	c := &Client{cfg: cfg, answers: make(chan answer, 16), closed: make(chan struct{})}
	var err1, err2 error
	c.ikeS, err1 = crypto.ParseSuite(cfg.IKE)
	c.espS, err2 = crypto.ParseESPSuite(cfg.ESP)
	return c, errors.Join(err1, err2, c.Rebind())
}

// Rebind continues from a new local port, like a NAT that lost its mapping.
func (c *Client) Rebind() error {
	conn, err := net.ListenPacket("udp4", net.JoinHostPort(c.cfg.Local, "0"))
	if err != nil {
		return err
	}
	c.mu.Lock()
	old := c.conn
	c.conn = conn.(*net.UDPConn)
	c.mu.Unlock()
	if old != nil {
		old.Close()
	}
	go c.read(conn.(*net.UDPConn))
	return nil
}

// Close stops the client without telling the SeGW.
func (c *Client) Close() { c.mu.Lock(); defer c.mu.Unlock(); c.conn.Close() }

// Mute makes the client ignore everything it receives, like a HeNB that lost power.
func (c *Client) Mute() { c.mu.Lock(); defer c.mu.Unlock(); c.mute = true }

// Closed is closed when the SeGW has deleted the IKE SA.
func (c *Client) Closed() <-chan struct{} { return c.closed }

// Probes returns how many requests the SeGW has sent.
func (c *Client) Probes() int { c.mu.Lock(); defer c.mu.Unlock(); return c.probes }

// LocalPort returns the current UDP port.
func (c *Client) LocalPort() uint16 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return uint16(c.conn.LocalAddr().(*net.UDPAddr).Port)
}

// SendRaw sends any bytes to one of the two ports.
func (c *Client) SendRaw(b []byte, natt bool) error {
	port := c.cfg.IKEPort
	if natt {
		port = c.cfg.NATTPort
	}
	c.mu.Lock()
	conn := c.conn
	c.mu.Unlock()
	_, err := conn.WriteToUDPAddrPort(b, netip.AddrPortFrom(c.cfg.Server, port))
	return err
}

func (c *Client) send(b []byte) {
	c.mu.Lock()
	natt := c.natt
	c.mu.Unlock()
	if natt {
		b = append(make([]byte, 4), b...)
	}
	c.SendRaw(b, natt)
}

func (c *Client) read(conn *net.UDPConn) {
	buf := make([]byte, 65535)
	frags := map[uint32][][]byte{}
	for {
		n, _, err := conn.ReadFromUDPAddrPort(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			continue
		}
		b := slices.Clone(buf[:n])
		if n > 4 && b[0]|b[1]|b[2]|b[3] == 0 {
			b = b[4:]
		}
		m, err := message.Decode(b)
		if err != nil || c.isMuted() {
			continue
		}
		if m.Header.Exchange == message.ExchangeIKESAInit {
			c.answers <- answer{ps: m.Payloads, raw: b}
			continue
		}
		c.mu.Lock()
		at := slices.IndexFunc(c.sas, func(i *ike) bool { return i.spii == m.Header.SPIi && i.spir == m.Header.SPIr })
		if at < 0 || len(m.Payloads) == 0 {
			c.mu.Unlock()
			continue
		}
		sa := c.sas[at]
		var ps []message.Payload
		switch q := m.Payloads[len(m.Payloads)-1].(type) {
		case *message.Encrypted:
			ps, err = sa.in.Open(b, q)
		case *message.EncryptedFragment:
			var part []byte
			if part, err = sa.in.OpenFragment(b, q); err == nil {
				id := m.Header.MessageID
				if len(frags[id]) != int(q.Total) {
					frags[id] = make([][]byte, q.Total)
				}
				frags[id][q.Number-1] = append([]byte{byte(q.FirstInner)}, part...)
				if slices.ContainsFunc(frags[id], func(p []byte) bool { return p == nil }) {
					c.mu.Unlock()
					continue
				}
				var whole []byte
				for _, p := range frags[id] {
					whole = append(whole, p[1:]...)
				}
				ps, err = message.DecodePayloads(message.PayloadType(frags[id][0][0]), whole)
			}
		default:
			err = errors.New("not encrypted")
		}
		c.mu.Unlock()
		if err != nil {
			continue
		}
		if m.Header.IsResponse() {
			c.answers <- answer{sa: sa, id: m.Header.MessageID, ps: ps}
			continue
		}
		c.serve(sa, m.Header, ps)
	}
}

func (c *Client) isMuted() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.mute }

// serve answers a request of the SeGW: a DPD probe or a Delete.
func (c *Client) serve(sa *ike, h message.Header, ps []message.Payload) {
	c.mu.Lock()
	if h.MessageID == sa.expect {
		sa.expect++
		c.probes++
	}
	rh := message.Header{SPIi: h.SPIi, SPIr: h.SPIr, Version: 0x20, Exchange: h.Exchange,
		Flags: message.FlagInitiator | message.FlagResponse, MessageID: h.MessageID}
	out, err := sa.out.Seal(rh, nil, 0)
	c.mu.Unlock()
	if err == nil {
		c.send(out[0])
	}
	for _, p := range ps {
		if d, ok := p.(*message.Delete); ok && d.Protocol == message.ProtocolIKE {
			c.once.Do(func() { close(c.closed) })
		}
	}
}

// roundTrip sends msgs until an answer arrives for which match is true.
func (c *Client) roundTrip(ctx context.Context, msgs [][]byte, match func(answer) bool) (answer, error) {
	ctx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()
	wait := 500 * time.Millisecond
	for {
		for _, m := range msgs {
			c.send(m)
		}
		timer := time.NewTimer(wait)
		for waiting := true; waiting; {
			select {
			case a := <-c.answers:
				if match(a) {
					timer.Stop()
					return a, nil
				}
			case <-timer.C:
				waiting = false
			case <-ctx.Done():
				return answer{}, ErrTimeout
			}
		}
		wait *= 2
	}
}

// Request runs one exchange on the current IKE SA. An error notification becomes an error.
func (c *Client) Request(ctx context.Context, x message.ExchangeType, ps []message.Payload) ([]message.Payload, error) {
	c.mu.Lock()
	sa := c.sas[len(c.sas)-1]
	c.mu.Unlock()
	return c.request(ctx, sa, x, ps)
}

func (c *Client) request(ctx context.Context, sa *ike, x message.ExchangeType, ps []message.Payload) ([]message.Payload, error) {
	c.mu.Lock()
	id := sa.next
	sa.next++
	msgs, err := sa.out.Seal(message.Header{SPIi: sa.spii, SPIr: sa.spir, Version: 0x20, Exchange: x,
		Flags: message.FlagInitiator, MessageID: id}, ps, c.cfg.Fragment)
	c.mu.Unlock()
	if err != nil {
		return nil, err
	}
	a, err := c.roundTrip(ctx, msgs, func(a answer) bool { return a.sa == sa && a.id == id })
	if err != nil {
		return nil, err
	}
	return a.ps, notifyError(a.ps)
}

func notifyError(ps []message.Payload) error {
	for _, p := range ps {
		if n, ok := p.(*message.Notify); ok && n.NotifyType < 16384 {
			return &NotifyError{n.NotifyType, n.Data}
		}
	}
	return nil
}

func find[T message.Payload](ps []message.Payload) T {
	for _, p := range ps {
		if q, ok := p.(T); ok {
			return q
		}
	}
	var none T
	return none
}

func nonce() []byte { b := make([]byte, 32); rand.Read(b); return b }

func addNotify(ps []message.Payload, t message.NotifyType, data []byte) []message.Payload {
	return append(ps, &message.Notify{NotifyType: t, Data: data})
}

// Init runs IKE_SA_INIT, again if the SeGW asks for a cookie or another group.
func (c *Client) Init(ctx context.Context) error {
	var spii [8]byte
	rand.Read(spii[:])
	group, ni := c.ikeS.KE, nonce()
	if c.cfg.KEGroup != 0 {
		group = c.cfg.KEGroup
	}
	var cookie []byte
	for range 4 {
		kex, err := crypto.NewKeyExchange(group)
		if err != nil {
			return err
		}
		var ps []message.Payload
		if cookie != nil {
			ps = addNotify(ps, message.NotifyCookie, cookie)
		}
		ps = append(ps,
			&message.SA{Proposals: []message.Proposal{{Number: 1, Protocol: message.ProtocolIKE, Transforms: c.ikeS.Transforms()}}},
			&message.KE{Group: group, Data: kex.Public()}, &message.Nonce{Data: ni})
		c.mu.Lock()
		self := c.conn.LocalAddr().(*net.UDPAddr).AddrPort()
		c.mu.Unlock()
		if self.Addr().IsUnspecified() {
			self = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), self.Port())
		}
		if c.cfg.NAT {
			self = netip.MustParseAddrPort("192.0.2.1:500")
		}
		ps = addNotify(ps, message.NotifyNATDetectionSourceIP, crypto.NATDetection(spii, [8]byte{}, self))
		ps = addNotify(ps, message.NotifyNATDetectionDestinationIP,
			crypto.NATDetection(spii, [8]byte{}, netip.AddrPortFrom(c.cfg.Server, c.cfg.IKEPort)))
		if !c.cfg.NoFragExt {
			ps = addNotify(ps, message.NotifyIKEv2FragmentationSupported, nil)
		}
		if !c.cfg.SHA1 {
			ps = addNotify(ps, message.NotifySignatureHashAlgorithms, crypto.SignatureHashes())
		}
		if c.cfg.EditInit != nil {
			ps = c.cfg.EditInit(ps)
		}
		req, err := (&message.Message{Header: message.Header{SPIi: spii, Version: 0x20,
			Exchange: message.ExchangeIKESAInit, Flags: message.FlagInitiator}, Payloads: ps}).Encode()
		if err != nil {
			return err
		}
		c.FirstRequest = req
		a, err := c.roundTrip(ctx, [][]byte{req}, func(a answer) bool {
			return a.sa == nil && [8]byte(a.raw[:8]) == spii
		})
		if err != nil {
			return err
		}
		if n := find[*message.Notify](a.ps); n != nil && n.NotifyType == message.NotifyCookie {
			c.Cookies++
			cookie = n.Data
			continue
		}
		var ne *NotifyError
		if err := notifyError(a.ps); errors.As(err, &ne) {
			if ne.Type == message.NotifyInvalidKEPayload && len(ne.Data) == 2 && group != binary.BigEndian.Uint16(ne.Data) {
				group = binary.BigEndian.Uint16(ne.Data)
				continue
			}
			return err
		}
		nr, ke := find[*message.Nonce](a.ps), find[*message.KE](a.ps)
		if nr == nil || ke == nil {
			return errors.New("peer: incomplete IKE_SA_INIT response")
		}
		shared, err := kex.Shared(ke.Data)
		if err != nil {
			return err
		}
		sa, err := newIKE(c.ikeS, crypto.SKEYSEED(c.ikeS.PRF, ni, nr.Data, shared), ni, nr.Data, spii, [8]byte(a.raw[8:16]))
		if err != nil {
			return err
		}
		sa.next = 1
		c.mu.Lock()
		c.sas, c.natt = []*ike{sa}, c.cfg.NAT
		c.mu.Unlock()
		c.init = initState{req: req, resp: a.raw, ni: ni, nr: nr.Data}
		return nil
	}
	return errors.New("peer: too many IKE_SA_INIT rounds")
}

func newIKE(s crypto.Suite, seed, ni, nr []byte, spii, spir [8]byte) (*ike, error) {
	i := &ike{spii: spii, spir: spir, suite: s, keys: crypto.DeriveKeys(s, seed, ni, nr, spii, spir)}
	var err1, err2 error
	i.out, err1 = crypto.NewProtector(s, i.keys.Ei, i.keys.Ai)
	i.in, err2 = crypto.NewProtector(s, i.keys.Er, i.keys.Ar)
	return i, errors.Join(err1, err2)
}
