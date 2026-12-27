package sa

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"runtime/debug"
	"slices"
	"sync"
	"time"

	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/dataplane"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/crypto"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/message"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/registry"
)

type state uint8

const (
	halfOpen    state = iota // IKE_SA_INIT is answered, IKE_AUTH has not succeeded
	established              // the tunnel is up
	closing                  // all resources are released; our Delete waits for its answer
	finished                 // the goroutine ends
)

const dataplaneTimeout = 5 * time.Second

// Session is one HeNB connection. Only the methods in the first part of this file may be
// called from other goroutines.
type Session struct {
	cfg *Config
	tr  Transport
	log *slog.Logger

	inbox    chan Packet
	events   chan dataplane.Event
	kill     chan string
	done     chan struct{}
	released sync.Once

	state      state
	halfOpenBy time.Time
	peer       netip.AddrPort
	natt       bool // talk through the NAT-T port
	nat        bool // there is a NAT: ESP goes inside UDP

	// From IKE_SA_INIT, needed again in IKE_AUTH.
	initReq, initResp []byte
	ni, nr            []byte
	digitalSignature  bool // the HeNB knows RFC 7427
	fragmentation     bool // the HeNB knows RFC 7383

	ikes     []*ikeSA // the current one is last
	children []*child // the newest one is last

	identity    string
	wantsID     string   // the SeGW's identity as the HeNB expects it, for the log
	trusts      []string // its CERTREQ: SHA-1 of the public keys of the CAs it trusts, for the log
	chain       []*x509.Certificate
	inner       netip.Addr
	hasAddress  bool
	x2          bool // may exchange X2 traffic with other HeNBs
	authUntil   time.Time
	establishAt time.Time
	lastRekey   time.Time
	lastDPD     time.Time
	lastHeard   time.Time // last authenticated IKE message or inbound ESP packet
}

// Start creates a session for an IKE_SA_INIT request and runs it in its own goroutine until
// it ends or ctx is cancelled. wg counts the goroutine.
func Start(ctx context.Context, wg *sync.WaitGroup, cfg *Config, tr Transport, p Packet) *Session {
	s := &Session{
		cfg: cfg, tr: tr, log: cfg.Log.With("peer", p.From.String()),
		inbox: make(chan Packet, 16), events: make(chan dataplane.Event, 16),
		kill: make(chan string, 1), done: make(chan struct{}),
		peer: p.From, natt: p.NATT,
	}
	wg.Go(func() { s.run(ctx, p) })
	return s
}

// Deliver hands a message to the session. If its inbox is full the message is dropped: the
// HeNB will send it again.
func (s *Session) Deliver(p Packet) {
	select {
	case s.inbox <- p:
	default:
	}
}

// DeliverEvent hands over a data-plane event.
func (s *Session) DeliverEvent(e dataplane.Event) {
	select {
	case s.events <- e:
	default:
	}
}

// Terminate makes the session delete its SAs, tell the HeNB, and end.
func (s *Session) Terminate(reason string) {
	select {
	case s.kill <- reason:
	default:
	}
}

// Done is closed when the tunnel, the inner address and the registry entry are gone.
func (s *Session) Done() <-chan struct{} { return s.done }

// Chain is the verified certificate chain of the HeNB. It may be used once the session is in
// the registry.
func (s *Session) Chain() []*x509.Certificate { return s.chain }

// ---------------------------------------------------------------------------------------------
// The actor

func (s *Session) run(ctx context.Context, first Packet) {
	defer s.tr.Remove(s)
	defer func() {
		if r := recover(); r != nil {
			// A bug must cost one HeNB its session, not all of them.
			s.cfg.Metrics.Panics.Inc()
			s.log.Error("session panicked", "panic", r, "stack", string(debug.Stack()))
			s.release("local", "panic")
		}
	}()

	if !s.handleInit(first) {
		s.release("", "")
		return
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	for s.state != finished {
		timer.Reset(time.Until(s.nextDeadline()))
		select {
		case p := <-s.inbox:
			s.receive(ctx, p)
		case e := <-s.events:
			s.handleEvent(e)
		case reason := <-s.kill:
			s.terminate(reason)
		case <-timer.C:
			s.tick(time.Now())
		case <-ctx.Done():
			s.terminate("shutdown")
			s.state = finished
		}
	}
	s.release("local", "ended")
}

func (s *Session) current() *ikeSA { return s.ikes[len(s.ikes)-1] }

// dp returns a context for data-plane calls. They must also work during shutdown, when the
// daemon's own context is already cancelled.
func dp() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), dataplaneTimeout)
}

// release gives back everything the session holds outside its own memory. It runs once.
func (s *Session) release(by, reason string) {
	s.released.Do(func() {
		if len(s.children) > 0 {
			ctx, cancel := dp()
			if err := s.cfg.Dataplane.DelRoute(ctx, s.inner); err != nil && !errors.Is(err, dataplane.ErrNotFound) {
				s.log.Error("cannot remove the route", "err", err)
			}
			cancel()
			for _, c := range s.children {
				s.removeChildSAs(c)
			}
			s.children = nil
		}
		if s.hasAddress {
			s.cfg.Pool.Release(s.identity)
		}
		if s.identity != "" {
			s.cfg.Registry.Remove(s.identity, s)
		}
		if s.state == established {
			s.cfg.Metrics.Deletes.Inc(by, reason)
			s.log.Info("session ended", "by", by, "reason", reason, "inner_ip", s.inner,
				"duration", time.Since(s.establishAt).Round(time.Second).String())
		}
		close(s.done)
	})
}

// terminate ends the session from our side. The tunnel is gone when it returns. The session
// then stays until the HeNB has answered the Delete, unless nobody is there to answer.
func (s *Session) terminate(reason string) {
	if s.state != established {
		if s.state == halfOpen {
			s.state = finished
		}
		return
	}
	s.release("local", reason)
	s.state = closing
	i := s.current()
	del := &request{payloads: []message.Payload{&message.Delete{Protocol: message.ProtocolIKE}},
		done: func() { s.state = finished }}
	if reason == "replaced" || reason == "shutdown" {
		i.pending = nil // don't wait for an answer: send once and go
		s.send(i, del)
		s.state = finished
		return
	}
	s.send(i, del)
}

// ---------------------------------------------------------------------------------------------
// Timers

// nextDeadline returns the earliest time at which tick has something to do.
func (s *Session) nextDeadline() time.Time {
	next := time.Now().Add(time.Hour)
	at := func(t time.Time) {
		if !t.IsZero() && t.Before(next) {
			next = t
		}
	}
	if s.state == halfOpen {
		at(s.halfOpenBy)
		return next
	}
	for _, i := range s.ikes {
		at(i.remove)
		if i.pending != nil {
			at(i.pending.next)
		}
	}
	if s.state == established {
		at(s.current().hard)
		at(s.authUntil)
		if s.current().pending == nil {
			at(s.lastHeard.Add(s.cfg.DPDDelay))
		}
		for _, c := range s.children {
			at(c.hard)
			at(c.switchAt)
			at(c.remove)
		}
	}
	return next
}

func due(t, now time.Time) bool { return !t.IsZero() && !now.Before(t) }

func (s *Session) tick(now time.Time) {
	if s.state == halfOpen {
		if due(s.halfOpenBy, now) {
			s.log.Debug("no IKE_AUTH in time")
			s.state = finished
		}
		return
	}
	for _, i := range slices.Clone(s.ikes) {
		if due(i.remove, now) {
			s.dropIKE(i)
		} else if i.pending != nil && due(i.pending.next, now) {
			s.retransmit(i, now)
		}
	}
	if s.state != established {
		return
	}
	switch {
	case due(s.current().hard, now):
		s.terminate("ike_expired")
		return
	case due(s.authUntil, now):
		s.terminate("auth_expired")
		return
	}
	for _, c := range slices.Clone(s.children) {
		switch {
		case due(c.hard, now) && c.remove.IsZero():
			s.terminate("child_expired")
			return
		case due(c.hard, now) || due(c.remove, now):
			s.removeChild(c)
		case due(c.switchAt, now):
			s.switchTo(c)
		}
	}
	if s.current().pending == nil && due(s.lastHeard.Add(s.cfg.DPDDelay), now) {
		s.checkAlive(now)
	}
}

// checkAlive runs when no IKE message has arrived for a while. ESP traffic also proves that
// the HeNB is there; only without it a probe is sent (RFC 7296 §2.4).
func (s *Session) checkAlive(now time.Time) {
	ctx, cancel := dp()
	defer cancel()
	for _, c := range s.children {
		if st, err := s.cfg.Dataplane.QuerySA(ctx, c.in, dataplane.In); err == nil && st.LastUsed.After(s.lastHeard) {
			s.lastHeard = st.LastUsed
		}
	}
	if due(s.lastHeard.Add(s.cfg.DPDDelay), now) {
		s.send(s.current(), &request{done: func() {
			s.lastDPD = time.Now()
			s.publish()
		}})
	}
}

func (s *Session) retransmit(i *ikeSA, now time.Time) {
	r := i.pending
	if r.tries >= s.cfg.RetransmitTries {
		if s.state == established {
			s.cfg.Metrics.DPDTimeouts.Inc()
			s.release("local", "dpd_timeout")
		}
		s.state = finished
		return
	}
	r.tries++
	r.wait = time.Duration(float64(r.wait) * s.cfg.RetransmitBase)
	r.next = now.Add(r.wait)
	s.transmit(r.msgs, s.peer, s.natt)
}

// ---------------------------------------------------------------------------------------------
// Sending and receiving

func (s *Session) transmit(msgs [][]byte, to netip.AddrPort, natt bool) {
	for _, m := range msgs {
		s.tr.Send(m, to, natt)
	}
}

// maxMessage is the size limit for one IKE message, or 0 if the HeNB can't reassemble. The
// configured size is that of the IP datagram: 20 bytes IP, 8 UDP, 4 non-ESP marker.
func (s *Session) maxMessage() int {
	if !s.fragmentation {
		return 0
	}
	return s.cfg.FragmentSize - 32
}

// send sends r now, or after the requests before it have been answered.
func (s *Session) send(i *ikeSA, r *request) {
	if i.pending != nil {
		i.queue = append(i.queue, r)
		return
	}
	r.id = i.nextID
	i.nextID++
	msgs, err := i.out.Seal(i.header(message.ExchangeInformational, r.id, false), r.payloads, s.maxMessage())
	if err != nil {
		s.log.Error("cannot build a request", "err", err)
		s.state = finished
		return
	}
	r.msgs, r.wait = msgs, s.cfg.RetransmitWait
	r.next = time.Now().Add(r.wait)
	i.pending = r
	s.transmit(msgs, s.peer, s.natt)
}

func (s *Session) receive(ctx context.Context, p Packet) {
	h, err := message.ParseHeader(p.Data)
	if err != nil {
		return
	}
	if h.Exchange == message.ExchangeIKESAInit {
		// The HeNB has not seen our answer.
		if s.state == halfOpen && bytes.Equal(p.Data, s.initReq) {
			s.tr.Send(s.initResp, p.From, p.NATT)
		}
		return
	}
	at := slices.IndexFunc(s.ikes, func(i *ikeSA) bool { return i.spir == h.SPIr && i.spii == h.SPIi })
	if at < 0 || !h.IsInitiator() {
		return
	}
	i := s.ikes[at]
	m, err := message.Decode(p.Data)
	if err != nil {
		return // not authenticated, so no answer
	}
	if h.IsResponse() {
		s.receiveResponse(i, m, p)
	} else {
		s.receiveRequest(ctx, i, m, p)
	}
}

func (s *Session) receiveResponse(i *ikeSA, m *message.Message, p Packet) {
	r := i.pending
	if r == nil || m.Header.MessageID != r.id || m.Header.Exchange != message.ExchangeInformational {
		return
	}
	if len(m.Payloads) == 0 {
		return
	}
	// The answers to DPD and Delete are never large, so fragments of a response are not kept.
	sk, ok := m.Payloads[len(m.Payloads)-1].(*message.Encrypted)
	if !ok {
		return
	}
	if _, err := i.in.Open(p.Data, sk); errors.Is(err, crypto.ErrAuthFailed) {
		return
	}
	i.pending = nil
	s.heard(p)
	if r.done != nil {
		r.done()
	}
	if len(i.queue) > 0 && s.state != finished {
		next := i.queue[0]
		i.queue = i.queue[1:]
		s.send(i, next)
	}
}

// heard notes an authenticated message that is not a replay. It is the only kind of IKE
// message that may move the peer to another address (RFC 7296 §2.23).
func (s *Session) heard(p Packet) {
	s.lastHeard = time.Now()
	s.moveTo(p.From, p.NATT)
}

func (s *Session) receiveRequest(ctx context.Context, i *ikeSA, m *message.Message, p Packet) {
	h := m.Header
	if h.MessageID+1 == i.expect && i.lastResp != nil {
		s.resend(i, m, p)
		return
	}
	if h.MessageID != i.expect {
		return
	}
	// Before authentication only IKE_AUTH is possible, afterwards everything else.
	if (s.state == halfOpen) != (h.Exchange == message.ExchangeIKEAuth) {
		return
	}
	ps, complete, err := i.open(p.Data, m, time.Now())
	if errors.Is(err, crypto.ErrAuthFailed) || errors.Is(err, errNotEncrypted) || (err == nil && !complete) {
		return
	}
	s.heard(p)
	if err != nil {
		s.log.Warn("malformed request", "exchange", h.Exchange.String(), "err", err)
		s.respond(i, h, []message.Payload{errorNotify(err)}, p)
		if s.state == halfOpen {
			s.cfg.Metrics.Auth.Inc("malformed")
		}
		s.release("local", "malformed_request")
		s.state = finished
		return
	}

	switch h.Exchange {
	case message.ExchangeIKEAuth:
		resp, ok := s.handleAuth(ctx, i, ps)
		if ctx.Err() != nil && !ok {
			return // shutting down: the HeNB should try again, not give up
		}
		s.respond(i, h, resp, p)
		if !ok {
			s.state = finished
			return
		}
	case message.ExchangeCreateChildSA:
		s.respond(i, h, s.handleCreateChild(i, ps), p)
	case message.ExchangeInformational:
		resp, end := s.handleInformational(i, ps)
		s.respond(i, h, resp, p)
		if end != "" {
			s.release("peer", end)
			s.state = finished
			return
		}
	default:
		s.respond(i, h, []message.Payload{notify(message.NotifyInvalidSyntax, nil)}, p)
	}
	s.publish()
}

// errorNotify turns a decoding error into the notification the HeNB gets.
func errorNotify(err error) *message.Notify {
	var critical *message.UnsupportedCriticalPayloadError
	if errors.As(err, &critical) {
		return notify(message.NotifyUnsupportedCriticalPayload, []byte{byte(critical.Type)})
	}
	return notify(message.NotifyInvalidSyntax, nil)
}

func notify(t message.NotifyType, data []byte) *message.Notify {
	return &message.Notify{NotifyType: t, Data: data}
}

// respond answers request h and keeps the answer for retransmissions.
func (s *Session) respond(i *ikeSA, h message.Header, ps []message.Payload, p Packet) {
	msgs, err := i.out.Seal(i.header(h.Exchange, h.MessageID, true), ps, s.maxMessage())
	if err != nil {
		s.log.Error("cannot build a response", "err", err)
		s.release("local", "internal_error")
		s.state = finished
		return
	}
	i.expect++
	i.lastResp = msgs
	s.transmit(msgs, p.From, p.NATT)
}

// resend answers a retransmitted request with the same bytes as before. The request must be
// authentic, or a spoofed 80-byte packet could trigger several kilobytes to a victim. Of a
// fragmented request only the first fragment triggers the answer (RFC 7383 §2.6.1).
func (s *Session) resend(i *ikeSA, m *message.Message, p Packet) {
	if len(m.Payloads) == 0 {
		return
	}
	var err error
	switch q := m.Payloads[len(m.Payloads)-1].(type) {
	case *message.Encrypted:
		_, err = i.in.Open(p.Data, q)
	case *message.EncryptedFragment:
		if q.Number != 1 {
			return
		}
		_, err = i.in.OpenFragment(p.Data, q)
	default:
		return
	}
	if !errors.Is(err, crypto.ErrAuthFailed) {
		s.transmit(i.lastResp, p.From, p.NATT)
	}
}

// moveTo changes the HeNB's address after its NAT gave it another one, or after it moved to
// port 4500.
func (s *Session) moveTo(peer netip.AddrPort, natt bool) {
	if s.peer == peer && s.natt == natt {
		return
	}
	old := s.peer
	s.peer, s.natt = peer, natt
	if s.state != established || old == peer {
		return
	}
	s.log.Info("the HeNB has a new address", "old", old, "new", peer)
	ctx, cancel := dp()
	defer cancel()
	for _, c := range s.children {
		for _, sa := range []struct {
			spi uint32
			dir dataplane.Dir
		}{{c.in, dataplane.In}, {c.out, dataplane.Out}} {
			if err := s.cfg.Dataplane.UpdateSA(ctx, sa.spi, sa.dir, peer); err != nil {
				s.log.Error("cannot move an SA to the new address", "dir", sa.dir.String(), "err", err)
			}
		}
	}
	s.publish()
}

func (s *Session) handleEvent(e dataplane.Event) {
	if s.state != established {
		return
	}
	at := slices.IndexFunc(s.children, func(c *child) bool {
		return (e.Dir == dataplane.In && c.in == e.SPI) || (e.Dir == dataplane.Out && c.out == e.SPI)
	})
	if at < 0 {
		return
	}
	c := s.children[at]
	switch e.Type {
	case dataplane.Expire:
		if c.remove.IsZero() {
			s.terminate("child_expired")
		} else {
			s.removeChild(c)
		}
	case dataplane.Mapping:
		// The data plane has checked the ICV of the packet. IKE uses the same NAT mapping as
		// ESP, so both move.
		s.lastHeard = time.Now()
		s.moveTo(e.Remote, s.natt)
	case dataplane.FirstUse:
		// The HeNB uses the new SA, so it can also receive on it.
		if !c.switchAt.IsZero() {
			s.switchTo(c)
		}
	}
}

// publish updates the registry entry.
func (s *Session) publish() {
	if s.state != established {
		return
	}
	i := s.current()
	info := registry.Info{
		Identity: s.identity, InnerIP: s.inner, Outer: s.peer, NAT: s.nat, X2: s.x2,
		SPIi: fmt.Sprintf("%x", i.spii), SPIr: fmt.Sprintf("%x", i.spir),
		CertSerial: fmt.Sprintf("%x", s.chain[0].SerialNumber), CertIssuer: s.chain[0].Issuer.String(),
		Established: s.establishAt, LastRekey: s.lastRekey, LastDPD: s.lastDPD,
	}
	if n := len(s.children); n > 0 {
		info.ChildIn = fmt.Sprintf("%08x", s.children[n-1].in)
		info.ChildOut = fmt.Sprintf("%08x", s.children[n-1].out)
	}
	s.cfg.Registry.Update(info, s)
}
