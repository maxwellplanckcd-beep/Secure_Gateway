// Package server owns the UDP sockets. It gives every IKE message to the session it belongs
// to, and protects the expensive parts from floods (ARCHITECTURE.md §6.2, §6.3, §6.10).
package server

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"runtime/debug"
	"sync"
	"syscall"
	"time"

	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/dataplane"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/message"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/sa"
)

// Config are the limits. The numbers are explained in ARCHITECTURE.md §6.10.
type Config struct {
	CookieThreshold   int // half-open SAs before every HeNB must return a cookie
	CookieThresholdIP int // the same for a single source address
	MaxHalfOpen       int
	MaxSessions       int
	InitRate          int // new half-open SAs per second and source address

	// Control sets options on a socket before it is bound; may be nil.
	Control func(natt bool) func(network, address string, c syscall.RawConn) error
}

type initKey struct {
	spii [8]byte
	from netip.AddrPort
}

type childKey struct {
	spi uint32
	dir dataplane.Dir
}

// record is what the server knows about a session.
type record struct {
	init     initKey
	halfOpen bool
	spis     map[[8]byte]bool
	children map[childKey]bool
}

// Server implements sa.Transport.
type Server struct {
	cfg      Config
	sa       *sa.Config
	log      *slog.Logger
	ike, nat *net.UDPConn
	cookies  *cookieJar

	sessions sync.WaitGroup

	mu         sync.Mutex // protects everything below
	closed     bool
	recs       map[*sa.Session]*record
	bySPI      map[[8]byte]*sa.Session
	byInit     map[initKey]*sa.Session
	byChild    map[childKey]*sa.Session
	halfOpen   int
	halfOpenIP map[netip.Addr]int
	rate       map[netip.Addr]int // new SAs in the current second
	rateSecond int64
}

// Listen opens both sockets.
func Listen(ctx context.Context, cfg Config, sc *sa.Config) (*Server, error) {
	s := &Server{
		cfg: cfg, sa: sc, log: sc.Log, cookies: newCookieJar(),
		recs: map[*sa.Session]*record{}, bySPI: map[[8]byte]*sa.Session{}, byInit: map[initKey]*sa.Session{},
		byChild: map[childKey]*sa.Session{}, halfOpenIP: map[netip.Addr]int{}, rate: map[netip.Addr]int{},
	}
	var err error
	if s.ike, err = s.listen(ctx, sc.IKEPort, false); err != nil {
		return nil, err
	}
	if s.nat, err = s.listen(ctx, sc.NATTPort, true); err != nil {
		s.ike.Close()
		return nil, err
	}
	return s, nil
}

func (s *Server) listen(ctx context.Context, port uint16, natt bool) (*net.UDPConn, error) {
	var lc net.ListenConfig
	if s.cfg.Control != nil {
		lc.Control = s.cfg.Control(natt)
	}
	c, err := lc.ListenPacket(ctx, "udp4", netip.AddrPortFrom(s.sa.Local, port).String())
	if err != nil {
		return nil, fmt.Errorf("IKE socket: %w", err)
	}
	u := c.(*net.UDPConn)
	if err := u.SetReadBuffer(4 << 20); err != nil {
		s.log.Warn("cannot enlarge the receive buffer", "err", err)
	}
	return u, nil
}

// Serve runs until ctx is cancelled. Then every session deletes its tunnel, tells its HeNB,
// and the sockets are closed.
func (s *Server) Serve(ctx context.Context) error {
	var readers sync.WaitGroup
	readers.Go(func() { s.read(ctx, s.ike, false) })
	readers.Go(func() { s.read(ctx, s.nat, true) })
	stop := make(chan struct{})
	readers.Go(func() { s.forwardEvents(stop) })

	<-ctx.Done()
	s.mu.Lock()
	s.closed = true // no new sessions, so that Wait can't race with Start
	s.mu.Unlock()
	s.sessions.Wait()
	close(stop)
	err := errors.Join(s.ike.Close(), s.nat.Close())
	readers.Wait()
	return err
}

func (s *Server) forwardEvents(stop chan struct{}) {
	for {
		select {
		case <-stop:
			return
		case e, ok := <-s.sa.Dataplane.Events():
			if !ok {
				return
			}
			s.mu.Lock()
			target := s.byChild[childKey{e.SPI, e.Dir}]
			s.mu.Unlock()
			if target != nil {
				target.DeliverEvent(e)
			}
		}
	}
}

func (s *Server) read(ctx context.Context, c *net.UDPConn, natt bool) {
	buf := make([]byte, 65535)
	for {
		n, from, err := c.ReadFromUDPAddrPort(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil { // for example an ICMP error for an earlier packet
			time.Sleep(time.Millisecond) // don't spin if the error stays
			continue
		}
		b := buf[:n]
		if natt {
			// RFC 3948: 0xFF is a keep-alive, four zero bytes mark IKE, the rest is ESP that
			// the kernel has already taken out.
			if n < 4 || b[0]|b[1]|b[2]|b[3] != 0 {
				continue
			}
			b = b[4:]
		}
		s.dispatch(ctx, sa.Packet{Data: append([]byte(nil), b...),
			From: netip.AddrPortFrom(from.Addr().Unmap(), from.Port()), NATT: natt})
	}
}

func (s *Server) dispatch(ctx context.Context, p sa.Packet) {
	defer func() {
		if r := recover(); r != nil { // a bug must not let one packet stop the daemon
			s.sa.Metrics.Panics.Inc()
			s.log.Error("dispatcher panicked", "panic", r, "stack", string(debug.Stack()))
		}
	}()
	h, err := message.ParseHeader(p.Data)
	if err != nil || int(h.Length) != len(p.Data) || h.SPIi == [8]byte{} {
		return
	}
	if h.MajorVersion() != 2 {
		if h.MajorVersion() > 2 && !h.IsResponse() {
			s.answer(h, p, &message.Notify{NotifyType: message.NotifyInvalidMajorVersion})
		}
		return
	}
	if h.Exchange == message.ExchangeIKESAInit {
		s.dispatchInit(ctx, h, p)
		return
	}
	s.mu.Lock()
	target := s.bySPI[h.SPIr]
	s.mu.Unlock()
	if target != nil {
		target.Deliver(p)
	}
}

// dispatchInit starts a session, unless there are signs of a flood.
func (s *Server) dispatchInit(ctx context.Context, h message.Header, p sa.Packet) {
	if !h.IsInitiator() || h.IsResponse() || h.MessageID != 0 || h.SPIr != [8]byte{} {
		return
	}
	key, ip := initKey{h.SPIi, p.From}, p.From.Addr()
	result := s.sa.Metrics.Init

	s.mu.Lock()
	known := s.byInit[key]
	needCookie := s.halfOpen >= s.cfg.CookieThreshold || s.halfOpenIP[ip] >= s.cfg.CookieThresholdIP
	s.mu.Unlock()
	if known != nil {
		known.Deliver(p) // a retransmission: the session sends its answer again
		return
	}
	if needCookie {
		m, err := message.Decode(p.Data)
		if err != nil {
			result.Inc("dropped")
			return
		}
		var ni []byte
		for _, q := range m.Payloads {
			if n, ok := q.(*message.Nonce); ok {
				ni = n.Data
				break
			}
		}
		var n *message.Notify
		if len(m.Payloads) > 0 { // the cookie must be the first payload
			n, _ = m.Payloads[0].(*message.Notify)
		}
		if n == nil || n.NotifyType != message.NotifyCookie || !s.cookies.valid(n.Data, ni, ip, h.SPIi) {
			// Stateless: the answer is smaller than the request, so it can't amplify.
			s.answer(h, p, &message.Notify{NotifyType: message.NotifyCookie, Data: s.cookies.make(ni, ip, h.SPIi)})
			result.Inc("cookie")
			return
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	// The rate limit comes after the cookie: otherwise somebody could lock a HeNB out by
	// sending requests with its address as the source.
	if now := time.Now().Unix(); now != s.rateSecond {
		s.rateSecond = now
		clear(s.rate)
	}
	s.rate[ip]++
	if s.closed || s.byInit[key] != nil || s.rate[ip] > s.cfg.InitRate ||
		s.halfOpen >= s.cfg.MaxHalfOpen || len(s.recs) >= s.cfg.MaxSessions {
		result.Inc("dropped")
		return
	}
	n := sa.Start(ctx, &s.sessions, s.sa, s, p) // blocks on s.mu before it needs its record
	s.recs[n] = &record{init: key, halfOpen: true, spis: map[[8]byte]bool{}, children: map[childKey]bool{}}
	s.byInit[key] = n
	s.halfOpen++
	s.halfOpenIP[ip]++
}

// answer sends an unprotected notification that needs no state.
func (s *Server) answer(h message.Header, p sa.Packet, n *message.Notify) {
	b, err := (&message.Message{
		Header: message.Header{SPIi: h.SPIi, Version: 0x20, Exchange: h.Exchange, Flags: message.FlagResponse,
			MessageID: h.MessageID},
		Payloads: []message.Payload{n},
	}).Encode()
	if err == nil {
		s.Send(b, p.From, p.NATT)
	}
}

// HalfOpen returns the number of half-open SAs.
func (s *Server) HalfOpen() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.halfOpen
}

// ---------------------------------------------------------------------------------------------
// sa.Transport

func (s *Server) Send(b []byte, to netip.AddrPort, natt bool) {
	c := s.ike
	if natt {
		c = s.nat
		b = append(make([]byte, 4, 4+len(b)), b...) // the non-ESP marker
	}
	if _, err := c.WriteToUDPAddrPort(b, to); err != nil && !errors.Is(err, net.ErrClosed) {
		s.log.Debug("cannot send", "to", to, "err", err)
	}
}

func (s *Server) NewSPI(n *sa.Session) ([8]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.recs[n]
	if r == nil {
		return [8]byte{}, errors.New("server: unknown session")
	}
	for {
		var spi [8]byte
		rand.Read(spi[:])
		if spi != [8]byte{} && s.bySPI[spi] == nil {
			s.bySPI[spi], r.spis[spi] = n, true
			return spi, nil
		}
	}
}

func (s *Server) DropSPI(spi [8]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r := s.recs[s.bySPI[spi]]; r != nil {
		delete(r.spis, spi)
	}
	delete(s.bySPI, spi)
}

func (s *Server) AddChild(spi uint32, dir dataplane.Dir, n *sa.Session) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := childKey{spi, dir}
	r := s.recs[n]
	if r == nil || s.byChild[k] != nil {
		return false
	}
	s.byChild[k], r.children[k] = n, true
	return true
}

func (s *Server) DropChild(spi uint32, dir dataplane.Dir) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := childKey{spi, dir}
	if r := s.recs[s.byChild[k]]; r != nil {
		delete(r.children, k)
	}
	delete(s.byChild, k)
}

func (s *Server) Established(n *sa.Session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.endHalfOpen(s.recs[n])
}

// endHalfOpen must be called with s.mu held.
func (s *Server) endHalfOpen(r *record) {
	if r == nil || !r.halfOpen {
		return
	}
	r.halfOpen = false
	delete(s.byInit, r.init)
	s.halfOpen--
	ip := r.init.from.Addr()
	if s.halfOpenIP[ip]--; s.halfOpenIP[ip] == 0 {
		delete(s.halfOpenIP, ip)
	}
}

func (s *Server) Remove(n *sa.Session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.recs[n]
	if r == nil {
		return
	}
	s.endHalfOpen(r)
	for spi := range r.spis {
		delete(s.bySPI, spi)
	}
	for k := range r.children {
		delete(s.byChild, k)
	}
	delete(s.recs, n)
}
