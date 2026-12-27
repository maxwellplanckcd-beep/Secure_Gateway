//go:build linux && (amd64 || arm64)

// Package xfrm is the data plane that uses the Linux kernel's own IPsec (ARCHITECTURE.md §8).
//
// For every HeNB the kernel gets one inbound and one outbound state (two of each while a
// rekey is in progress) and, per core prefix, an out, an in and a fwd policy. All of them
// share a reqid derived from the inner address, so a packet decrypted with one HeNB's keys
// can never pass another HeNB's policy.
//
// HeNBs with X2 get the same policies for the pool, limited to the ports of X2. A packet from
// one HeNB to another needs the fwd policy of the first and the out policy of the second, so
// both must have X2, and the number of policies grows with the HeNBs and not with the pairs.
//
// The out policy names the SPI of the outbound state to use. Changing that SPI is how a rekey
// moves traffic from the old state to the new one in a single step.
//
// Below these sit block policies that never go away. They drop, instead of leaking in the
// clear, traffic to an inner address without a tunnel, and plaintext from outside that claims
// an inner source or aims at the core.
package xfrm

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/dataplane"
)

// Lower numbers win.
const (
	priorityTunnel = 1000
	priorityBlock  = 10000
)

// seqMargin is added to the outbound sequence number when a state is re-created, to cover
// packets sent between reading the old number and removing the old state.
const seqMargin = 4096

type key struct {
	spi uint32
	dir dataplane.Dir
}

// state is what we remember about an installed SA.
type state struct {
	sa    dataplane.SA // with its own copy of the keys, needed to re-create it
	fresh bool         // In: no packet seen yet
}

// Backend implements dataplane.Dataplane.
type Backend struct {
	core, pool []netip.Prefix
	sharedHost bool
	nl         *conn
	ev         *events
	out        chan dataplane.Event
	stop       chan struct{}
	wg         sync.WaitGroup

	mu     sync.Mutex
	states map[key]*state
	routes map[netip.Addr]route
}

type route struct {
	spi uint32 // of the outbound SA
	x2  bool   // there are policies for X2
}

// New opens the kernel interface, removes all existing states and policies in this network
// namespace, and installs the block policies: nothing from or to pool without a tunnel, and
// nothing forwarded to core that doesn't come out of a tunnel. With sharedHost, others may
// forward packets to core through this machine, as long as they don't use an address of pool.
func New(core []netip.Prefix, pool netip.Prefix, sharedHost bool) (*Backend, error) {
	nl, err := dial()
	if err != nil {
		return nil, err
	}
	ev, err := subscribe()
	if err != nil {
		nl.close()
		return nil, err
	}
	b := &Backend{
		core: core, pool: []netip.Prefix{pool}, sharedHost: sharedHost, nl: nl, ev: ev,
		out: make(chan dataplane.Event, 1024), stop: make(chan struct{}),
		states: map[key]*state{}, routes: map[netip.Addr]route{},
	}
	if err := b.Flush(context.Background()); err != nil {
		ev.close()
		nl.close()
		return nil, err
	}
	b.wg.Go(func() { ev.run(b.handleEvent) })
	b.wg.Go(b.pollFirstUse)
	return b, nil
}

// Close stops the event handling. The kernel keeps its policies, so nothing leaks in the
// clear while segwd is down; call Flush first to remove the tunnels.
func (b *Backend) Close() error {
	close(b.stop)
	b.ev.close()
	b.wg.Wait()
	return b.nl.close()
}

func (b *Backend) Ready() bool                    { return true }
func (b *Backend) Events() <-chan dataplane.Event { return b.out }

// Reqid ties the states and policies of one HeNB together.
func Reqid(inner netip.Addr) uint32 {
	a := inner.As4()
	return binary.BigEndian.Uint32(a[:])
}

// ends returns the outer source and destination of an SA.
func ends(sa dataplane.SA) (src, dst netip.AddrPort) {
	if sa.Dir == dataplane.In {
		return sa.Remote, sa.Local
	}
	return sa.Local, sa.Remote
}

func (b *Backend) installState(msg uint16, sa dataplane.SA, replay *replay) error {
	src, dst := ends(sa)
	info := usersaInfo{
		ID:     id{Daddr: toAddress(dst.Addr()), SPI: be32(sa.SPI), Proto: protoESP},
		Saddr:  toAddress(src.Addr()),
		Reqid:  Reqid(sa.Inner),
		Family: familyIPv4,
		Mode:   modeTunnel,
		Lft: lifetimeCfg{
			SoftBytes: infinity, HardBytes: infinity, SoftPackets: infinity, HardPackets: infinity,
			HardAddSecs: uint64(sa.HardTime / time.Second),
		},
	}
	if sa.HardBytes != 0 {
		info.Lft.HardBytes = sa.HardBytes
	}
	if sa.HardPackets != 0 {
		info.Lft.HardPackets = sa.HardPackets
	}

	attrs, err := algorithms(sa)
	if err != nil {
		return err
	}
	if sa.Encap {
		attrs = append(attrs, attr{attrEncap, encode(encapTmpl{
			Type: udpEncapInUDP, Sport: be16(src.Port()), Dport: be16(dst.Port()),
		})})
	}
	if replay == nil {
		replay = newReplay(sa)
	}
	attrs = append(attrs, replay.attr())
	_, err = b.nl.do(msg, encode(info), attrs...)
	for _, a := range attrs {
		clear(a.data)
	}
	switch {
	case errors.Is(err, unix.EEXIST):
		return dataplane.ErrExists
	case errors.Is(err, unix.ENOMEM), errors.Is(err, unix.ENOBUFS):
		return dataplane.ErrNoSpace
	case err != nil:
		return fmt.Errorf("xfrm: installing SA %08x (%v): %w", sa.SPI, sa.Dir, err)
	}
	return nil
}

func algorithms(sa dataplane.SA) ([]attr, error) {
	n := sa.KeyBits / 8
	want := n + 4
	if sa.Alg == dataplane.AESCBCSHA256 {
		want = n + 32
	}
	if len(sa.Keymat) != want {
		return nil, fmt.Errorf("xfrm: %d bytes of key material, want %d", len(sa.Keymat), want)
	}
	if sa.Alg == dataplane.AESGCM16 {
		a := algoAEAD{KeyBits: uint32(8 * want), ICVBits: 128}
		copy(a.Name[:], "rfc4106(gcm(aes))")
		return []attr{{attrAlgAEAD, append(encode(a), sa.Keymat...)}}, nil
	}
	enc := algo{KeyBits: uint32(sa.KeyBits)}
	copy(enc.Name[:], "cbc(aes)")
	auth := algoAuth{KeyBits: 256, TruncBits: 128}
	copy(auth.Name[:], "hmac(sha256)")
	return []attr{
		{attrAlgCrypt, append(encode(enc), sa.Keymat[:n]...)},
		{attrAlgAuthTrunc, append(encode(auth), sa.Keymat[n:]...)},
	}, nil
}

// replay is the sequence-number state of an SA. Inbound SAs use the "ESN" attribute even
// without extended sequence numbers: only that one allows windows above 32 packets.
type replay struct {
	dir    dataplane.Dir
	legacy replayState
	esn    replayStateESN
	bitmap []uint32
}

func newReplay(sa dataplane.SA) *replay {
	if sa.Dir == dataplane.Out {
		return &replay{dir: sa.Dir}
	}
	words := (max(sa.ReplayWindow, 32) + 31) / 32
	return &replay{dir: sa.Dir, esn: replayStateESN{BmpLen: words, ReplayWindow: words * 32}, bitmap: make([]uint32, words)}
}

func (r *replay) attr() attr {
	if r.dir == dataplane.Out {
		return attr{attrReplayVal, encode(r.legacy)}
	}
	return attr{attrReplayESN, append(encode(r.esn), encode(r.bitmap)...)}
}

// get reads a state back from the kernel.
func (b *Backend) get(sa dataplane.SA) (usersaInfo, *replay, time.Time, error) {
	_, dst := ends(sa)
	var info usersaInfo
	body, err := b.nl.do(msgGetSA, encode(usersaID{Daddr: toAddress(dst.Addr()), SPI: be32(sa.SPI), Family: familyIPv4, Proto: protoESP}))
	if errors.Is(err, unix.ESRCH) {
		return info, nil, time.Time{}, dataplane.ErrNotFound
	}
	if err != nil {
		return info, nil, time.Time{}, fmt.Errorf("xfrm: reading SA %08x: %w", sa.SPI, err)
	}
	defer clear(body) // the kernel returns the keys too
	if !decode(body, &info) {
		return info, nil, time.Time{}, fmt.Errorf("xfrm: short reply for SA %08x", sa.SPI)
	}
	attrs := body[binary.Size(info):]
	r := newReplay(sa)
	if sa.Dir == dataplane.Out {
		decode(findAttr(attrs, attrReplayVal), &r.legacy)
	} else if v := findAttr(attrs, attrReplayESN); decode(v, &r.esn) {
		r.bitmap = make([]uint32, min(r.esn.BmpLen, 128))
		decode(v[binary.Size(r.esn):], r.bitmap)
	}
	var used time.Time
	if v := findAttr(attrs, attrLastUsed); len(v) == 8 {
		if secs := binary.NativeEndian.Uint64(v); secs != 0 {
			used = time.Unix(int64(secs), 0)
		}
	}
	return info, r, used, nil
}

func (b *Backend) removeState(sa dataplane.SA) error {
	_, dst := ends(sa)
	_, err := b.nl.do(msgDelSA, encode(usersaID{Daddr: toAddress(dst.Addr()), SPI: be32(sa.SPI), Family: familyIPv4, Proto: protoESP}))
	if err != nil && !errors.Is(err, unix.ESRCH) { // ESRCH: already expired in the kernel
		return fmt.Errorf("xfrm: deleting SA %08x: %w", sa.SPI, err)
	}
	return nil
}

func (b *Backend) AddSA(_ context.Context, sa dataplane.SA) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	k := key{sa.SPI, sa.Dir}
	if b.states[k] != nil {
		return dataplane.ErrExists
	}
	sa.Keymat = bytes.Clone(sa.Keymat)
	if err := b.installState(msgNewSA, sa, nil); err != nil {
		return err
	}
	b.states[k] = &state{sa: sa, fresh: sa.Dir == dataplane.In}
	return nil
}

func (b *Backend) UpdateSA(_ context.Context, spi uint32, dir dataplane.Dir, remote netip.AddrPort) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	st := b.states[key{spi, dir}]
	if st == nil {
		return dataplane.ErrNotFound
	}
	moved := st.sa
	moved.Remote = remote
	if remote.Addr() == st.sa.Remote.Addr() {
		// Only the port changed: the kernel can update the UDP ports in place.
		if st.sa.Encap && remote != st.sa.Remote {
			if err := b.installState(msgUpdSA, moved, nil); err != nil {
				return err
			}
		}
		st.sa = moved
		return nil
	}

	// The address is part of the state's identity, so the state has to be re-created. Its
	// sequence numbers must carry on: the peer drops numbers it has already seen.
	info, r, _, err := b.get(st.sa)
	if err != nil {
		return err
	}
	if dir == dataplane.Out {
		r.legacy.Oseq += seqMargin
	}
	if moved.HardPackets != 0 {
		moved.HardPackets = max(moved.HardPackets-min(info.Curlft.Packets, moved.HardPackets), 1)
	}
	if err := b.removeState(st.sa); err != nil {
		return err
	}
	if err := b.installState(msgNewSA, moved, r); err != nil {
		delete(b.states, key{spi, dir})
		return err
	}
	st.sa = moved
	if r, ok := b.routes[moved.Inner]; ok {
		if out := b.states[key{r.spi, dataplane.Out}]; out != nil {
			return b.setPolicies(out.sa)
		}
	}
	return nil
}

func (b *Backend) DelSA(_ context.Context, spi uint32, dir dataplane.Dir) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	st := b.states[key{spi, dir}]
	if st == nil {
		return dataplane.ErrNotFound
	}
	if err := b.removeState(st.sa); err != nil {
		return err
	}
	clear(st.sa.Keymat)
	delete(b.states, key{spi, dir})
	return nil
}

func host(a netip.Addr) netip.Prefix { return netip.PrefixFrom(a, a.BitLen()) }

func sel(src, dst netip.Prefix) selector {
	return selector{
		Saddr: toAddress(src.Addr()), PrefixlenS: uint8(src.Bits()),
		Daddr: toAddress(dst.Addr()), PrefixlenD: uint8(dst.Bits()), Family: familyIPv4,
	}
}

func (b *Backend) policy(dir uint8, s selector, action uint8, priority uint32, tmpl *userTmpl) error {
	info := userpolicyInfo{Sel: s, Priority: priority, Dir: dir, Action: action, Lft: lifetimeCfg{
		SoftBytes: infinity, HardBytes: infinity, SoftPackets: infinity, HardPackets: infinity,
	}}
	var attrs []attr
	if tmpl != nil {
		attrs = append(attrs, attr{attrTmpl, encode(*tmpl)})
	}
	// UPDPOLICY creates the policy or replaces it in one step.
	if _, err := b.nl.do(msgUpdPolicy, encode(info), attrs...); err != nil {
		return fmt.Errorf("xfrm: installing policy: %w", err)
	}
	return nil
}

// flow is what may go through a tunnel, as the selectors of its packets in both directions.
type flow struct{ toHeNB, fromHeNB selector }

func (b *Backend) flows(inner netip.Addr, x2 bool) []flow {
	var out []flow
	for _, c := range b.core {
		out = append(out, flow{sel(c, host(inner)), sel(host(inner), c)})
	}
	if !x2 {
		return out
	}
	any16 := [2]byte{0xff, 0xff} // the port must match exactly
	for _, p := range b.pool {
		for _, s := range dataplane.X2Services {
			port := [2]byte(binary.BigEndian.AppendUint16(nil, s.Port))
			f := flow{sel(p, host(inner)), sel(host(inner), p)}
			f.toHeNB.Proto, f.fromHeNB.Proto = s.Proto, s.Proto
			serves, asks := f, f // the HeNB is the server, or the client
			serves.toHeNB.Dport, serves.toHeNB.DportMask = port, any16
			serves.fromHeNB.Sport, serves.fromHeNB.SportMask = port, any16
			asks.toHeNB.Sport, asks.toHeNB.SportMask = port, any16
			asks.fromHeNB.Dport, asks.fromHeNB.DportMask = port, any16
			out = append(out, serves, asks)
		}
	}
	return out
}

// setPolicies points the policies of an inner address at the outbound SA out.
func (b *Backend) setPolicies(out dataplane.SA) error {
	tmpl := func(src, dst netip.Addr, spi uint32) *userTmpl {
		return &userTmpl{
			ID:     id{Daddr: toAddress(dst), SPI: be32(spi), Proto: protoESP},
			Family: familyIPv4, Saddr: toAddress(src), Reqid: Reqid(out.Inner), Mode: modeTunnel,
			Aalgos: allAlgorithms, Ealgos: allAlgorithms, Calgos: allAlgorithms,
		}
	}
	local, remote := out.Local.Addr(), out.Remote.Addr()
	for _, f := range b.flows(out.Inner, out.X2) {
		// in and fwd leave the SPI open: during a rekey both inbound SAs are valid.
		if err := errors.Join(
			b.policy(policyIn, f.fromHeNB, actionAllow, priorityTunnel, tmpl(remote, local, 0)),
			b.policy(policyFwd, f.fromHeNB, actionAllow, priorityTunnel, tmpl(remote, local, 0)),
			b.policy(policyOut, f.toHeNB, actionAllow, priorityTunnel, tmpl(local, remote, out.SPI)),
		); err != nil {
			return err
		}
	}
	return nil
}

func (b *Backend) SetRoute(_ context.Context, inner netip.Addr, outSPI uint32) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	st := b.states[key{outSPI, dataplane.Out}]
	if st == nil || st.sa.Inner != inner {
		return dataplane.ErrNotFound
	}
	if err := b.setPolicies(st.sa); err != nil {
		if _, had := b.routes[inner]; !had {
			b.dropPolicies(inner, st.sa.X2)
		}
		return err
	}
	b.routes[inner] = route{outSPI, st.sa.X2}
	return nil
}

func (b *Backend) dropPolicies(inner netip.Addr, x2 bool) error {
	var errs []error
	for _, f := range b.flows(inner, x2) {
		for _, p := range []userpolicyID{
			{Sel: f.toHeNB, Dir: policyOut},
			{Sel: f.fromHeNB, Dir: policyFwd},
			{Sel: f.fromHeNB, Dir: policyIn},
		} {
			if _, err := b.nl.do(msgDelPolicy, encode(p)); err != nil && !errors.Is(err, unix.ENOENT) {
				errs = append(errs, fmt.Errorf("xfrm: deleting policy: %w", err))
			}
		}
	}
	return errors.Join(errs...)
}

func (b *Backend) DelRoute(_ context.Context, inner netip.Addr) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	r, ok := b.routes[inner]
	if !ok {
		return dataplane.ErrNotFound
	}
	if err := b.dropPolicies(inner, r.x2); err != nil {
		return err
	}
	delete(b.routes, inner)
	return nil
}

func (b *Backend) QuerySA(_ context.Context, spi uint32, dir dataplane.Dir) (dataplane.Stats, error) {
	b.mu.Lock()
	st := b.states[key{spi, dir}]
	b.mu.Unlock()
	if st == nil {
		return dataplane.Stats{}, dataplane.ErrNotFound
	}
	info, _, used, err := b.get(st.sa)
	if err != nil {
		return dataplane.Stats{}, err
	}
	return dataplane.Stats{
		Bytes: info.Curlft.Bytes, Packets: info.Curlft.Packets, LastUsed: used,
		ReplayDrops: uint64(info.Stats.Replay), IntegrityErrors: uint64(info.Stats.IntegrityFailed),
	}, nil
}

// Flush removes every state and policy of this network namespace, not only our own: a SeGW
// is a dedicated machine. The block policies go in first, so there is never a moment without.
func (b *Backend) Flush(context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, err := b.nl.do(msgFlushPolicy, nil); err != nil && !errors.Is(err, unix.ESRCH) {
		return fmt.Errorf("xfrm: flushing policies: %w", err)
	}
	if err := b.blockPolicies(); err != nil {
		return err
	}
	if _, err := b.nl.do(msgFlushSA, encode(usersaFlush{})); err != nil && !errors.Is(err, unix.ESRCH) {
		return fmt.Errorf("xfrm: flushing SAs: %w", err)
	}
	for _, st := range b.states {
		clear(st.sa.Keymat)
	}
	clear(b.states)
	clear(b.routes)
	return nil
}

func (b *Backend) blockPolicies() error {
	any4 := netip.MustParsePrefix("0.0.0.0/0")
	var errs []error
	block := func(dir uint8, src, dst netip.Prefix) {
		errs = append(errs, b.policy(dir, sel(src, dst), actionBlock, priorityBlock, nil))
	}
	for _, p := range b.pool {
		block(policyOut, any4, p)
		block(policyIn, p, any4)
		block(policyFwd, p, any4)
	}
	if !b.sharedHost {
		for _, c := range b.core {
			block(policyFwd, any4, c)
		}
	}
	return errors.Join(errs...)
}

func (b *Backend) emit(e dataplane.Event) {
	select {
	case b.out <- e:
	case <-b.stop:
	}
}

func (b *Backend) handleEvent(typ uint16, data []byte) {
	switch typ {
	case msgExpire:
		var e userExpire
		if !decode(data, &e) || e.Hard == 0 {
			return
		}
		spi := binary.BigEndian.Uint32(e.State.ID.SPI[:])
		for _, dir := range []dataplane.Dir{dataplane.In, dataplane.Out} {
			b.mu.Lock()
			st := b.states[key{spi, dir}]
			b.mu.Unlock()
			if st != nil {
				if _, dst := ends(st.sa); dst.Addr() == e.State.ID.Daddr.v4() {
					b.emit(dataplane.Event{Type: dataplane.Expire, SPI: spi, Dir: dir})
				}
			}
		}
	case msgMapping:
		var m userMapping
		if !decode(data, &m) {
			return
		}
		b.emit(dataplane.Event{
			Type: dataplane.Mapping, Dir: dataplane.In, SPI: binary.BigEndian.Uint32(m.ID.SPI[:]),
			Remote: netip.AddrPortFrom(m.NewSaddr.v4(), binary.BigEndian.Uint16(m.NewSport[:])),
		})
	}
}

// pollFirstUse makes up for an event the kernel doesn't have: it watches the counters of
// inbound SAs that haven't seen a packet yet.
func (b *Backend) pollFirstUse() {
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-b.stop:
			return
		case <-tick.C:
		}
		b.mu.Lock()
		var used []uint32
		for k, st := range b.states {
			if !st.fresh {
				continue
			}
			if info, _, _, err := b.get(st.sa); err == nil && info.Curlft.Packets > 0 {
				st.fresh = false
				used = append(used, k.spi)
			}
		}
		b.mu.Unlock()
		for _, spi := range used {
			b.emit(dataplane.Event{Type: dataplane.FirstUse, SPI: spi, Dir: dataplane.In})
		}
	}
}

// SocketControl prepares an IKE socket before it is bound. IKE itself must bypass the IPsec
// policies, and on the NAT-T port the kernel must pick out the ESP packets.
func SocketControl(natt bool) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var opErr error
		err := c.Control(func(fd uintptr) {
			for _, dir := range []uint8{policyIn, policyOut} {
				p := userpolicyInfo{Sel: selector{Family: familyIPv4}, Dir: dir, Action: actionAllow, Lft: lifetimeCfg{
					SoftBytes: infinity, HardBytes: infinity, SoftPackets: infinity, HardPackets: infinity,
				}}
				if opErr = unix.SetsockoptString(int(fd), unix.IPPROTO_IP, ipXfrmPolicy, string(encode(p))); opErr != nil {
					opErr = fmt.Errorf("IP_XFRM_POLICY: %w", opErr)
					return
				}
			}
			if natt {
				if opErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_UDP, udpEncap, udpEncapInUDP); opErr != nil {
					opErr = fmt.Errorf("UDP_ENCAP: %w", opErr)
				}
			}
		})
		return errors.Join(err, opErr)
	}
}

var _ dataplane.Dataplane = (*Backend)(nil)
