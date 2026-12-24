// Package pool hands out the inner IPv4 addresses of the HeNBs (ARCHITECTURE.md §6.8).
//
// An identity has a static address, or gets a free one from the prefix. After its session
// ends the address is held for a while, so a HeNB that comes back quickly keeps it.
package pool

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"
)

// ErrExhausted means there is no free address (INTERNAL_ADDRESS_FAILURE).
var ErrExhausted = errors.New("pool: no free inner address")

type lease struct {
	id     string
	addr   netip.Addr
	active bool
	until  time.Time // end of the hold time once inactive
}

// Pool is safe for concurrent use.
type Pool struct {
	prefix      netip.Prefix
	first, last netip.Addr
	static      map[string]netip.Addr
	reserved    map[netip.Addr]bool // static addresses
	hold        time.Duration
	now         func() time.Time

	mu     sync.Mutex
	byID   map[string]*lease
	byAddr map[netip.Addr]*lease
	next   netip.Addr
}

// New creates a pool. The network and broadcast addresses of prefix are never handed out.
func New(prefix netip.Prefix, static map[string]netip.Addr, hold time.Duration) (*Pool, error) {
	prefix = prefix.Masked()
	if !prefix.Addr().Is4() || prefix.Bits() > 30 {
		return nil, fmt.Errorf("pool: %v is not an IPv4 prefix of at most /30", prefix)
	}
	p := &Pool{
		prefix: prefix, static: static, reserved: map[netip.Addr]bool{}, hold: hold, now: time.Now,
		byID: map[string]*lease{}, byAddr: map[netip.Addr]*lease{},
		first: prefix.Addr().Next(), last: broadcast(prefix).Prev(),
	}
	p.next = p.first
	for id, a := range static {
		if !p.usable(a) {
			return nil, fmt.Errorf("pool: static address %v of %s is not a host address in %v", a, id, prefix)
		}
		if p.reserved[a] {
			return nil, fmt.Errorf("pool: static address %v is used twice", a)
		}
		p.reserved[a] = true
	}
	return p, nil
}

func broadcast(p netip.Prefix) netip.Addr {
	b := p.Addr().As4()
	for i := p.Bits(); i < 32; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	return netip.AddrFrom4(b)
}

func (p *Pool) usable(a netip.Addr) bool {
	return a.Is4() && a.Compare(p.first) >= 0 && a.Compare(p.last) <= 0
}

// Allocate returns the address for id and marks it as in use. An id that already has an
// address, active or held, gets the same one again.
func (p *Pool) Allocate(id string) (netip.Addr, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if l := p.byID[id]; l != nil {
		l.active = true
		return l.addr, nil
	}
	a, ok := p.static[id]
	if !ok {
		if a, ok = p.free(); !ok {
			return netip.Addr{}, ErrExhausted
		}
	}
	if old := p.byAddr[a]; old != nil {
		delete(p.byID, old.id) // its hold time is over
	}
	l := &lease{id: id, addr: a, active: true}
	p.byID[id], p.byAddr[a] = l, l
	return a, nil
}

// free finds an address without a lease. If all are taken it gives up the one whose hold
// ends first: a new HeNB with an address beats an old one that may never return.
func (p *Pool) free() (netip.Addr, bool) {
	now := p.now()
	var oldest *lease
	a := p.next
	for {
		if !p.reserved[a] {
			l := p.byAddr[a]
			if l == nil || (!l.active && now.After(l.until)) {
				p.next = p.after(a)
				return a, true
			}
			if !l.active && (oldest == nil || l.until.Before(oldest.until)) {
				oldest = l
			}
		}
		if a = p.after(a); a == p.next {
			break
		}
	}
	if oldest == nil {
		return netip.Addr{}, false
	}
	return oldest.addr, true
}

func (p *Pool) after(a netip.Addr) netip.Addr {
	if a == p.last {
		return p.first
	}
	return a.Next()
}

// Release starts the hold time of id's address.
func (p *Pool) Release(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if l := p.byID[id]; l != nil && l.active {
		l.active, l.until = false, p.now().Add(p.hold)
	}
}

// Used returns the number of addresses in use, without held ones.
func (p *Pool) Used() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, l := range p.byID {
		if l.active {
			n++
		}
	}
	return n
}

// Size returns the number of addresses the pool can hand out.
func (p *Pool) Size() int { return 1<<(32-p.prefix.Bits()) - 2 }
