// Package registry knows which HeNB is connected and which inner address it has. It is the
// source of the identity binding that the HeNB GW needs (TS 33.320 §4.4.9).
package registry

import (
	"context"
	"crypto/x509"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// Info describes a session, without any keys.
type Info struct {
	Identity    string         `json:"identity"`
	InnerIP     netip.Addr     `json:"inner_ip"`
	Outer       netip.AddrPort `json:"outer"`
	NAT         bool           `json:"nat"`
	X2          bool           `json:"x2"` // may exchange X2 traffic with other HeNBs
	SPIi        string         `json:"ike_spi_i"`
	SPIr        string         `json:"ike_spi_r"`
	ChildIn     string         `json:"child_spi_in"`
	ChildOut    string         `json:"child_spi_out"`
	CertSerial  string         `json:"cert_serial"`
	CertIssuer  string         `json:"cert_issuer"`
	Established time.Time      `json:"established"`
	LastRekey   time.Time      `json:"last_rekey,omitzero"`
	LastDPD     time.Time      `json:"last_dpd,omitzero"`
}

// Session is what the registry needs from a running session.
type Session interface {
	// Terminate asks the session to delete itself. It returns at once.
	Terminate(reason string)
	// Done is closed when the session has removed all its state.
	Done() <-chan struct{}
	// Chain is the verified certificate chain, leaf first.
	Chain() []*x509.Certificate
}

type entry struct {
	info    Info
	session Session
	ready   bool // false between Claim and the first Update
}

// Registry is safe for concurrent use.
type Registry struct {
	mu      sync.RWMutex
	byID    map[string]*entry
	byInner map[netip.Addr]string
}

func New() *Registry {
	return &Registry{byID: map[string]*entry{}, byInner: map[netip.Addr]string{}}
}

// Claim makes s the only session of identity. If there is an older one, Claim terminates it
// and waits until its state is gone (TS 33.320 Annex A.1 step 9). Call it only after the
// identity has been authenticated.
func (r *Registry) Claim(ctx context.Context, identity string, s Session) (replaced bool, err error) {
	for {
		r.mu.Lock()
		old := r.byID[identity]
		if old == nil {
			r.byID[identity] = &entry{info: Info{Identity: identity}, session: s}
			r.mu.Unlock()
			return replaced, nil
		}
		r.mu.Unlock()
		if old.session == s {
			return replaced, nil
		}
		replaced = true
		old.session.Terminate("replaced")
		select {
		case <-old.session.Done():
			r.Remove(identity, old.session)
		case <-ctx.Done():
			return replaced, ctx.Err()
		}
	}
}

// Update stores the current state of the session that holds the identity.
func (r *Registry) Update(info Info, s Session) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.byID[info.Identity]
	if e == nil || e.session != s {
		return
	}
	if e.info.InnerIP.IsValid() && e.info.InnerIP != info.InnerIP {
		delete(r.byInner, e.info.InnerIP)
	}
	e.info, e.ready = info, true
	r.byInner[info.InnerIP] = info.Identity
}

// Remove forgets identity if s still holds it.
func (r *Registry) Remove(identity string, s Session) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e := r.byID[identity]; e != nil && e.session == s {
		delete(r.byID, identity)
		if r.byInner[e.info.InnerIP] == identity {
			delete(r.byInner, e.info.InnerIP)
		}
	}
}

// Get returns the session of identity.
func (r *Registry) Get(identity string) (Info, Session, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if e := r.byID[strings.ToLower(identity)]; e != nil && e.ready {
		return e.info, e.session, true
	}
	return Info{}, nil, false
}

// Kick terminates the session of identity, also one that is still logging in and that Get
// doesn't return yet. It says whether there was one.
func (r *Registry) Kick(identity, reason string) bool {
	r.mu.RLock()
	e := r.byID[strings.ToLower(identity)]
	r.mu.RUnlock()
	if e == nil {
		return false
	}
	e.session.Terminate(reason)
	return true
}

// ByInner returns the session that holds an inner address.
func (r *Registry) ByInner(a netip.Addr) (Info, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if e := r.byID[r.byInner[a]]; e != nil && e.ready {
		return e.info, true
	}
	return Info{}, false
}

// List returns all sessions, ordered by identity.
func (r *Registry) List() []Info {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Info, 0, len(r.byID))
	for _, e := range r.byID {
		if e.ready {
			out = append(out, e.info)
		}
	}
	slices.SortFunc(out, func(a, b Info) int { return strings.Compare(a.Identity, b.Identity) })
	return out
}
