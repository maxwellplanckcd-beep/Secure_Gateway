// Package fake is an in-memory data plane for tests. It encrypts nothing; it records what it
// was asked to do and lets a test raise events.
package fake

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sync"

	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/dataplane"
)

type key struct {
	spi uint32
	dir dataplane.Dir
}

// Fake implements dataplane.Dataplane.
type Fake struct {
	mu     sync.Mutex
	sas    map[key]dataplane.SA
	stats  map[key]dataplane.Stats
	routes map[netip.Addr]uint32
	calls  []string
	fail   map[string]error
	events chan dataplane.Event
	// MaxSAs limits the table; 0 means no limit.
	MaxSAs int
}

// New returns an empty data plane.
func New() *Fake {
	return &Fake{
		sas: map[key]dataplane.SA{}, stats: map[key]dataplane.Stats{},
		routes: map[netip.Addr]uint32{}, fail: map[string]error{},
		events: make(chan dataplane.Event, 64),
	}
}

func (f *Fake) call(format string, args ...any) error {
	s := fmt.Sprintf(format, args...)
	f.calls = append(f.calls, s)
	for prefix, err := range f.fail {
		if len(s) >= len(prefix) && s[:len(prefix)] == prefix {
			return err
		}
	}
	return nil
}

func (f *Fake) AddSA(_ context.Context, sa dataplane.SA) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("AddSA(%v)", sa.Dir); err != nil {
		return err
	}
	k := key{sa.SPI, sa.Dir}
	if _, ok := f.sas[k]; ok {
		return dataplane.ErrExists
	}
	if f.MaxSAs > 0 && len(f.sas) >= f.MaxSAs {
		return dataplane.ErrNoSpace
	}
	sa.Keymat = bytes.Clone(sa.Keymat)
	f.sas[k] = sa
	return nil
}

func (f *Fake) UpdateSA(_ context.Context, spi uint32, dir dataplane.Dir, remote netip.AddrPort) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("UpdateSA(%v)", dir); err != nil {
		return err
	}
	sa, ok := f.sas[key{spi, dir}]
	if !ok {
		return dataplane.ErrNotFound
	}
	sa.Remote = remote
	f.sas[key{spi, dir}] = sa
	return nil
}

func (f *Fake) DelSA(_ context.Context, spi uint32, dir dataplane.Dir) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("DelSA(%v)", dir); err != nil {
		return err
	}
	if _, ok := f.sas[key{spi, dir}]; !ok {
		return dataplane.ErrNotFound
	}
	delete(f.sas, key{spi, dir})
	delete(f.stats, key{spi, dir})
	return nil
}

func (f *Fake) SetRoute(_ context.Context, inner netip.Addr, outSPI uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("SetRoute"); err != nil {
		return err
	}
	if sa, ok := f.sas[key{outSPI, dataplane.Out}]; !ok || sa.Inner != inner {
		return dataplane.ErrNotFound
	}
	f.routes[inner] = outSPI
	return nil
}

func (f *Fake) DelRoute(_ context.Context, inner netip.Addr) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call("DelRoute"); err != nil {
		return err
	}
	if _, ok := f.routes[inner]; !ok {
		return dataplane.ErrNotFound
	}
	delete(f.routes, inner)
	return nil
}

func (f *Fake) QuerySA(_ context.Context, spi uint32, dir dataplane.Dir) (dataplane.Stats, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.sas[key{spi, dir}]; !ok {
		return dataplane.Stats{}, dataplane.ErrNotFound
	}
	return f.stats[key{spi, dir}], nil
}

func (f *Fake) Flush(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	clear(f.sas)
	clear(f.stats)
	clear(f.routes)
	return f.call("Flush")
}

func (f *Fake) Events() <-chan dataplane.Event { return f.events }
func (f *Fake) Ready() bool                    { return true }
func (f *Fake) Close() error                   { return nil }

// Emit raises an event, as if the data plane had seen something.
func (f *Fake) Emit(e dataplane.Event) { f.events <- e }

// SetStats sets the counters QuerySA returns.
func (f *Fake) SetStats(spi uint32, dir dataplane.Dir, s dataplane.Stats) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stats[key{spi, dir}] = s
}

// FailOn makes every call whose name starts with prefix return err; nil removes the fault.
func (f *Fake) FailOn(prefix string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err == nil {
		delete(f.fail, prefix)
		return
	}
	f.fail[prefix] = err
}

// Calls returns the calls so far, in order, and forgets them.
func (f *Fake) Calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.calls
	f.calls = nil
	return c
}

// SAs returns the installed SAs of one direction, ordered by SPI.
func (f *Fake) SAs(dir dataplane.Dir) []dataplane.SA {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []dataplane.SA
	for k, sa := range f.sas {
		if k.dir == dir {
			out = append(out, sa)
		}
	}
	slices.SortFunc(out, func(a, b dataplane.SA) int { return int(int64(a.SPI) - int64(b.SPI)) })
	return out
}

// Route returns the outbound SPI for an inner address.
func (f *Fake) Route(inner netip.Addr) (uint32, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	spi, ok := f.routes[inner]
	return spi, ok
}

var _ dataplane.Dataplane = (*Fake)(nil)
