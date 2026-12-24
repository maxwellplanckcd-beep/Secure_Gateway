package pool

import (
	"errors"
	"net/netip"
	"testing"
	"time"
)

func TestPool(t *testing.T) {
	now := time.Unix(1000, 0)
	p, err := New(netip.MustParsePrefix("10.0.0.0/29"), map[string]netip.Addr{"fixed": netip.MustParseAddr("10.0.0.3")}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	p.now = func() time.Time { return now }
	alloc := func(id, want string) {
		t.Helper()
		a, err := p.Allocate(id)
		if err != nil || a.String() != want {
			t.Errorf("Allocate(%s) = %v, %v; want %s", id, a, err, want)
		}
	}
	alloc("a", "10.0.0.1")
	alloc("b", "10.0.0.2")
	alloc("c", "10.0.0.4") // .3 is reserved
	alloc("fixed", "10.0.0.3")
	alloc("a", "10.0.0.1")
	p.Release("a")
	alloc("d", "10.0.0.5")
	alloc("a", "10.0.0.1") // held for a
	alloc("e", "10.0.0.6")
	if _, err := p.Allocate("f"); !errors.Is(err, ErrExhausted) {
		t.Errorf("full pool: %v", err)
	}
	if p.Used() != 6 || p.Size() != 6 {
		t.Errorf("used %d of %d", p.Used(), p.Size())
	}
	p.Release("b")
	now = now.Add(time.Second)
	p.Release("c")
	alloc("f", "10.0.0.2") // all others active or held; b's hold ends first
	now = now.Add(2 * time.Minute)
	alloc("g", "10.0.0.4") // c's hold is over
	if _, err := p.Allocate("c"); !errors.Is(err, ErrExhausted) {
		t.Errorf("c lost its address and the pool is full: %v", err)
	}
	p.Release("nobody")
}

func TestNewErrors(t *testing.T) {
	good := netip.MustParsePrefix("10.0.0.0/24")
	for name, f := range map[string]func() (*Pool, error){
		"IPv6":      func() (*Pool, error) { return New(netip.MustParsePrefix("fd00::/64"), nil, 0) },
		"too small": func() (*Pool, error) { return New(netip.MustParsePrefix("10.0.0.0/31"), nil, 0) },
		"static outside": func() (*Pool, error) {
			return New(good, map[string]netip.Addr{"x": netip.MustParseAddr("10.0.1.1")}, 0)
		},
		"static on .255": func() (*Pool, error) {
			return New(good, map[string]netip.Addr{"x": netip.MustParseAddr("10.0.0.255")}, 0)
		},
		"static repeated": func() (*Pool, error) {
			a := netip.MustParseAddr("10.0.0.9")
			return New(good, map[string]netip.Addr{"x": a, "y": a}, 0)
		},
	} {
		if _, err := f(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
