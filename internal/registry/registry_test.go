package registry

import (
	"context"
	"crypto/x509"
	"net/netip"
	"sync"
	"testing"
	"time"
)

type session struct {
	once sync.Once
	done chan struct{}
	hang bool
}

func newSession() *session { return &session{done: make(chan struct{})} }

func (s *session) Terminate(string) {
	if !s.hang {
		s.once.Do(func() { close(s.done) })
	}
}
func (s *session) Done() <-chan struct{}      { return s.done }
func (s *session) Chain() []*x509.Certificate { return nil }

func TestRegistry(t *testing.T) {
	r, ctx := New(), context.Background()
	a, b := newSession(), newSession()
	inner := netip.MustParseAddr("10.0.0.1")

	if replaced, err := r.Claim(ctx, "henb", a); replaced || err != nil {
		t.Fatalf("first claim: %v, %v", replaced, err)
	}
	if _, _, ok := r.Get("henb"); ok {
		t.Error("a claimed but unfinished session is visible")
	}
	r.Update(Info{Identity: "henb", InnerIP: inner}, a)
	if i, _, ok := r.Get("HENB"); !ok || i.InnerIP != inner {
		t.Error("session not found")
	}
	if i, ok := r.ByInner(inner); !ok || i.Identity != "henb" {
		t.Error("binding not found")
	}

	if replaced, err := r.Claim(ctx, "henb", b); !replaced || err != nil {
		t.Fatalf("second claim: %v, %v", replaced, err)
	}
	select {
	case <-a.done:
	default:
		t.Error("the old session was not terminated")
	}
	r.Update(Info{Identity: "henb", InnerIP: inner}, a) // too late: a no longer holds it
	r.Remove("henb", a)
	if len(r.List()) != 0 {
		t.Error("the old session still changes the registry")
	}
	r.Update(Info{Identity: "henb", InnerIP: inner}, b)
	if len(r.List()) != 1 {
		t.Error("new session missing")
	}

	b.hang = true
	short, cancel := context.WithTimeout(ctx, 10*time.Millisecond)
	defer cancel()
	if _, err := r.Claim(short, "henb", newSession()); err == nil {
		t.Error("claim succeeded although the old session hangs")
	}
	r.Remove("henb", b)
	if _, ok := r.ByInner(inner); ok {
		t.Error("binding outlived the session")
	}
}

func TestClaimRace(t *testing.T) {
	r := New()
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			if _, err := r.Claim(context.Background(), "x", newSession()); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if len(r.byID) != 1 {
		t.Errorf("%d sessions", len(r.byID))
	}
}
