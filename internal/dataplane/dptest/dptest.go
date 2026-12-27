// Package dptest is the conformance test every data-plane backend must pass.
package dptest

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/dataplane"
)

// NewSA returns a valid SA for tests.
func NewSA(spi uint32, dir dataplane.Dir, inner string, encap bool) dataplane.SA {
	return dataplane.SA{
		SPI: spi, Dir: dir, Encap: encap,
		Local:  netip.MustParseAddrPort("198.51.100.1:4500"),
		Remote: netip.MustParseAddrPort("198.51.100.2:29763"),
		Inner:  netip.MustParseAddr(inner),
		Alg:    dataplane.AESGCM16, KeyBits: 128,
		Keymat:       bytes.Repeat([]byte{byte(spi)}, 20),
		ReplayWindow: 256, HardPackets: 0xffff0000,
	}
}

// Run checks the rules of package dataplane against an empty backend.
func Run(t *testing.T, dp dataplane.Dataplane) {
	ctx := context.Background()
	inner := netip.MustParseAddr("10.200.0.7")
	want := func(what string, err, target error) {
		t.Helper()
		if !errors.Is(err, target) {
			t.Errorf("%s: %v, want %v", what, err, target)
		}
	}
	ok := func(what string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}

	if !dp.Ready() {
		t.Fatal("not ready")
	}
	for _, encap := range []bool{false, true} {
		in, out := NewSA(0x1001, dataplane.In, inner.String(), encap), NewSA(0x2001, dataplane.Out, inner.String(), encap)
		out.X2 = encap
		want("route to an unknown SA", dp.SetRoute(ctx, inner, out.SPI), dataplane.ErrNotFound)
		ok("add in", dp.AddSA(ctx, in))
		ok("add out", dp.AddSA(ctx, out))
		clear(in.Keymat) // rule 7
		clear(out.Keymat)
		want("add in twice", dp.AddSA(ctx, NewSA(0x1001, dataplane.In, inner.String(), encap)), dataplane.ErrExists)
		ok("route", dp.SetRoute(ctx, inner, out.SPI))
		if _, err := dp.QuerySA(ctx, in.SPI, dataplane.In); err != nil {
			t.Errorf("query: %v", err)
		}
		_, err := dp.QuerySA(ctx, 0x9999, dataplane.In)
		want("query unknown", err, dataplane.ErrNotFound)

		// A rekey: the new pair is added next to the old one, then the route moves.
		ok("add new in", dp.AddSA(ctx, NewSA(0x1002, dataplane.In, inner.String(), encap)))
		ok("add new out", dp.AddSA(ctx, NewSA(0x2002, dataplane.Out, inner.String(), encap)))
		ok("switch route", dp.SetRoute(ctx, inner, 0x2002))
		ok("del old out", dp.DelSA(ctx, 0x2001, dataplane.Out))
		ok("del old in", dp.DelSA(ctx, 0x1001, dataplane.In))
		want("del twice", dp.DelSA(ctx, 0x1001, dataplane.In), dataplane.ErrNotFound)

		// The HeNB moves: another port, then another address.
		for _, r := range []string{"198.51.100.2:40000", "198.51.100.77:40001"} {
			remote := netip.MustParseAddrPort(r)
			ok("update in", dp.UpdateSA(ctx, 0x1002, dataplane.In, remote))
			ok("update out", dp.UpdateSA(ctx, 0x2002, dataplane.Out, remote))
		}
		want("update unknown", dp.UpdateSA(ctx, 0x9999, dataplane.Out, in.Remote), dataplane.ErrNotFound)

		ok("del route", dp.DelRoute(ctx, inner))
		want("del route twice", dp.DelRoute(ctx, inner), dataplane.ErrNotFound)
		ok("del out", dp.DelSA(ctx, 0x2002, dataplane.Out))
		ok("del in", dp.DelSA(ctx, 0x1002, dataplane.In))
	}

	// Both ESP algorithms.
	cbc := NewSA(0x3001, dataplane.In, inner.String(), true)
	cbc.Alg, cbc.Keymat = dataplane.AESCBCSHA256, make([]byte, 16+32)
	ok("add AES-CBC", dp.AddSA(ctx, cbc))
	ok("flush", dp.Flush(ctx))
	_, err := dp.QuerySA(ctx, 0x3001, dataplane.In)
	want("query after flush", err, dataplane.ErrNotFound)
}
