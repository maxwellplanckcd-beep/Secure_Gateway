//go:build linux && (amd64 || arm64)

package xfrm

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unsafe"

	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/dataplane"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/dataplane/dptest"
)

// TestStructSizes compares our structs and constants with the C compiler's view of them.
func TestStructSizes(t *testing.T) {
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("no C compiler")
	}
	bin := filepath.Join(t.TempDir(), "sizes")
	if out, err := exec.Command(cc, "-o", bin, "../../../lab/tools/xfrm_sizes.c").CombinedOutput(); err != nil {
		t.Skipf("cannot build xfrm_sizes.c (kernel headers missing?): %s", out)
	}
	out, err := exec.Command(bin).Output()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{
		"xfrm_selector": binary.Size(selector{}), "xfrm_id": binary.Size(id{}),
		"xfrm_lifetime_cfg": binary.Size(lifetimeCfg{}), "xfrm_lifetime_cur": binary.Size(lifetimeCur{}),
		"xfrm_stats": binary.Size(stats{}), "xfrm_usersa_info": binary.Size(usersaInfo{}),
		"xfrm_usersa_id": binary.Size(usersaID{}), "xfrm_userpolicy_info": binary.Size(userpolicyInfo{}),
		"xfrm_userpolicy_id": binary.Size(userpolicyID{}), "xfrm_user_tmpl": binary.Size(userTmpl{}),
		"xfrm_encap_tmpl": binary.Size(encapTmpl{}), "xfrm_user_expire": binary.Size(userExpire{}),
		"xfrm_user_mapping": binary.Size(userMapping{}), "xfrm_algo_aead": binary.Size(algoAEAD{}),
		"xfrm_algo": binary.Size(algo{}), "xfrm_algo_auth": binary.Size(algoAuth{}),
		"xfrm_replay_state": binary.Size(replayState{}), "xfrm_replay_state_esn": binary.Size(replayStateESN{}),
		"xfrm_usersa_flush":           binary.Size(usersaFlush{}),
		"xfrm_selector.ifindex":       int(unsafe.Offsetof(selector{}.Ifindex)),
		"xfrm_usersa_info.reqid":      int(unsafe.Offsetof(usersaInfo{}.Reqid)),
		"xfrm_usersa_info.flags":      int(unsafe.Offsetof(usersaInfo{}.Flags)),
		"xfrm_userpolicy_info.dir":    int(unsafe.Offsetof(userpolicyInfo{}.Dir)),
		"xfrm_user_tmpl.saddr":        int(unsafe.Offsetof(userTmpl{}.Saddr)),
		"xfrm_user_tmpl.aalgos":       int(unsafe.Offsetof(userTmpl{}.Aalgos)),
		"xfrm_encap_tmpl.encap_oa":    int(unsafe.Offsetof(encapTmpl{}.OA)),
		"xfrm_user_expire.hard":       int(unsafe.Offsetof(userExpire{}.Hard)),
		"xfrm_user_mapping.new_sport": int(unsafe.Offsetof(userMapping{}.NewSport)),
		"XFRM_MSG_NEWSA":              msgNewSA, "XFRM_MSG_DELSA": msgDelSA, "XFRM_MSG_GETSA": msgGetSA,
		"XFRM_MSG_DELPOLICY": msgDelPolicy, "XFRM_MSG_EXPIRE": msgExpire, "XFRM_MSG_UPDPOLICY": msgUpdPolicy,
		"XFRM_MSG_UPDSA": msgUpdSA, "XFRM_MSG_FLUSHSA": msgFlushSA, "XFRM_MSG_FLUSHPOLICY": msgFlushPolicy,
		"XFRM_MSG_MAPPING": msgMapping, "XFRMA_ALG_CRYPT": attrAlgCrypt, "XFRMA_ENCAP": attrEncap,
		"XFRMA_TMPL": attrTmpl, "XFRMA_REPLAY_VAL": attrReplayVal, "XFRMA_LASTUSED": attrLastUsed,
		"XFRMA_ALG_AEAD": attrAlgAEAD, "XFRMA_ALG_AUTH_TRUNC": attrAlgAuthTrunc,
		"XFRMA_REPLAY_ESN_VAL": attrReplayESN, "XFRMNLGRP_EXPIRE": groupExpire,
		"XFRMNLGRP_MAPPING": groupMapping, "UDP_ENCAP": udpEncap, "UDP_ENCAP_ESPINUDP": udpEncapInUDP,
	}
	seen := 0
	for line := range strings.Lines(string(out)) {
		var name string
		var n int
		if _, err := fmt.Sscan(line, &name, &n); err != nil {
			t.Fatal(err)
		}
		if w, ok := want[name]; !ok || w != n {
			t.Errorf("%s: C says %d, Go says %d", name, n, w)
		}
		seen++
	}
	if seen != len(want) {
		t.Errorf("compared %d values, want %d", seen, len(want))
	}
}

// The tests below change the IPsec state of the network namespace they run in, so they need
// SEGW_XFRM_TEST=1 and a namespace of their own:
//
//	unshare -Urn env SEGW_XFRM_TEST=1 go test ./internal/dataplane/xfrm
func newBackend(t *testing.T) *Backend { return newBackendOn(t, false) }

func newBackendOn(t *testing.T, sharedHost bool) *Backend {
	t.Helper()
	if os.Getenv("SEGW_XFRM_TEST") != "1" {
		t.Skip("set SEGW_XFRM_TEST=1 inside a scratch network namespace")
	}
	b, err := New([]netip.Prefix{netip.MustParsePrefix("172.16.0.0/24")}, netip.MustParsePrefix("10.200.0.0/24"), sharedHost)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	return b
}

func TestConformance(t *testing.T) { dptest.Run(t, newBackend(t)) }

func ip(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("ip", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("ip %v: %v: %s", args, err, out)
	}
	return string(out)
}

// TestSharedHost: others may forward to the core, but nobody may use a HeNB's address.
func TestSharedHost(t *testing.T) {
	const toCore, fromPool = "src 0.0.0.0/0 dst 172.16.0.0/24", "src 10.200.0.0/24 dst 0.0.0.0/0"
	for _, shared := range []bool{false, true} {
		newBackendOn(t, shared)
		pol := ip(t, "xfrm", "policy")
		if got := strings.Contains(pol, toCore); got == shared {
			t.Errorf("shared host %v: everybody else blocked from the core: %v", shared, got)
		}
		if !strings.Contains(pol, fromPool) {
			t.Errorf("shared host %v: nothing blocks plaintext from the pool:\n%s", shared, pol)
		}
	}
}

// TestX2: a HeNB with X2 reaches the pool on the ports of X2 only, one without doesn't, and
// nothing stays behind when a tunnel goes.
func TestX2(t *testing.T) {
	b := newBackend(t)
	ctx := context.Background()
	add := func(inner string, spi uint32, x2 bool) {
		t.Helper()
		out := dptest.NewSA(spi, dataplane.Out, inner, true)
		out.X2 = x2
		for _, err := range []error{b.AddSA(ctx, out), b.SetRoute(ctx, out.Inner, spi)} {
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	// policies lists what the kernel allows, one selector and direction per line.
	policies := func() []string {
		var out []string
		var sel string
		for line := range strings.Lines(ip(t, "xfrm", "policy")) {
			f := strings.Fields(line)
			if f[0] == "src" {
				sel = strings.Join(f, " ")
			} else if f[0] == "dir" && strings.Contains(line, "priority 1000 ") {
				out = append(out, f[1]+" "+sel)
			}
		}
		slices.Sort(out)
		return out
	}

	add("10.200.0.7", 0x2001, true)
	add("10.200.0.8", 0x2002, false)
	var want []string
	for _, inner := range []string{"10.200.0.7/32", "10.200.0.8/32"} {
		want = append(want, "fwd src "+inner+" dst 172.16.0.0/24", "in src "+inner+" dst 172.16.0.0/24", "out src 172.16.0.0/24 dst "+inner)
	}
	for _, s := range []string{"proto sctp sport 36422", "proto sctp dport 36422", "proto udp sport 2152", "proto udp dport 2152"} {
		want = append(want, "fwd src 10.200.0.7/32 dst 10.200.0.0/24 "+s, "in src 10.200.0.7/32 dst 10.200.0.0/24 "+s,
			"out src 10.200.0.0/24 dst 10.200.0.7/32 "+s)
	}
	slices.Sort(want)
	if got := policies(); !slices.Equal(got, want) {
		t.Errorf("policies:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// A move of the HeNB changes the templates of all of them.
	if err := b.UpdateSA(ctx, 0x2001, dataplane.Out, netip.MustParseAddrPort("203.0.113.9:1234")); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(ip(t, "xfrm", "policy"), "tmpl src 198.51.100.1 dst 203.0.113.9"); n != 5 {
		t.Errorf("%d out policies follow the HeNB to its new address, want 5", n)
	}
	for _, inner := range []string{"10.200.0.7", "10.200.0.8"} {
		if err := b.DelRoute(ctx, netip.MustParseAddr(inner)); err != nil {
			t.Fatal(err)
		}
	}
	if got := policies(); len(got) != 0 {
		t.Errorf("left over:\n%s", strings.Join(got, "\n"))
	}
}

// TestReadBack checks with iproute2 that the kernel understood us.
func TestReadBack(t *testing.T) {
	b := newBackend(t)
	ctx := context.Background()
	inner := netip.MustParseAddr("10.200.0.7")
	in, out := dptest.NewSA(0x1001, dataplane.In, "10.200.0.7", true), dptest.NewSA(0x2001, dataplane.Out, "10.200.0.7", true)
	for _, err := range []error{b.AddSA(ctx, in), b.AddSA(ctx, out), b.SetRoute(ctx, inner, 0x2001)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	contains := func(got string, wants ...string) {
		t.Helper()
		for _, w := range wants {
			if !strings.Contains(got, w) {
				t.Errorf("missing %q in:\n%s", w, got)
			}
		}
	}
	contains(ip(t, "xfrm", "state"),
		"src 198.51.100.2 dst 198.51.100.1", "proto esp spi 0x00001001 reqid 180879367 mode tunnel",
		"rfc4106(gcm(aes))", "encap type espinudp sport 29763 dport 4500", "encap type espinudp sport 4500 dport 29763",
		"replay_window 256")
	pol := ip(t, "xfrm", "policy")
	contains(pol, "src 172.16.0.0/24 dst 10.200.0.7/32", "dir out priority 1000", "dir fwd priority 1000",
		"proto esp spi 0x00002001 reqid 180879367 mode tunnel", "dir out action block priority 10000",
		"src 0.0.0.0/0 dst 172.16.0.0/24")

	// Moving the HeNB keeps the sequence numbers going.
	if err := b.UpdateSA(ctx, 0x2001, dataplane.Out, netip.MustParseAddrPort("203.0.113.9:1234")); err != nil {
		t.Fatal(err)
	}
	contains(ip(t, "xfrm", "state"), "src 198.51.100.1 dst 203.0.113.9", "sport 4500 dport 1234", "oseq 0x1000")
	contains(ip(t, "xfrm", "policy"), "tmpl src 198.51.100.1 dst 203.0.113.9")

	if err := b.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if s := ip(t, "xfrm", "state"); s != "" {
		t.Errorf("states left after flush:\n%s", s)
	}
	if s := ip(t, "xfrm", "policy"); strings.Contains(s, "priority 1000 ") || strings.Count(s, "action block") != 4 {
		t.Errorf("after flush, want only the 4 block policies:\n%s", s)
	}
}
