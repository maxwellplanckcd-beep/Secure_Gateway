#!/usr/bin/env bash
# Tests segwd in the lab against strongSwan and ikepeer (PLAN.md §12.3).
#
# Usage: lab/test-segwd.sh              all suites at the same time, each in its own sandbox
#        lab/test-segwd.sh SUITE [ARG]  one suite in the current lab (needs root, or rootless.sh)
#
# Suites:
#   tunnel nat|direct [HENB]   connect, traffic, rekeys, reauthentication, disconnect
#   security                   leaks, spoofing and replay (N14-N16), crash of segwd
#   liveness                   new NAT port, dead HeNB, restarted HeNB, shutdown (N17, N18)
#   revocation                 CRL and OCSP (N8, N9)
#   negative                   everything ikepeer can do wrong (N1-N13), flood (N19)
#   x2                         two HeNBs that may reach each other, and what they may not
#   libreswan nat|direct [HENB]   the same basics with libreswan as the HeNB
#   scale                      200 HeNBs at once
#   algorithms                 all proposals of the lab config with strongSwan
#   keylog                     Wireshark decrypts with the keys that a keylog build writes
#   soak [SECONDS]             a Child SA rekey every 3 s and an IKE SA rekey every 10 s under
#                              traffic, default 300 s; not part of "all suites"
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

if (($# == 0)); then
	tmp=$(mktemp -d)
	trap 'rm -rf "$tmp"' EXIT
	export LAB_BIN="$tmp/bin" # build once
	mkdir "$LAB_BIN"
	(cd "$REPO_DIR" && go build -o "$LAB_BIN" ./cmd/segwd ./cmd/segwctl ./cmd/labca ./cmd/ikepeer)
	[[ -f $PKI_DIR/segw.crt ]] || (cd "$REPO_DIR" && go run ./cmd/mkpki -out "$PKI_DIR")
	suites=("tunnel nat henb-0001" "tunnel direct henb-0002" security liveness revocation negative scale algorithms keylog x2
		"libreswan nat henb-0001" "libreswan direct henb-0002")
	pids=()
	for i in "${!suites[@]}"; do
		# shellcheck disable=SC2086 # the words of a suite are separate arguments
		"$LAB_DIR/rootless.sh" "$0" ${suites[i]} >"$tmp/$i.out" 2>&1 &
		pids+=($!)
	done
	failed=0
	for i in "${!suites[@]}"; do
		wait "${pids[i]}" || failed=1
		printf '\n=== %s\n' "${suites[i]}"
		cat "$tmp/$i.out"
	done
	((failed)) && printf '\nSOME TESTS FAILED\n' || printf '\nAll lab tests passed.\n'
	exit "$failed"
fi

suite=$1
shift
need_root "$suite" "$@"

pass=0 fail=0
swan() { "$LAB_DIR/strongswan/sswan.sh" henb "$@"; }
vici() { swanctl --uri "unix://$RUN_DIR/henb.vici" "$@"; }
segwd() { "$LAB_DIR/segwd.sh" "$@"; }
ctl() { "$RUN_DIR/segwd/bin/segwctl" -api "unix:$RUN_DIR/segwd/api.sock" "$@"; }
in_ns() { ip netns exec "$@"; }
quiet() { "$@" >/dev/null 2>&1; }

# check TEXT COMMAND...  runs the command and records whether it succeeded
check() {
	local text=$1
	shift
	if "$@" >"$RUN_DIR/check.out" 2>&1; then
		echo "ok    $text"
		pass=$((pass + 1))
	else
		echo "FAIL  $text"
		sed 's/^/      | /' "$RUN_DIR/check.out" | tail -12
		fail=$((fail + 1))
	fi
}
not() { ! "$@"; }
# soon COMMAND...  succeeds as soon as the command does, within 25 s
soon() {
	local _
	for _ in $(seq 125); do
		"$@" >/dev/null 2>&1 && return 0
		sleep 0.2
	done
	"$@"
}
# forget_sa makes strongSwan drop an IKE SA that segwd no longer knows, if there is one
forget_sa() { quiet vici --terminate --ike henb --force || true; }
sessions() { ctl sessions | tail -n +2 | wc -l; }
sessions_are() { [[ $(sessions) == "$1" ]] || { echo "sessions: $(sessions)"; return 1; }; }
ping_core() { in_ns henb ping -c3 -i0.1 -W1 "$@" "$CORE_IP"; }
inner() { ctl sessions | awk 'NR==2 {print $2}'; }
outer() { ctl sessions | awk 'NR==2 {print $3}'; }
ping_henb() { in_ns core ping -c3 -i0.1 -W1 "$(inner)"; }
states_are() { [[ $(in_ns segw ip xfrm state | grep -c '^src') == "$1" ]] || { in_ns segw ip xfrm state; return 1; }; }
spi_in() { ctl session "$1" | sed -n 's/.*"child_spi_in": "\(.*\)".*/\1/p'; }
metric() { ctl metrics | awk -v m="$1" '$1 == m {print $2; f=1} END {if (!f) print 0}'; }
xfrm_stat() { in_ns segw cat /proc/net/xfrm_stat | awk -v m="$1" '$1 == m {print $2}'; }
# grew COUNTER OLD  succeeds if a kernel IPsec error counter is now higher than OLD
grew() { (($(xfrm_stat "$1") > $2)) || { in_ns segw cat /proc/net/xfrm_stat | grep -v '\s0$'; return 1; }; }

finish() {
	[[ $suite == libreswan ]] || quiet swan stop || true
	[[ $suite != x2 ]] || quiet swan2 stop || true
	quiet segwd stop || true
	if grep -q panic "$RUN_DIR/segwd/segwd.log"; then
		echo "FAIL  segwd panicked"
		grep panic "$RUN_DIR/segwd/segwd.log" | head -3
		fail=$((fail + 1))
	fi
	[[ -n ${KEEP_LOG:-} ]] && cp "$RUN_DIR/segwd/segwd.log" "$KEEP_LOG/$suite.segwd.log"
	echo "$pass passed, $fail failed"
	((fail == 0))
	exit
}

lab() { # lab nat|direct
	"$LAB_DIR/netns-up.sh" "$1" >/dev/null
	export DPD=${DPD:-30s} RETRANSMIT=${RETRANSMIT:-4s}
	segwd start >/dev/null
	swan start >/dev/null 2>&1
}

# ---------------------------------------------------------------------------------------------

tunnel() {
	local mode=${1:-nat}
	export HENB=${2:-henb-0001}
	local id=$HENB.vendor.test
	lab "$mode"
	check "strongSwan ($HENB, $mode) connects" swan up
	check "traffic from the HeNB to the core" ping_core
	check "traffic from the core to the HeNB" ping_henb
	check "large packets (fragments)" ping_core -s 3000
	if [[ $mode == nat ]]; then
		check "ESP goes inside UDP" bash -c 'ip netns exec segw ip xfrm state | grep -q espinudp'
	else
		check "plain ESP without NAT" bash -c '! ip netns exec segw ip xfrm state | grep -q espinudp'
	fi

	# Rekeys while 50 packets per second go through. Not one may be lost.
	in_ns henb ping -i0.02 -c400 -W2 "$CORE_IP" >"$RUN_DIR/ping.out" &
	local ping=$! old
	sleep 0.5
	old=$(spi_in "$id")
	check "Child SA rekey" vici --rekey --child s1
	check "the Child SA is new" soon test "$(spi_in "$id")" != "$old"
	sleep 1
	check "second Child SA rekey" vici --rekey --child s1
	sleep 1
	check "IKE SA rekey" vici --rekey --ike henb
	check "the IKE SA is new" soon bash -c "'$RUN_DIR/segwd/bin/segwctl' -api unix:$RUN_DIR/segwd/api.sock metrics | grep -q 'segw_rekey_total{type=\"ike\"} 1'"
	check "Child SA rekey under the new IKE SA" vici --rekey --child s1
	wait "$ping" || true
	check "no packet lost during four rekeys" grep -q ' 0% packet loss' "$RUN_DIR/ping.out"
	check "only the newest SAs are left" soon states_are 2
	check "traffic after the rekeys" ping_henb

	local before
	before=$(ctl session "$id" | grep '"established"')
	check "reauthentication" vici --rekey --ike henb --reauth
	check "a new session replaced the old one" soon not grep -qF "$before" <(ctl session "$id")
	check "traffic after the reauthentication" soon ping_core
	check "one session is left" sessions_are 1
	check "one pair of SAs is left" soon states_are 2

	check "the HeNB disconnects" swan down
	check "no session is left" soon sessions_are 0
	check "no SA is left in the kernel" states_are 0
	check "nothing gets through any more" not ping_core
}

# saw_nothing FILE  succeeds if tcpdump printed no packet. It ends its output with an empty
# line; without that line it didn't run properly and its silence means nothing.
saw_nothing() { [[ -s $1 && -z $(<"$1") ]] || { cat "$1"; return 1; }; }
# plain_on_wire COMMAND...  records packets with inner or core addresses that leave the
# SeGW unencrypted while the command runs
plain_on_wire() {
	ip netns exec nat tcpdump -Z root --immediate-mode -lnni nat-out -Q in 'net 10.200.0.0/24 or net 172.16.0.0/24' >"$RUN_DIR/wire.txt" 2>/dev/null &
	local dump=$!
	sleep 0.5
	"$@" >/dev/null 2>&1 || true
	sleep 0.3
	kill "$dump" && wait "$dump" 2>/dev/null || true
}
no_leak() { plain_on_wire "$@"; saw_nothing "$RUN_DIR/wire.txt"; }
# not_in_core COMMAND...  succeeds if no ping reaches the core while the command runs
not_in_core() {
	ip netns exec core tcpdump -Z root --immediate-mode -lnni c0 'icmp[icmptype] = icmp-echo and src net not 172.16.0.0/24' >"$RUN_DIR/core.txt" 2>/dev/null &
	local dump=$!
	sleep 0.5
	"$@" >/dev/null 2>&1 || true
	sleep 0.3
	kill "$dump" && wait "$dump" 2>/dev/null || true
	saw_nothing "$RUN_DIR/core.txt"
}

security() {
	lab nat
	ip -n nat route add "$CORE_NET" via "$SEGW_OUT_IP"
	ip -n nat addr add 10.200.0.77/32 dev lo
	swan up >/dev/null

	# Make sure that the detectors work before trusting their silence.
	check "test of the test: tunnel traffic is seen in the core" not not_in_core ping_core

	local ping_nat=(in_ns nat ping -c3 -i0.2 -W1)
	local way
	forged_arrives() {
		ip netns exec segw timeout 4 tcpdump -Z root --immediate-mode -c1 -lnni s-out 'icmp and src 10.200.0.77' >/dev/null 2>&1 &
		local dump=$!
		sleep 0.5
		"${ping_nat[@]}" -I 10.200.0.77 "$CORE_IP" >/dev/null 2>&1 || true
		wait "$dump"
	}
	check "test of the test: a forged inner source gets as far as the SeGW" forged_arrives
	for way in "with the packet filter" "with XFRM policies alone"; do
		[[ $way == *alone ]] && in_ns segw nft delete table inet segw
		check "N14 plaintext from outside, $way" not_in_core "${ping_nat[@]}" "$CORE_IP"
		check "N14 plaintext with an inner source, $way" not_in_core "${ping_nat[@]}" -I 10.200.0.77 "$CORE_IP"
		check "N14 plaintext with the source of a connected HeNB, $way" not_in_core \
			bash -c "ip -n nat addr add 10.200.0.10/32 dev lo; ip netns exec nat ping -c3 -i0.2 -W1 -I 10.200.0.10 $CORE_IP; ip -n nat addr del 10.200.0.10/32 dev lo"
		check "the core can't reach an address without a tunnel, $way" no_leak in_ns core ping -c3 -i0.2 -W1 10.200.0.50
	done
	check "test of the test: a leak would be seen" not no_leak in_ns segw ping -c2 -W1 -I 172.16.0.1 "$NAT_OUT_IP"

	# N15: the HeNB sends another inner source through its own, valid SA.
	local reqid policies out
	reqid=$(in_ns henb ip xfrm state | sed -n 's/.*reqid \([0-9]*\).*/\1/p' | head -1)
	ip -n henb addr add 10.200.0.99/32 dev lo
	in_ns henb ip xfrm policy add src 10.200.0.99/32 dst "$CORE_NET" dir out priority 1 \
		tmpl src "$HENB_NAT_IP" dst "$SEGW_OUT_IP" proto esp reqid "$reqid" mode tunnel
	policies=$(xfrm_stat XfrmInTmplMismatch) out=$(xfrm_stat XfrmInPolBlock)
	check "N15 spoofed inner source doesn't reach the core" not_in_core in_ns henb ping -c3 -i0.2 -W1 -I 10.200.0.99 "$CORE_IP"
	check "N15 it was dropped after decryption" bash -c "((\$(ip netns exec segw awk '/XfrmInTmplMismatch|XfrmInPolBlock|XfrmFwdHdrError/ {s+=\$2} END {print s}' /proc/net/xfrm_stat) > $((policies + out))))"
	in_ns henb ip xfrm policy del src 10.200.0.99/32 dst "$CORE_NET" dir out

	# N16: send a recorded ESP packet again.
	local seq
	seq=$(xfrm_stat XfrmInStateSeqError)
	in_ns nat python3 -I - <<-'EOF' &
		import socket
		s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
		s.bind(("nat-out", 0))
		s.settimeout(10)
		while True:
		    frame, addr = s.recvfrom(65535)
		    udp = frame[34:]
		    # outgoing, IPv4 UDP to port 4500, and not IKE (four zero bytes)
		    if addr[2] == 4 and frame[12:14] == b"\x08\x00" and frame[23] == 17 and udp[2:4] == b"\x11\x94" and udp[8:12] != b"\0\0\0\0":
		        break
		for _ in range(5):
		    s.send(frame)
	EOF
	local replay=$!
	sleep 1
	quiet ping_core
	check "N16 a packet was recorded and sent again" wait "$replay"
	check "N16 replayed ESP is dropped" soon grew XfrmInStateSeqError "$seq"
	check "the tunnel still works" ping_core

	# A crash must not open the gateway, and a new segwd must work again.
	quiet segwd kill
	check "after a crash nothing leaves unencrypted" no_leak in_ns core ping -c3 -i0.2 -W1 10.200.0.10
	check "after a crash plaintext is still blocked" not_in_core "${ping_nat[@]}" -I 10.200.0.77 "$CORE_IP"
	quiet segwd start
	check "the new segwd removed the old SAs" states_are 0
	forget_sa
	check "the HeNB connects to the new segwd" swan up
	check "traffic" ping_henb
	quiet segwd stop
	check "after a normal stop nothing leaves unencrypted" no_leak in_ns core ping -c3 -i0.2 -W1 10.200.0.10
}

x2() {
	export X2='"henb-0001.vendor.test", "henb-0002.vendor.test"'
	local tool="$LAB_DIR/tools/x2.py" a b
	swan2() { HENB=henb-0002 "$LAB_DIR/strongswan/sswan.sh" henb2 "$@"; }
	vici2() { swanctl --uri "unix://$RUN_DIR/henb2.vici" "$@"; }
	inner_of() { ctl sessions | awk -v id="$1.vendor.test" '$1 == id {print $2}'; }
	x2_of() { ctl session "$1.vendor.test" | grep -q "\"x2\": $2"; }
	from_a() { in_ns henb python3 -I "$tool" ask "$a" "$b" "$@"; }
	from_b() { in_ns henb2 python3 -I "$tool" ask "$b" "$a" "$@"; }
	# serve: both HeNBs answer on their inner addresses and log what arrives
	serve() {
		quiet pkill -f "$tool serve" || true
		: >"$RUN_DIR/at-a.txt"
		: >"$RUN_DIR/at-b.txt"
		(in_ns henb python3 -I "$tool" serve "$a" "$RUN_DIR/at-a.txt" || true) 2>/dev/null &
		(in_ns henb2 python3 -I "$tool" serve "$b" "$RUN_DIR/at-b.txt" || true) 2>/dev/null &
		quiet soon grep ready "$RUN_DIR/at-a.txt" && quiet soon grep ready "$RUN_DIR/at-b.txt"
	}
	# nothing_at a|b COMMAND...  succeeds if nothing arrives at that HeNB while the command runs
	nothing_at() {
		local log="$RUN_DIR/at-$1.txt" before
		before=$(wc -l <"$log")
		shift
		"$@" || true
		[[ $(wc -l <"$log") == "$before" ]] || { tail -n +$((before + 1)) "$log"; return 1; }
	}
	# own_sa NS OUTER SOURCE DESTINATION  makes the kernel of a HeNB send this through its tunnel,
	# whatever was agreed on
	own_sa() {
		in_ns "$1" ip xfrm policy add src "$3/32" dst "$4/32" dir out priority 1 tmpl src "$2" dst "$SEGW_OUT_IP" \
			proto esp reqid "$(in_ns "$1" ip xfrm state | sed -n 's/.*reqid \([0-9]*\).*/\1/p' | head -1)" mode tunnel
	}

	"$LAB_DIR/netns-up.sh" nat >/dev/null
	second_henb
	segwd start >/dev/null
	REMOTE_TS=0.0.0.0/0 quiet swan start
	REMOTE_TS="$CORE_NET, $INNER_POOL" quiet swan2 start
	check "the first HeNB connects, and asks for everything" swan up
	check "the second one connects, and asks for the core and the other HeNBs" swan2 up
	a=$(inner_of henb-0001) b=$(inner_of henb-0002)
	check "both have X2 ($a, $b)" eval 'x2_of henb-0001 true && x2_of henb-0002 true'
	check "traffic to the core" ping_core
	serve
	check "X2AP from the first to the second" from_a sctp 36422 36422
	check "X2AP from the second to the first" from_b sctp 36422 36422
	check "X2AP from another source port" from_a sctp 36422 50001
	check "GTP-U from the first to the second" from_a udp 2152 2153
	check "GTP-U from the second to the first" from_b udp 2152 2153
	check "GTP-U in fragments" from_a udp 2152 2153 3000

	check "test of the test: the second HeNB answers on other ports too" eval \
		'in_ns henb2 python3 -I "$tool" ask "$b" "$b" udp 161 && in_ns henb2 python3 -I "$tool" ask "$b" "$b" sctp 36412 5000'
	check "another UDP port is blocked" nothing_at b from_a udp 161 5000
	check "  also from the source port of GTP-U" nothing_at b from_a udp 161 2152
	check "another SCTP port is blocked" nothing_at b from_a sctp 36412 5000
	check "  also from the source port of X2AP" nothing_at b from_a sctp 36412 36422
	check "ping is blocked" not in_ns henb ping -c2 -i0.2 -W1 "$b"

	in_ns segw nft delete table inet segw
	check "with XFRM policies alone, X2 works" eval 'from_a sctp 36422 36422 && from_b udp 2152 2153'
	check "  another UDP port is blocked" nothing_at b from_a udp 161 5000
	check "  another SCTP port is blocked" nothing_at b from_a sctp 36412 5000
	check "  ping is blocked" not in_ns henb ping -c2 -i0.2 -W1 "$b"
	in_ns segw nft -f "$LAB_DIR/nft/segw-k.nft"

	# A HeNB may not use the address of another one, and nobody outside may.
	ip -n henb addr add 10.200.0.99/32 dev lo
	own_sa henb "$HENB_NAT_IP" 10.200.0.99 "$b"
	check "N15 X2 with another inner source is dropped" nothing_at b in_ns henb python3 -I "$tool" ask 10.200.0.99 "$b" udp 2152
	ip -n nat addr add 10.200.0.77/32 dev lo
	ip -n nat route add "$INNER_POOL" via "$SEGW_OUT_IP"
	local plain=(in_ns nat python3 -I "$tool" ask 10.200.0.77 "$b" udp 2152)
	plain_arrives() {
		in_ns segw timeout 4 tcpdump -Z root --immediate-mode -c1 -lnni s-out 'udp and src 10.200.0.77' >/dev/null 2>&1 &
		local dump=$!
		sleep 0.5
		"${plain[@]}" >/dev/null 2>&1 || true
		wait "$dump"
	}
	check "test of the test: unencrypted X2 gets as far as the SeGW" plain_arrives
	check "N14 unencrypted X2 is dropped" nothing_at b "${plain[@]}"
	in_ns segw nft delete table inet segw
	check "N14   also by the XFRM policies alone" nothing_at b "${plain[@]}"
	in_ns segw nft -f "$LAB_DIR/nft/segw-k.nft"

	check "both HeNBs rekey" eval 'vici --rekey --child s1 && vici2 --rekey --child s1 && vici --rekey --ike henb'
	check "X2 after the rekeys" eval 'from_a sctp 36422 36422 && from_b sctp 36422 36422 && from_a udp 2152 2153 && from_b udp 2152 2153'
	check "the second HeNB disconnects" swan2 down
	check "X2 to it is not answered" not from_a udp 2152 2153
	check "  and leaves nowhere unencrypted" no_leak from_a udp 2152 2153
	swan down >/dev/null
	check "no policy is left" soon eval '[[ $(ip netns exec segw ip xfrm policy | grep -c "priority 1000 ") == 0 ]]'

	# Only the first one has X2 now.
	export X2='"henb-0001.vendor.test"'
	quiet segwd stop
	quiet segwd start
	check "only one with X2: both connect" eval 'swan up && swan2 up'
	a=$(inner_of henb-0001) b=$(inner_of henb-0002)
	check "  the second has none" eval 'x2_of henb-0001 true && x2_of henb-0002 false'
	serve
	check "  it can't be reached" nothing_at b from_a udp 2152 2153
	own_sa henb2 "$HENB2_IP" "$b" "$a"
	local blocked
	blocked=$(xfrm_stat XfrmInPolBlock)
	check "  and reaches nobody, even if it sends through its tunnel" nothing_at a from_b udp 2152 2153
	check "  the SeGW dropped that after decryption" grew XfrmInPolBlock "$blocked"
	check "  both reach the core" eval 'ping_core && in_ns henb2 ping -c3 -i0.1 -W1 "$CORE_IP"'
}

liveness() {
	export DPD=2s RETRANSMIT=200ms
	lab nat
	swan up >/dev/null

	# Let the NAT forget the HeNB. It picks random ports, so the next packet has a new one.
	local old
	old=$(outer)
	in_ns nat sysctl -qw net.netfilter.nf_conntrack_udp_timeout=1 net.netfilter.nf_conntrack_udp_timeout_stream=1
	new_port() {
		local _
		for _ in $(seq 12); do
			sleep 1.2
			quiet in_ns henb ping -c1 -W1 "$CORE_IP"
			[[ $(outer) != "$old" ]] && return
		done
		echo "still $old"
		return 1
	}
	check "the HeNB gets a new NAT port, segwd follows" new_port
	in_ns nat sysctl -qw net.netfilter.nf_conntrack_udp_timeout=60 net.netfilter.nf_conntrack_udp_timeout_stream=120
	check "traffic from the HeNB" ping_core
	check "traffic to the HeNB on the new port" ping_henb
	check "still the same session" sessions_are 1
	sleep 5
	check "an idle HeNB that answers probes stays" sessions_are 1

	# N17: the HeNB loses power and comes back.
	kill -9 "$(cat "$RUN_DIR/henb/charon.pid")"
	in_ns henb ip xfrm state flush
	in_ns henb ip xfrm policy flush
	rm -f "$RUN_DIR/henb/charon.pid" "$RUN_DIR/henb.vici"
	swan start >/dev/null 2>&1
	check "N17 the restarted HeNB connects again" swan up
	check "N17 one session, one pair of SAs" bash -c "[[ \$(ip netns exec segw ip xfrm state | grep -c ^src) == 2 ]]"
	check "N17 same inner address" test "$(inner)" = 10.200.0.10
	check "N17 traffic" ping_henb

	# Shutdown tells the HeNB.
	quiet segwd stop
	check "segwd's Delete reached the HeNB" soon grep -q 'received DELETE for IKE_SA' "$RUN_DIR/henb/charon.log"
	quiet segwd start
	forget_sa
	swan up >/dev/null

	# N18: the HeNB is there, but its IKE daemon hangs.
	kill -STOP "$(cat "$RUN_DIR/henb/charon.pid")"
	check "N18 the silent HeNB is removed" soon sessions_are 0
	check "N18 its SAs are gone" states_are 0
	check "N18 counted" test "$(metric segw_dpd_timeouts_total)" = 1
	kill -CONT "$(cat "$RUN_DIR/henb/charon.pid")"
}

revocation() {
	export REVOCATION=both REFRESH=2s
	"$LAB_DIR/netns-up.sh" nat >/dev/null
	"$LAB_DIR/labca.sh" start >/dev/null
	segwd start >/dev/null
	swan start >/dev/null 2>&1
	check "a good certificate connects" swan up
	check "CRL and OCSP were asked" bash -c "'$RUN_DIR/segwd/bin/segwctl' -api unix:$RUN_DIR/segwd/api.sock metrics | grep -c 'segw_revocation_checks_total.*good' | grep -qx 2"
	"$LAB_DIR/labca.sh" revoke henb-0001
	check "revoked while connected: the session ends" soon sessions_are 0
	check "N8 a revoked HeNB is refused" not swan up
	check "N8 counted" test "$(metric 'segw_ike_auth_total{result="revoked"}')" -ge 1
	"$LAB_DIR/labca.sh" unrevoke henb-0001
	sleep 1.5
	check "accepted again after the revocation is withdrawn" swan up
	"$LAB_DIR/labca.sh" stop
	sleep 5
	check "a connected HeNB survives an unreachable CRL server" sessions_are 1
	swan down >/dev/null
	# The last CRL is still valid for the vendor's CAs and the HeNB; a new segwd has no cache.
	segwd stop >/dev/null
	segwd start >/dev/null
	check "N8 strict: no answer means no access" not swan up
	check "N8 counted as unknown" test "$(metric 'segw_ike_auth_total{result="revocation_unknown"}')" -ge 1

	"$LAB_DIR/labca.sh" start >/dev/null
	sleep 5
	check "works again when the server is back" soon swan up
	ctl deny henb-0001.vendor.test
	check "N9 denied while connected: the session ends" soon sessions_are 0
	check "N9 a denied HeNB is refused" not swan up
	ctl allow henb-0001.vendor.test
	check "allowed again" swan up
}

negative() {
	export HENB=henb-0002
	lab nat
	lab_build ikepeer "$RUN_DIR/bin" ''
	swan up >/dev/null
	local peer=(in_ns henb "$RUN_DIR/bin/ikepeer" -pki "$PKI_DIR") line
	# Every ikepeer case is one test here.
	while read -r line; do
		echo "$line"
		if [[ $line == ok* ]]; then pass=$((pass + 1)); else fail=$((fail + 1)); fi
	done < <("${peer[@]}" all)
	check "strongSwan with an expired certificate is refused" bash -c "
		HENB=henb-expired; export HENB
		'$LAB_DIR/strongswan/sswan.sh' henb stop; '$LAB_DIR/strongswan/sswan.sh' henb start
		! '$LAB_DIR/strongswan/sswan.sh' henb up && grep -q AUTHENTICATION_FAILED $RUN_DIR/henb/charon.log"
	# The other way round: the HeNB doesn't trust the CA of the SeGW.
	quiet swan stop
	mkdir "$RUN_DIR/other-ca"
	cp "$PKI_DIR"/* "$RUN_DIR/other-ca/"
	cp "$PKI_DIR/vendor-root.crt" "$RUN_DIR/other-ca/operator-root.crt"
	LAB_PKI="$RUN_DIR/other-ca" quiet swan start
	check "a HeNB that doesn't trust the SeGW's CA doesn't connect" not swan up
	check "  the log says why" grep -q "doesn't accept the SeGW.*it_expects\":\"name segw.operator.test\",\"it_trusts\":\[\"[0-9a-f]\{40\}\"" "$RUN_DIR/segwd/segwd.log"
	check "  and no session is left" test "$(metric segw_ike_sa_active)" = 0

	# N1 again, with a real IKE implementation: strongSwan with a pre-shared key.
	local conf="$RUN_DIR/henb/swanctl/swanctl.conf"
	quiet swan stop
	quiet swan start
	sed -i -e '0,/auth = pubkey/s//auth = psk/' -e '0,/certs = .*/s///' "$conf"
	printf 'secrets {\n ike-lab {\n  secret = "lab"\n }\n}\n' >>"$conf"
	SWANCTL_DIR="$RUN_DIR/henb/swanctl" quiet vici --load-all
	check "N1 strongSwan with a pre-shared key is refused" bash -c "! swanctl --uri unix://$RUN_DIR/henb.vici --initiate --child s1 && grep -q \"with pre-shared key\" $RUN_DIR/henb/charon.log && grep -q AUTHENTICATION_FAILED $RUN_DIR/henb/charon.log"
	check "N1 counted" test "$(metric 'segw_ike_auth_total{result="psk_rejected"}')" -ge 2
	quiet swan stop
	quiet swan start
	check "a good HeNB connects afterwards" swan up

	# N19: 5000 requests per second for 5 s, with a tunnel in use and a new HeNB coming in.
	in_ns henb ping -i0.05 -c100 -W2 "$CORE_IP" >"$RUN_DIR/ping.out" &
	local ping=$!
	"${peer[@]}" -rate 5000 -time 5s flood >"$RUN_DIR/flood.out" &
	local flood=$!
	sleep 2
	check "N19 a HeNB connects during a flood" "${peer[@]}" ok
	check "N19 segwd asks for cookies" test "$(metric 'segw_ike_sa_init_total{result="cookie"}')" -gt 1000
	check "N19 few half-open SAs" test "$(metric segw_ike_sa_half_open)" -le 30
	wait "$flood" "$ping" || true
	cat "$RUN_DIR/flood.out"
	check "N19 no packet lost in the tunnel" grep -q ' 0% packet loss' "$RUN_DIR/ping.out"

	# N20: noise on both ports.
	in_ns henb python3 -I - <<-'EOF'
		import random, socket
		r, s = random.Random(1), socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
		for i in range(20000):
		    b = r.randbytes(r.randrange(0, 300))
		    if i % 3 == 0:
		        b = b"\0\0\0\0" + b
		    s.sendto(b, ("198.51.100.1", r.choice((500, 4500))))
	EOF
	check "N20 garbage doesn't stop segwd" "${peer[@]}" ok
	check "traffic" ping_core
}

libreswan() {
	export HENB=${2:-henb-0001} DPD=2s RETRANSMIT=200ms
	local id=$HENB.vendor.test old
	lsw() { timeout 20 "$LAB_DIR/libreswan/lswan.sh" "$@"; }
	"$LAB_DIR/netns-up.sh" "${1:-nat}" >/dev/null
	segwd start >/dev/null
	lsw start >/dev/null 2>&1
	check "libreswan ($HENB, ${1:-nat}) connects" lsw up
	check "one session" sessions_are 1
	check "traffic from the HeNB to the core" ping_core
	check "traffic from the core to the HeNB" ping_henb
	in_ns henb ping -i0.02 -c200 -W2 "$CORE_IP" >"$RUN_DIR/ping.out" &
	local ping=$!
	old=$(spi_in "$id")
	check "Child SA rekey" lsw rekey
	check "the Child SA is new" soon test "$(spi_in "$id")" != "$old"
	check "IKE SA rekey" lsw rekey-ike
	check "Child SA rekey under the new IKE SA" lsw rekey
	wait "$ping" || true
	check "no packet lost during three rekeys" grep -q ' 0% packet loss' "$RUN_DIR/ping.out"
	check "rekeys counted" test "$(metric 'segw_rekey_total{type="ike"}')$(metric 'segw_rekey_total{type="child"}')" = 12
	check "only the newest SAs are left" soon states_are 2
	check "the HeNB disconnects" lsw down
	check "no session is left" soon sessions_are 0
	check "no SA is left in the kernel" states_are 0

	# The HeNB loses power, comes back, and then its IKE daemon hangs.
	quiet lsw up
	kill -9 "$(cat "$RUN_DIR/libreswan/pid")"
	in_ns henb ip xfrm state flush
	in_ns henb ip xfrm policy flush
	quiet lsw start
	check "N17 the restarted HeNB replaces its old session" lsw up
	check "N17 one pair of SAs" states_are 2
	check "N17 traffic" ping_core
	kill -STOP "$(cat "$RUN_DIR/libreswan/pid")"
	check "N18 the silent HeNB is removed" soon sessions_are 0
	kill -9 "$(cat "$RUN_DIR/libreswan/pid")"
}

soak() {
	local seconds=${1:-300} conf="$RUN_DIR/henb/swanctl/swanctl.conf" pid before after
	lab nat
	sed -i -e 's/^\( *\)proposals = /\1rekey_time = 10s\n\1over_time = 5s\n\1rand_time = 1s\n&/' \
		-e 's/^\( *\)esp_proposals = /\1rekey_time = 3s\n\1life_time = 8s\n\1rand_time = 1s\n&/' "$conf"
	SWANCTL_DIR="$RUN_DIR/henb/swanctl" quiet vici --load-all
	swan up >/dev/null
	pid=$(cat "$RUN_DIR/segwd/pid")
	usage() { echo "$(metric go_goroutines) goroutines, $(awk '/VmRSS/ {print $2}' "/proc/$pid/status") kB, $(ls "/proc/$pid/fd" | wc -l) files, $(awk '/Threads/ {print $2}' "/proc/$pid/status") threads"; }
	sleep 10
	before=$(usage)
	in_ns henb ping -i0.05 -c "$((seconds * 20))" -W2 "$CORE_IP" >"$RUN_DIR/ping.out" || true
	after=$(usage)
	echo "      rekeys: $(metric 'segw_rekey_total{type="child"}') child, $(metric 'segw_rekey_total{type="ike"}') IKE"
	echo "      segwd before: $before"
	echo "      segwd after:  $after"
	tail -2 "$RUN_DIR/ping.out" | sed 's/^/      /'
	check "many rekeys" test "$(metric 'segw_rekey_total{type="child"}')" -ge $((seconds / 5))
	check "no packet lost" grep -q ' 0% packet loss' "$RUN_DIR/ping.out"
	check "still the first session" test "$(metric 'segw_ike_auth_total{result="ok"}')" = 1
	check "no SAs pile up" bash -c "((\$(ip netns exec segw ip xfrm state | grep -c ^src) <= 4))"
	check "no goroutines pile up" test "$(metric go_goroutines)" -le $((${before%% *} + 2))
	before=${before#*, }
	check "memory doesn't grow much" test "$(awk '/VmRSS/ {print $2}' "/proc/$pid/status")" -lt $((${before%% *} + 8000))
}

scale() {
	export HENB=henb-0002 INIT_RATE=1000
	lab nat
	lab_build ikepeer "$RUN_DIR/bin" ''
	swan up >/dev/null
	in_ns henb ping -i0.05 -c200 -W2 "$CORE_IP" >"$RUN_DIR/ping.out" &
	local ping=$!
	check "200 HeNBs connect, rekey and disconnect" in_ns henb "$RUN_DIR/bin/ikepeer" -pki "$PKI_DIR" -n 200 many
	cat "$RUN_DIR/check.out"
	check "all 201 were connected" test "$(metric 'segw_ike_auth_total{result="ok"}')" = 201
	check "one session is left" soon sessions_are 1
	check "one pair of SAs is left" states_are 2
	check "no policy of the others is left" bash -c "[[ \$(ip netns exec segw ip xfrm policy | grep -c 'priority 1000 ') == 3 ]]"
	wait "$ping" || true
	check "no packet lost in the first tunnel" grep -q ' 0% packet loss' "$RUN_DIR/ping.out"
}

algorithms() {
	lab nat
	local conf="$RUN_DIR/henb/swanctl/swanctl.conf" ike esp
	while read -r ike esp; do
		sed -i -e "s/^\( *proposals = \).*/\1$ike/" -e "s/^\( *esp_proposals = \).*/\1$esp/" "$conf"
		SWANCTL_DIR="$RUN_DIR/henb/swanctl" quiet vici --load-all
		check "IKE $ike, ESP $esp" swan up
		check "  traffic" ping_core
		check "  rekey" vici --rekey --child s1
		check "  traffic after the rekey" soon ping_henb
		swan down >/dev/null
	done <<-'EOF'
		aes128gcm16-prfsha256-ecp256 aes128gcm16
		aes128gcm16-prfsha256-x25519 aes128gcm16-x25519
		aes256gcm16-prfsha384-ecp384 aes256gcm16
		aes128-sha256-ecp256 aes128-sha256
		aes128gcm16-prfsha256-modp2048-ecp256 aes256gcm16-aes128gcm16-ecp256
	EOF
	check "segwd asked for another group once (N12)" test "$(metric 'segw_ike_sa_init_total{result="invalid_ke"}')" = 1
	sed -i 's/^\( *\)vips = /\1fragmentation = no\n&/' "$conf"
	SWANCTL_DIR="$RUN_DIR/henb/swanctl" quiet vici --load-all
	check "without IKE fragmentation" swan up
	check "  no fragments were used" bash -c "! tail -40 $RUN_DIR/henb/charon.log | grep -q 'EF('"
	check "  traffic" ping_core
}

# keylog: Wireshark must be able to decrypt IKE and ESP with what segwd writes.
keylog() {
	unset LAB_BIN # the usual binaries can't log keys
	export KEYLOG=1
	lab nat
	ip netns exec segw tcpdump -Z root --immediate-mode -U -ni s-out -w "$RUN_DIR/keylog.pcap" 'udp or esp' 2>/dev/null &
	local dump=$! args=() line
	sleep 0.5
	swan up >/dev/null
	quiet ping_core
	vici --rekey --ike henb >/dev/null
	sleep 0.5
	vici --rekey --child s1 >/dev/null
	quiet ping_core
	sleep 0.5
	kill "$dump" && wait "$dump" || true
	while read -r line; do args+=(-o "uat:ikev2_decryption_table:$line"); done <"$RUN_DIR/segwd/keys/ikev2_decryption_table"
	while read -r line; do args+=(-o "uat:esp_sa:$line"); done <"$RUN_DIR/segwd/keys/esp_sa"
	# frames FILTER  counts the captured packets that match after decryption
	frames() {
		tshark -r - -o esp.enable_encryption_decode:TRUE -o esp.enable_authentication_check:TRUE "${args[@]}" \
			-Y "$1" -T fields -e frame.number <"$RUN_DIR/keylog.pcap" 2>"$RUN_DIR/tshark.err" | wc -l
	}
	check "tshark reads the certificates in IKE_AUTH" test "$(frames 'isakmp.exchangetype == 35 && isakmp.cert.data')" -ge 2
	check "tshark decrypts both rekeys, the second one with the keys of the new IKE SA" test "$(frames 'isakmp.exchangetype == 36 && isakmp.nonce')" = 4
	check "tshark finds six pings and six answers inside ESP" test "$(frames 'esp && icmp.type == 8') $(frames 'esp && icmp.type == 0')" = "6 6"
	check "every ESP packet is authentic" test "$(frames esp) $(frames 'esp.icv_good == 1')" = "12 12"
	check "the metric warns" test "$(metric segw_keylog_enabled)" = 1
	unset KEYLOG
}

mkdir -p "$RUN_DIR"
trap 'echo "FAIL  the script stopped in line $LINENO: $BASH_COMMAND"' ERR
set -E
case $suite in
tunnel | security | x2 | liveness | revocation | negative | scale | algorithms | libreswan | keylog | soak) "$suite" "$@" ;;
*)
	sed -n '2,21p' "$0" | sed 's/^# \{0,1\}//' >&2
	exit 2
	;;
esac
finish
