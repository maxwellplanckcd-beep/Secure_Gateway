# Part of test-release.sh (SHARED=yes), not run directly: a SeGW on a machine with other tasks.
#
#   guest (192.168.77.2, like an OpenVPN client) ── [ machine ] ── core and the outside, one interface

# --- The other tasks: a web server, a guest whose packets are forwarded, and a program that puts
# its own chain at the top of iptables and drops what it doesn't know
vm 'cat >others.sh' <<-'SH'
	set -e
	if ! ip netns list | grep -q guest; then
		sysctl -qw net.ipv4.ip_forward=1
		ip netns add guest
		ip link add v0 type veth peer name v1 netns guest
		ip addr add 192.168.77.1/24 dev v0
		ip link set v0 up
		ip -n guest addr add 192.168.77.2/24 dev v1
		ip -n guest link set v1 up
		ip -n guest route add default via 192.168.77.1
		systemd-run --quiet --unit=web python3 -m http.server 3306 --directory /usr/share/doc
	fi
	iptables -N OTHER_APP 2>/dev/null || iptables -F OTHER_APP
	iptables -A OTHER_APP -s 192.168.77.0/24 -d 172.16.0.0/24 -j RETURN
	iptables -A OTHER_APP -s 172.16.0.0/24 -d 192.168.77.0/24 -j RETURN
	iptables -A OTHER_APP -j DROP
	iptables -D FORWARD -j OTHER_APP 2>/dev/null || true
	iptables -I FORWARD -j OTHER_APP
SH
vm sudo bash others.sh
guest() { vm "sudo ip netns exec guest ping -c2 -i0.2 -W1 $CORE_IP"; }
from_core() { ip netns exec core ping -c2 -i0.2 -W1 192.168.77.2; }
web() { ip netns exec nat curl -sS --noproxy '*' -m3 -o /dev/null "http://$SEGW_OUT_IP:3306/"; }
others_work() {
	check "$1: the guest reaches the core" guest
	check "$1: the core reaches the guest" from_core
	check "$1: the web server answers" soon web
	check "$1: SSH from the outside works" soon outside_ssh true
}
others_work "before"

# --- Installation, while somebody is logged in from the outside
vm "sed -i 's/^ONE_INTERFACE=.*/ONE_INTERFACE=\"no\"/' $p/segw.conf"
check "the core behind the same interface needs ONE_INTERFACE" prints "see ONE_INTERFACE" vm "sudo ./$p/install.sh $p/segw.conf"
conf "$outer"
check "nothing was changed so far" vm "! test -e /etc/segw && ! test -e /usr/local/bin/segwd"
# Like a real server, the machine has been running for a while: the timer's first run is due at once.
vm "while test \$(cut -d. -f1 /proc/uptime) -lt 70; do sleep 1; done"
check "the installation works" outside_ssh "sudo ./$p/install.sh $p/segw.conf"
((fail == 0)) || { vm sudo journalctl -b -u segwd -u segw-net -n 30 --no-pager; exit 1; }
vm sudo /usr/local/libexec/segw-net check | sed 's/^/      /' || true
check "all checks are ok (except NTP, which is missing here)" usable
others_work "after the installation"

henb start >/dev/null
check "the HeNB connects" henb up
inner=$(vm sudo segwctl sessions | grep -o '10\.200\.0\.[0-9]*' | head -1)
ping_henb() { ip netns exec core ping -c3 -i0.2 -W1 "$inner"; }
check "traffic from the HeNB to the core" ping_core
check "traffic from the core to the HeNB ($inner)" ping_henb
check "a phone packet of 1,402 bytes fits" ip netns exec henb ping -c2 -i0.2 -W1 -M do -s 1410 "$CORE_IP"
others_work "with a tunnel"
sleep 1
redirects() { ip netns exec core timeout 5 tcpdump -Z root --immediate-mode -c1 -lnni c0 'icmp[icmptype] = icmp-redirect' 2>/dev/null & local d=$!; sleep 0.5; ping_henb >/dev/null; ping_core >/dev/null; wait $d; }
check "the machine doesn't tell the core to go around it" not redirects

# --- The other program starts again and puts its chain first
vm sudo systemctl stop segw-net-watch.timer
vm sudo bash others.sh
check "test of the test: the other program's chain stops the tunnel's traffic" not ping_core
vm sudo systemctl start segw-net-watch.timer
minute() { local n; for n in $(seq 75); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; "$@"; }
check "the timer repairs it" minute ping_core
check "  and says so in the log" prints "another program changed" vm sudo journalctl -u segw-net-watch -o cat
check "  without leaving rules behind" vm "test \$(sudo iptables -S FORWARD | grep -c segw) = 4"
check "  and stays quiet otherwise" vm "sudo systemctl start segw-net-watch && sudo systemctl start segw-net-watch && test \$(sudo journalctl -u segw-net-watch -o cat | wc -l) = 1"
others_work "after that"

# --- Unencrypted packets with the address of a HeNB
ip -n nat addr add 10.200.0.77/32 dev lo
ip -n nat route add "$CORE_NET" via "$SEGW_OUT_IP"
spoof=(ip netns exec nat ping -c2 -i0.2 -W1 -I 10.200.0.77 "$CORE_IP")
vm sudo systemctl stop segw-net-watch.timer
vm sudo iptables -I FORWARD -s 10.200.0.77 -j ACCEPT # as if the other program allowed it
check "test of the test: pings from the tunnel are seen in the core" reaches_core ping_core
check "unencrypted packets don't reach the core" not reaches_core "${spoof[@]}"
vm sudo ip xfrm policy flush
check "  the packet filter alone stops them too" not reaches_core "${spoof[@]}"
vm sudo nft delete table inet segw
check "  test of the test: without both, they arrive" reaches_core "${spoof[@]}"
vm sudo iptables -D FORWARD -s 10.200.0.77 -j ACCEPT

# --- Reboot. The other program starts after the SeGW.
boot=$(vm cat /proc/sys/kernel/random/boot_id)
vm sudo systemctl reboot >/dev/null 2>&1 || true
rebooted() { local now; now=$(vm cat /proc/sys/kernel/random/boot_id) && [[ $now != "$boot" ]]; }
check "the machine starts again" soon rebooted
check "segwd starts by itself and everything is in place" soon usable
vm sudo bash others.sh
henb stop >/dev/null
henb start >/dev/null
check "the HeNB connects again" soon henb up
check "traffic, a minute later at most" minute ping_core
others_work "after a reboot"

# --- A core without a route: it looks for the HeNBs in its own network
ip -n core route replace "$INNER_POOL" dev c0
check "test of the test: without a route in the core, nothing comes back" not ping_core
vm "sed -i 's/^ANSWER_ARP=\"no\"/ANSWER_ARP=\"yes\"/' $p/segw.conf"
check "ANSWER_ARP can be switched on" vm "sudo ./$p/install.sh $p/segw.conf"
check "  all checks are ok" usable
henb stop >/dev/null
henb start >/dev/null
check "  the HeNB connects" soon henb up
inner=$(vm sudo segwctl sessions | grep -o '10\.200\.0\.[0-9]*' | head -1)
check "  traffic from the HeNB to the core" minute ping_core
check "  traffic from the core to the HeNB ($inner)" ping_henb
check "  the SeGW answers for nobody else" not ip netns exec core arping -c2 -w2 -I c0 172.16.0.77
check "  test of the test: arping works" ip netns exec core arping -c2 -w2 -I c0 "$inner"
others_work "with ANSWER_ARP"
check "a reload keeps it" vm "sudo systemctl reload segw-net"
check "  traffic" ping_henb
x2_tests
others_work "with X2"
check "X2 has its own rule in front of the other program's" vm "test \$(sudo iptables -S FORWARD | grep -c segw) = 5"
vm "sed -i 's/^X2_HENBS=.*/X2_HENBS=\"\"/' $p/segw.conf"
check "X2 can be switched off" vm "sudo ./$p/install.sh $p/segw.conf && test \$(sudo iptables -S FORWARD | grep -c segw) = 4 && ! sudo nft list table inet segw | grep -E '36422|2152'"
vm "sed -i 's/^\(CORE_NETS=.*\)172\.16\.0\.3/\1172.16.0.4/' $p/segw.conf"
check "a changed CORE_NETS replaces the old rules" vm "sudo ./$p/install.sh $p/segw.conf && sudo iptables -S FORWARD >fw && test \$(grep -c segw fw) = 4 && test \$(grep -c 172.16.0.4 fw) = 2 && ! grep -F 172.16.0.3 fw"
vm "sed -i -e 's/^\(CORE_NETS=.*\)172\.16\.0\.4/\1172.16.0.3/' -e 's/^ANSWER_ARP=\"yes\"/ANSWER_ARP=\"no\"/' $p/segw.conf"
check "ANSWER_ARP can be switched off" vm "sudo ./$p/install.sh $p/segw.conf && ! ip link show segw0 2>/dev/null && test -z \"\$(ip neigh show proxy)\""
vm "sed -i 's/^ANSWER_ARP=\"no\"/ANSWER_ARP=\"yes\"/' $p/segw.conf && sudo ./$p/install.sh $p/segw.conf" >/dev/null

# --- Another SeGW on the same ports, then removal
vm "printf '[Service]\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n' | sudo tee /etc/systemd/system/strongswan.service >/dev/null; sudo systemctl enable --quiet strongswan"
check "check warns about another IPsec program" prints "FAIL  no other IPsec program" vm sudo /usr/local/libexec/segw-net check
check "an upgrade works" vm "sudo ./$p/install.sh"
check "no warnings in segwd's log, except the clock" vm "! sudo journalctl -u segwd -u segw-net -o cat | grep '\"level\":\"\(ERROR\|WARN\)\"' | grep -v 'clock\|IKE_AUTH refused'"
check "uninstall works" vm "sudo ./$p/uninstall.sh --purge"
check "  nothing of it is left" vm "! ls -d /usr/local/bin/segw* /etc/segw /var/lib/segw /etc/systemd/system/segw* /etc/systemd/system/*/segw* 2>/dev/null && test -z \"\$(sudo ip xfrm policy)\" && ! sudo nft list table inet segw 2>/dev/null && ! sudo iptables -S | grep segw && ! ip link show segw0 2>/dev/null && test -z \"\$(ip neigh show proxy)\" && ! id segw 2>/dev/null"
others_work "after the removal"
vm sudo systemctl poweroff >/dev/null 2>&1 || true
echo "$pass passed, $fail failed"
((fail == 0))
