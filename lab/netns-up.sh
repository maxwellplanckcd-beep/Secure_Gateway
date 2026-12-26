#!/usr/bin/env bash
# Creates the lab network namespaces of ARCHITECTURE.md §15.
#
# Usage: lab/netns-up.sh [nat|direct]
#   nat     (default) henb → nat → segw → core; the HeNB sits behind a NAT, so IKE moves to
#           UDP 4500 and ESP is UDP-encapsulated
#   direct  henb → segw → core; no NAT, plain ESP
#
#   henb            nat                       segw                         core
#   henb0 ───── nat-in   nat-out ───── s-out          s-core ───── c0
#   .100.2      .100.1   198.51.100.2  198.51.100.1   172.16.0.1   172.16.0.2
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
need_root "$@"

mode=${1:-nat}
case $mode in
nat | direct) ;;
*)
	echo "usage: $0 [nat|direct]" >&2
	exit 2
	;;
esac

for ns in henb nat segw core; do
	if ns_exists "$ns"; then
		echo "namespace '$ns' already exists; run lab/netns-down.sh first" >&2
		exit 1
	fi
done

namespaces=(henb segw core)
[[ $mode == nat ]] && namespaces+=(nat)
for ns in "${namespaces[@]}"; do
	ip netns add "$ns"
	ip -n "$ns" link set lo up
done

# Links
if [[ $mode == nat ]]; then
	ip link add henb0 netns henb type veth peer name nat-in netns nat
	ip link add nat-out netns nat type veth peer name s-out netns segw
else
	ip link add henb0 netns henb type veth peer name s-out netns segw
fi
ip link add s-core netns segw type veth peer name c0 netns core

# Addresses and routes
if [[ $mode == nat ]]; then
	ip -n henb addr add "$HENB_NAT_IP/24" dev henb0
	ip -n nat addr add "$NAT_IN_IP/24" dev nat-in
	ip -n nat addr add "$NAT_OUT_IP/24" dev nat-out
	ip -n henb link set henb0 up
	ip -n nat link set nat-in up
	ip -n nat link set nat-out up
	ip -n henb route add default via "$NAT_IN_IP"
	ip netns exec nat sysctl -qw net.ipv4.ip_forward=1
	# Source NAT towards the SeGW. "random" picks a random source port, so flushing the
	# conntrack table (conntrack -F) gives the HeNB a new NAT port: the NAT rebinding test.
	# Inner addresses stay as they are, so that tests can send forged packets from here.
	ip netns exec nat nft -f - <<-EOF
		table ip lab_nat {
			chain postrouting {
				type nat hook postrouting priority srcnat; policy accept;
				oifname "nat-out" ip saddr != $INNER_POOL masquerade random
			}
		}
	EOF
else
	ip -n henb addr add "$HENB_DIRECT_IP/24" dev henb0
	ip -n henb link set henb0 up
fi

ip -n segw addr add "$SEGW_OUT_IP/24" dev s-out
ip -n segw addr add "$SEGW_CORE_IP/24" dev s-core
ip -n segw link set s-out up
ip -n segw link set s-core up
ip netns exec segw sysctl -qw net.ipv4.ip_forward=1
# Without a route to the inner pool, packets from the core towards a HeNB fail the route
# lookup before the IPsec policy is consulted (ARCHITECTURE.md §8.3).
ip -n segw route add "$INNER_POOL" dev s-out

ip -n core addr add "$CORE_IP/24" dev c0
ip -n core link set c0 up
ip -n core route add "$INNER_POOL" via "$SEGW_CORE_IP"

# No IPv6 in v1; keep the captures free of IPv6 noise.
for ns in "${namespaces[@]}"; do
	ip netns exec "$ns" sysctl -qw net.ipv6.conf.all.disable_ipv6=1
done

# Smoke test: the HeNB reaches the SeGW outer address, the core reaches the SeGW.
ip netns exec henb ping -c1 -W2 "$SEGW_OUT_IP" >/dev/null
ip netns exec core ping -c1 -W2 "$SEGW_CORE_IP" >/dev/null
echo "lab is up ($mode): namespaces ${namespaces[*]}"
