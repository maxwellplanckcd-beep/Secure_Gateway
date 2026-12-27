# Shared settings for the lab scripts. Sourced by them, not run directly.
# Topology and addresses: ARCHITECTURE.md §15.
set -euo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$LAB_DIR/.." && pwd)"
PKI_DIR="${LAB_PKI:-$REPO_DIR/lab/pki}"         # written by: go run ./cmd/mkpki -out lab/pki
OUT_DIR="${LAB_OUT:-$REPO_DIR/testdata/ref}"   # captures and reference logs
RUN_DIR=/run/segw-lab                           # sockets, logs, runtime copies of keys (root only)

# Addresses (ARCHITECTURE.md §15)
HENB_NAT_IP=192.168.100.2     # HeNB behind the NAT
NAT_IN_IP=192.168.100.1
HENB2_IP=192.168.101.2        # second HeNB, behind the same NAT (second_henb)
NAT_IN2_IP=192.168.101.1
NAT_OUT_IP=198.51.100.2       # the HeNB's public address as the SeGW sees it
HENB_DIRECT_IP=198.51.100.10  # HeNB without NAT
SEGW_OUT_IP=198.51.100.1      # SeGW outer address
SEGW_CORE_IP=172.16.0.1
CORE_IP=172.16.0.2
CORE_NET=172.16.0.0/24
INNER_POOL=10.200.0.0/24      # inner addresses handed to HeNBs

# The laptop exports *_proxy variables pointing at 127.0.0.1. Inside a namespace that is
# the namespace's own loopback, so anything that honours them would fail. Never pass them on.
unset http_proxy https_proxy all_proxy no_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY

# need_root re-runs the calling script with sudo unless it already runs as root.
# sudo clears the environment, so the lab's own settings are passed on explicitly.
# Call it as: need_root "$@"
need_root() {
	if [[ $EUID -ne 0 ]]; then
		local keep=() v
		for v in HENB HENB_ID SEGW_ID LAB_PKI LAB_OUT LAB_BIN REVOCATION REFRESH DPD RETRANSMIT REAUTH INIT_RATE KEYLOG X2; do
			[[ -n ${!v:-} ]] && keep+=("$v=${!v}")
		done
		exec sudo -- env "${keep[@]}" "$0" "$@"
	fi
}

# user_mkdir DIR creates DIR (with parents) owned by the user who ran sudo, not by root,
# so folders inside the repository stay yours.
user_mkdir() {
	if [[ -n ${SUDO_USER:-} ]]; then
		runuser -u "$SUDO_USER" -- mkdir -p "$1"
	else
		mkdir -p "$1"
	fi
}

# ns_exists NAME succeeds if the lab namespace NAME exists.
ns_exists() {
	ip netns list | awk '{print $1}' | grep -qx "$1"
}

# second_henb adds the namespace henb2, a second HeNB behind the NAT of netns-up.sh nat.
second_henb() {
	ip netns add henb2
	ip link add henb0 netns henb2 type veth peer name nat-in2 netns nat
	ip -n henb2 addr add "$HENB2_IP/24" dev henb0
	ip -n nat addr add "$NAT_IN2_IP/24" dev nat-in2
	ip -n henb2 link set lo up
	ip -n henb2 link set henb0 up
	ip -n nat link set nat-in2 up
	ip -n henb2 route add default via "$NAT_IN2_IP"
	ip netns exec henb2 sysctl -qw net.ipv6.conf.all.disable_ipv6=1
}

# lab_build COMMAND DIR TAGS builds cmd/COMMAND into DIR, or takes it from LAB_BIN if that is
# set. Under sudo it builds as the user, so that Go's cache stays yours.
lab_build() {
	mkdir -p "$2"
	if [[ -n ${LAB_BIN:-} ]]; then
		install -m 0755 "$LAB_BIN/$1" "$2/$1"
		return
	fi
	local tmp go=(go build -tags "$3" -o)
	if [[ -n ${SUDO_USER:-} ]]; then
		tmp=$(runuser -u "$SUDO_USER" -- mktemp -d)
		runuser -l "$SUDO_USER" -c "cd '$REPO_DIR' && go build -tags '$3' -o '$tmp/$1' ./cmd/$1"
	else
		tmp=$(mktemp -d)
		(cd "$REPO_DIR" && "${go[@]}" "$tmp/$1" "./cmd/$1")
	fi
	install -m 0755 "$tmp/$1" "$2/$1"
	rm -rf "$tmp"
}
