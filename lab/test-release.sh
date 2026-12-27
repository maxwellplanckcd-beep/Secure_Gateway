#!/usr/bin/env bash
# Installs a release package on a fresh virtual machine and uses it: strongSwan as the HeNB,
# with certificates from segw-pki, connects through a NAT; then reboot, upgrade, uninstall.
#
# Usage: lab/rootless.sh lab/test-release.sh IMAGE PACKAGE [FOLDER]
#   IMAGE    a cloud image (qcow2) of the distribution, e.g. Fedora Cloud or Debian genericcloud
#   PACKAGE  dist/segw-VERSION-linux-amd64.tar.gz
#   FOLDER   .deb or .rpm files to install first, if the image has no nft
#
# SEGW_ID=198.51.100.1 (default) tests a SeGW known by its fixed address, SEGW_ID=segw.example.net
# one known by its name.
#
# SHARED=yes tests a machine that isn't only a SeGW: one network interface for both sides, other
# services that must keep working, and an iptables chain that drops what it doesn't know. The
# image needs iptables and python3.
#
# Needs /dev/kvm, qemu and genisoimage. The image isn't changed. The virtual machine takes the
# place of the namespace segw, and has no access to the internet.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
image=$(readlink -f "${1:?image}") package=$(readlink -f "${2:?package}")
extra=${3:+$(readlink -f "$3")}
[[ $EUID == 0 ]] || { echo "run it with lab/rootless.sh in front" >&2; exit 1; }
name=${SEGW_ID:-$SEGW_OUT_IP} henb=0001.henb.example.net henb2=0002.henb.example.net shared=${SHARED:-no}
work=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$work"' EXIT

pass=0 fail=0
check() { # TEXT COMMAND...
	local text=$1 out
	shift
	if out=$("$@" 2>&1); then pass=$((pass + 1)); echo "ok    $text"; else fail=$((fail + 1)); echo "FAIL  $text"; tail -15 <<<"$out" | sed 's/^/      | /'; fi
}
not() { ! "$@"; }
prints() { local want=$1 out; shift; out=$("$@" 2>&1) || true; grep -q -- "$want" <<<"$out" || { echo "$out"; return 1; }; }
soon() { local n; for n in $(seq 60); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; "$@"; }

# --- Certificates and package, as INSTALL.md says
tar -C "$work" -xzf "$package"
pkg=$(echo "$work"/segw-*)
cd "$work"
export SEGW_PKI_PASS=only-a-test
{ "$pkg/segw-pki" init && "$pkg/segw-pki" segw $name && "$pkg/segw-pki" henb $henb && "$pkg/segw-pki" henb $henb2; } >/dev/null
cp pki/segw/* "$pkg/"

# sswan.sh expects the file names of the lab's own PKI.
export LAB_PKI=$work/henb-pki HENB=$henb HENB_ID=$henb SEGW_ID=$name
mkdir "$LAB_PKI"
cp pki/henb/$henb/$henb.{crt,key} pki/henb/$henb2/$henb2.{crt,key} "$LAB_PKI/"
cp pki/henb/$henb/segw-ca.crt "$LAB_PKI/operator-root.crt"
for ca in vendor-root vendor-int long-int-{1..4}; do cp pki/ca/henb-ca.crt "$LAB_PKI/$ca.crt"; done

# --- The lab, with a virtual machine as the SeGW
"$LAB_DIR/netns-up.sh" nat >/dev/null
sw() { ip -n segw "$@"; }
sw addr flush dev s-out
sw addr flush dev s-core
for n in out core; do
	sw link add "br-$n" type bridge
	sw tuntap add "tap-$n" mode tap
	for i in "s-$n" "tap-$n"; do sw link set "$i" master "br-$n"; done
	for i in "tap-$n" "br-$n"; do sw link set "$i" up; done
done
outer_addresses="\"$SEGW_OUT_IP/24\"" core_addresses="\"$SEGW_CORE_IP/24\""
if [[ $shared == yes ]]; then # the core is on the outer side too
	sw link set s-core master br-out
	outer_addresses+=", $core_addresses" core_addresses=
	ip -n core route add 192.168.77.0/24 via "$SEGW_CORE_IP"
fi
ssh-keygen -q -t ed25519 -N '' -f "$work/key"
cat >"$work/user-data" <<-YAML
	#cloud-config
	users:
	  - name: tester
	    sudo: ALL=(ALL) NOPASSWD:ALL
	    shell: /bin/bash
	    ssh_authorized_keys: ["$(cat "$work/key.pub")"]
YAML
printf 'instance-id: segw-test\nlocal-hostname: segw\n' >"$work/meta-data"
cat >"$work/network-config" <<-YAML
	version: 2
	ethernets:
	  mgmt: { match: { macaddress: "52:54:00:00:00:01" }, dhcp4: true }
	  outer: { match: { macaddress: "52:54:00:00:00:02" }, addresses: [$outer_addresses] }
	  core: { match: { macaddress: "52:54:00:00:00:03" }, addresses: [$core_addresses], optional: true }
YAML
genisoimage -quiet -output "$work/seed.iso" -volid cidata -joliet -rock "$work"/{user-data,meta-data,network-config}
qemu-img create -q -f qcow2 -b "$image" -F qcow2 "$work/disk.qcow2"
ip netns exec segw qemu-kvm -machine q35 -cpu host -smp 2 -m 1536 -display none -serial "file:$work/console" \
	-drive "file=$work/disk.qcow2,if=virtio" -drive "file=$work/seed.iso,if=virtio,media=cdrom,readonly=on" \
	-netdev user,id=mgmt,hostfwd=tcp:127.0.0.1:2222-:22 -device virtio-net-pci,netdev=mgmt,mac=52:54:00:00:00:01 \
	-netdev tap,id=out,ifname=tap-out,script=no,downscript=no -device virtio-net-pci,netdev=out,mac=52:54:00:00:00:02 \
	-netdev tap,id=core,ifname=tap-core,script=no,downscript=no -device virtio-net-pci,netdev=core,mac=52:54:00:00:00:03 &
opts=(-F none -i "$work/key" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=3 -o ServerAliveInterval=3)
vm() { ip netns exec segw ssh "${opts[@]}" -p 2222 tester@127.0.0.1 "$@"; }
ping_core() { ip netns exec henb ping -c3 -i0.2 -W1 "$CORE_IP"; }
# reaches_core COMMAND...  succeeds if a ping request arrives in the core while the command runs
reaches_core() {
	ip netns exec core timeout 4 tcpdump -Z root --immediate-mode -c1 -lnni c0 'icmp[icmptype] = icmp-echo' >"$work/core.txt" 2>/dev/null &
	local dump=$!
	sleep 0.5
	"$@" >/dev/null 2>&1 || true
	wait "$dump"
}
outside_ssh() { ip netns exec nat ssh "${opts[@]}" "tester@$SEGW_OUT_IP" "$@"; }
henb() { "$LAB_DIR/strongswan/sswan.sh" henb "$@"; }
henb2() { HENB=$henb2 HENB_ID=$henb2 "$LAB_DIR/strongswan/sswan.sh" henb2 "$@"; }

# x2_tests: X2_HENBS is switched on, and two HeNBs reach each other, but only for X2.
x2_tests() {
	local tool="$LAB_DIR/tools/x2.py" a b
	address_of() { vm sudo segwctl sessions | awk -v id="$1" '$1 == id {print $2}'; }
	x2() { ip netns exec henb python3 -I "$tool" ask "$a" "$b" "$@"; }
	x2_back() { ip netns exec henb2 python3 -I "$tool" ask "$b" "$a" "$@"; }
	not_seen() { ! x2 "$@" && ! grep -q " $2 [0-9]*$" "$work/x2-b.txt"; }
	vm "sed -i 's/^X2_HENBS=.*/X2_HENBS=\"*.henb.example.net\"/' $p/segw.conf"
	check "X2_HENBS can be set" vm "sudo ./$p/install.sh $p/segw.conf"
	check "  all checks are ok" usable
	second_henb
	henb stop >/dev/null
	REMOTE_TS=0.0.0.0/0 henb start >/dev/null
	REMOTE_TS=0.0.0.0/0 henb2 start >/dev/null
	check "  two HeNBs connect" eval 'soon henb up && soon henb2 up'
	a=$(address_of $henb) b=$(address_of $henb2)
	ip netns exec henb python3 -I "$tool" serve "$a" "$work/x2-a.txt" &
	ip netns exec henb2 python3 -I "$tool" serve "$b" "$work/x2-b.txt" &
	soon grep -q ready "$work/x2-a.txt" && soon grep -q ready "$work/x2-b.txt"
	check "  X2AP in both directions ($a, $b)" eval 'x2 sctp 36422 36422 && x2_back sctp 36422 36422'
	check "  GTP-U in both directions, also in fragments" eval 'x2 udp 2152 2153 && x2_back udp 2152 2153 && x2 udp 2152 2153 3000'
	check "  nothing else" eval 'not_seen udp 161 2152 && not_seen sctp 36412 36422 && ! ip netns exec henb ping -c1 -W1 "$b"'
	check "  both reach the core" eval 'ping_core && ip netns exec henb2 ping -c3 -i0.2 -W1 "$CORE_IP"'
}

soon vm true 2>/dev/null || { tail -30 "$work/console"; exit 1; }
vm sudo cloud-init status --wait >/dev/null || true
vm '. /etc/os-release; echo "=== $PRETTY_NAME, kernel $(uname -r), SELinux: $(getenforce 2>/dev/null || echo none)"'
outer=$(vm ip -4 -o addr show | awk -v a="$SEGW_OUT_IP/24" '$4 == a {print $2}')
check "the virtual machine has its addresses" test -n "$outer"
tar -C "$work" -cf - "$(basename "$pkg")" | vm tar xf -
p=$(basename "$pkg")
conf() { # OUTER_IF [SSH_OUTSIDE]: writes segw.conf from the example, as a person would edit it
	vm "cd $p && sed -e 's/^ONE_INTERFACE=\"no\"/ONE_INTERFACE=\"$shared\"/' -e 's/^OTHER_SERVICES=\"no\"/OTHER_SERVICES=\"$shared\"/' -e 's/^SEGW_NAME=[^ ]*/SEGW_NAME=\"$name\"/' -e 's/^OUTER_IF=.*/OUTER_IF=\"$1\"/' -e 's/^SSH_OUTSIDE=.*/SSH_OUTSIDE=\"${2:-no}\"/' segw.conf.example >segw.conf"
}

usable() { # everything ok; the clock may differ, since there is no NTP server here
	local out
	out=$(vm sudo /usr/local/libexec/segw-net check) || true
	[[ $(grep -c '^ok' <<<"$out") -ge 8 && -z $(grep '^FAIL' <<<"$out" | grep -v clock) ]] || { echo "$out"; return 1; }
}

# --- Mistakes must be found before anything is changed
if ! vm "sudo sh -c 'command -v nft'" >/dev/null; then
	check "without nft, the installer says what to do" prints "Try: sudo .* install nftables" vm "sudo ./$p/install.sh"
	tar -C "$extra" -cf - . | vm 'mkdir extra && tar xf - -C extra'
	vm 'cd extra && if command -v dpkg; then sudo dpkg -i ./*.deb; else sudo rpm -U --replacepkgs --oldpackage ./*.rpm; fi' >"$work/extra.log" 2>&1 || cat "$work/extra.log"
fi
check "upgrade without an installation is refused" prints "nothing is installed yet" vm "sudo ./$p/install.sh"
conf "$outer"
vm "sed -i 's/^SEGW_NAME=[^ ]*/SEGW_NAME=\"198.51.100.9\"/' $p/segw.conf"
check "a SeGW address that isn't OUTER_IP is refused" prints "they must be the same" vm "sudo ./$p/install.sh $p/segw.conf"
conf eth77
check "a wrong interface is refused" prints "eth77 doesn't have the address" vm "sudo ./$p/install.sh $p/segw.conf"
conf "$outer"
if [[ $shared == yes ]]; then
	source "$LAB_DIR/test-release-shared.sh"
	exit
fi
soon outside_ssh true 2>/dev/null || true
outside_ssh sleep 15 &
sleep 2
check "it doesn't lock out somebody who uses SSH from the outside" prints "would lock them out" vm "sudo ./$p/install.sh $p/segw.conf"
kill $! && wait $! 2>/dev/null || true
vm "sudo pkill -x sleep" || true
check "  and nothing was changed" vm "! test -e /etc/segw && ! test -e /usr/local/bin/segwd"

# --- Installation
check "the installation works" vm "sudo ./$p/install.sh $p/segw.conf"
((fail == 0)) || { vm sudo journalctl -b -u segwd -u segw-net -n 30 --no-pager; exit 1; }
echo "--- segw-net check:"
vm sudo /usr/local/libexec/segw-net check | sed 's/^/      /' || true
check "all checks are ok (except NTP, which is missing here)" usable
check "segwd doesn't run as root" vm "test \"\$(ps -o user= -C segwd)\" = segw"
check "the private key can't be read by others" vm "test \"\$(sudo stat -c '%a %U %G' /etc/segw/segw.key)\" = '640 root segw'"

henb start >/dev/null
check "a HeNB with a certificate from segw-pki connects" henb up
check "the SeGW identified itself as $name" prints "remote '$name'" henb status
check "traffic reaches the core" ping_core
check "  but only the addresses in CORE_NETS" prints "remote 172.16.0.2/32" henb status
check "segwctl works without options" prints "$henb" vm sudo segwctl sessions
check "a phone packet of 1,402 bytes fits, with GTP-U and behind a NAT" ip netns exec henb ping -c2 -i0.2 -W1 -M do -s 1410 "$CORE_IP"
check "SSH from the outside is blocked" not outside_ssh true
ip -n nat route add "$CORE_NET" via "$SEGW_OUT_IP"
check "test of the test: pings from the tunnel are seen in the core" reaches_core ping_core
plain=(ip netns exec nat ping -c2 -i0.2 -W1 "$CORE_IP")
check "unencrypted packets don't reach the core" not reaches_core "${plain[@]}"
vm sudo ip xfrm policy flush # as if segwd had failed completely
check "  the packet filter alone stops them too" not reaches_core "${plain[@]}"
vm sudo nft delete table inet segw
check "  test of the test: without both, they arrive" reaches_core "${plain[@]}"
vm "sudo systemctl restart segw-net segwd"
henb stop >/dev/null
henb start >/dev/null
check "after a restart the HeNB connects" soon henb up
vm sudo ip route replace unreachable "$INNER_POOL"
check "test of the test: with a broken route, nothing comes back" not ping_core
vm sudo systemctl reload segw-net
check "a reload repairs it, and the HeNB stays connected" ping_core
check "deny disconnects the HeNB" vm sudo segwctl deny $henb
check "  and keeps it out" not henb up
check "allow lets it in again" vm sudo segwctl allow $henb
check "  and it connects" henb up

# --- Reboot
boot=$(vm cat /proc/sys/kernel/random/boot_id)
vm sudo systemctl reboot >/dev/null 2>&1 || true
rebooted() { local now; now=$(vm cat /proc/sys/kernel/random/boot_id) && [[ $now != "$boot" ]]; }
check "the machine starts again" soon rebooted
check "segwd starts by itself and everything is in place" soon usable
henb stop >/dev/null
henb start >/dev/null
check "the HeNB connects again" soon henb up
check "traffic" ping_core

# --- Upgrade, new settings
vm "sudo sed -i 's/\"static\": {}/\"static\": { \"$henb\": \"10.200.0.42\" }/' /etc/segw/segwd.json"
check "an upgrade works" vm "sudo ./$p/install.sh"
check "  and keeps my changes to segwd.json" vm sudo grep -q 10.200.0.42 /etc/segw/segwd.json
henb stop >/dev/null
henb start >/dev/null
check "  the HeNB gets its fixed address" prints 10.200.0.42 henb up
check "  traffic" ping_core
conf "$outer" yes
check "new settings work" vm "sudo ./$p/install.sh $p/segw.conf"
check "  and the old file is kept" vm "sudo sh -c 'grep -q 10.200.0.42 /etc/segw/segwd.json.2*'"
check "  SSH from the outside is open now" outside_ssh true
check "a crash is repaired" vm 'sudo pkill -9 -x segwd; sleep 3; systemctl is-active segwd'

# --- A core without a route to the HeNBs
ip -n core route replace "$INNER_POOL" dev c0
henb stop >/dev/null
henb start >/dev/null
soon henb up >/dev/null || true
check "test of the test: without a route in the core, nothing comes back" not ping_core
vm "sed -i 's/^ANSWER_ARP=\"no\"/ANSWER_ARP=\"yes\"/' $p/segw.conf"
check "ANSWER_ARP can be switched on" vm "sudo ./$p/install.sh $p/segw.conf"
henb stop >/dev/null
henb start >/dev/null
check "  the HeNB connects" soon henb up
check "  traffic" ping_core
x2_tests

# --- What the system thinks
if [[ $(vm getenforce 2>/dev/null) == Enforcing ]]; then
	check "SELinux has nothing to complain about" vm "! sudo journalctl -b -o cat | grep 'avc:.*denied.*segw'"
fi
if vm 'command -v chronyc && sudo modprobe ptp_kvm && test -e /dev/ptp0' >/dev/null 2>&1; then # the host's clock instead of NTP
	vm 'f=$(ls /etc/chrony.conf /etc/chrony/chrony.conf 2>/dev/null | head -1); echo "refclock PHC /dev/ptp0 poll 0" | sudo tee -a $f >/dev/null; sudo systemctl restart chronyd 2>/dev/null || sudo systemctl restart chrony'
	check "with a synchronised clock, every check is ok" soon vm sudo /usr/local/libexec/segw-net check
	check "  and the health is ok" prints '"status": "ok"' vm sudo segwctl health
fi
check "no warnings in segwd's log, except the clock" vm "! sudo journalctl -u segwd -u segw-net -o cat | grep '\"level\":\"\(ERROR\|WARN\)\"' | grep -v 'clock\|IKE_AUTH refused'"

# --- Removal
check "uninstall works" vm "sudo ./$p/uninstall.sh --purge"
check "  no program, unit, rule, policy or user is left" vm "! ls -d /usr/local/bin/segw* /etc/segw /var/lib/segw /etc/systemd/system/segw* 2>/dev/null && test -z \"\$(sudo ip xfrm policy)\" && ! sudo nft list table inet segw 2>/dev/null && ! id segw 2>/dev/null"
vm sudo systemctl poweroff >/dev/null 2>&1 || true

echo "$pass passed, $fail failed"
((fail == 0))
