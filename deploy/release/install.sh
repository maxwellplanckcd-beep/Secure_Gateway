#!/usr/bin/env bash
# Installs the HeNB Security Gateway on this machine (Linux with systemd). See INSTALL.md.
#
#   sudo ./install.sh segw.conf    first installation, or new settings: writes the configuration
#   sudo ./install.sh              upgrade: replaces the programs, keeps the configuration
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
die() { echo "install.sh: $*" >&2; exit 1; }
[[ $EUID == 0 ]] || die "run it with sudo"
[[ -d /run/systemd/system ]] || die "this machine doesn't run systemd"
missing=()
for c in ip nft sysctl modprobe ss; do command -v "$c" >/dev/null || missing+=("$c"); done
if ((${#missing[@]})); then
	hint="install nftables, iproute2 and procps"
	command -v apt-get >/dev/null && hint="sudo apt install nftables iproute2 procps kmod"
	command -v dnf >/dev/null && hint="sudo dnf install nftables iproute procps-ng kmod"
	die "missing programs: ${missing[*]}. Try: $hint"
fi
"$here/bin/segwd" -version >/dev/null 2>&1 || die "bin/segwd doesn't run here; is this the package for $(uname -m)?"
[[ $# -le 1 ]] || die "usage: install.sh [segw.conf]"
if [[ $# == 0 && ! -f /etc/segw/segwd.json ]]; then
	die "nothing is installed yet: copy segw.conf.example to segw.conf, edit it, and run: sudo ./install.sh segw.conf"
fi

# --- Check everything before changing anything
if [[ $# == 1 ]]; then
	conf=$(readlink -f "$1")
	[[ -f $conf ]] || die "$1 not found"
	SEGW_NAME='' SEGW_CERT='' SEGW_KEY='' SEGW_CHAIN='' HENB_CAS='' HENB_NAMES='' OUTER_IF='' OUTER_IP='' CORE_NETS='' POOL='' SSH_OUTSIDE=no ONE_INTERFACE=no OTHER_SERVICES=no ANSWER_ARP=no X2_HENBS=''
	. "$conf"
	for v in SEGW_NAME SEGW_CERT SEGW_KEY HENB_CAS HENB_NAMES OUTER_IF OUTER_IP CORE_NETS POOL; do
		[[ -n ${!v} ]] || die "$1: $v is empty"
		# These values end up in JSON, nft and shell files.
		[[ ${!v} =~ ^[A-Za-z0-9\ ._/:*@-]+$ ]] || die "$1: $v contains a character that isn't allowed"
	done
	[[ $X2_HENBS =~ ^[A-Za-z0-9\ ._*-]*$ ]] || die "$1: X2_HENBS contains a character that isn't allowed"
	for v in SSH_OUTSIDE ONE_INTERFACE OTHER_SERVICES ANSWER_ARP; do
		[[ ${!v} == yes || ${!v} == no ]] || die "$1: $v must be yes or no"
	done
	[[ $ANSWER_ARP == no || ${POOL#*/} -ge 20 ]] || die "$1: ANSWER_ARP works only with a POOL of /20 or smaller"
	# The SeGW is known to the HeNBs by its address or by a domain name (TS 33.320 §5.2).
	id_type=fqdn fqdn=$SEGW_NAME
	if [[ $SEGW_NAME =~ ^[0-9.]+$ ]]; then
		[[ $SEGW_NAME == "$OUTER_IP" ]] || die "$1: SEGW_NAME is the address $SEGW_NAME, but OUTER_IP is $OUTER_IP; they must be the same"
		id_type=ipv4 fqdn=
	fi
	nets=
	for net in $CORE_NETS; do [[ $net == */* ]] || net+=/32; nets+=" $net"; done # a single address
	CORE_NETS=${nets# }
	cd "$(dirname "$conf")"
	for f in $SEGW_CERT $SEGW_KEY $SEGW_CHAIN $HENB_CAS; do [[ -r $f ]] || die "certificate file $f not found"; done
	ip -4 -o addr show dev "$OUTER_IF" 2>/dev/null | grep -qF " $OUTER_IP/" || die "$OUTER_IF doesn't have the address $OUTER_IP"
	for net in $CORE_NETS; do
		route=$(ip -4 route get "${net%/*}" 2>&1 || true)
		if [[ $ONE_INTERFACE == yes ]]; then
			grep -qw "dev $OUTER_IF" <<<"$route" || die "$net isn't reached through $OUTER_IF, but ONE_INTERFACE is yes"
			# Otherwise the HeNBs' decrypted traffic could end up on the internet.
			ip -4 route show to match "${net%/*}" | grep -qv '^default' || die "only the default route leads to $net: add a route for it first"
		elif grep -qw "dev $OUTER_IF" <<<"$route" || grep -qi "unreachable" <<<"$route"; then
			die "there is no route to $net except through $OUTER_IF: set up the inner network first (or see ONE_INTERFACE in INSTALL.md)"
		fi
	done
	if [[ $SSH_OUTSIDE != yes && $OTHER_SERVICES != yes ]] && ss -Htn state established "( src $OUTER_IP and sport = :22 )" 2>/dev/null | grep -q .; then
		die "somebody is logged in with SSH through $OUTER_IP, and SSH_OUTSIDE=no would lock them out"
	fi
	if systemctl is-active --quiet firewalld; then
		die "firewalld is running and would block the tunnels. A SeGW is a dedicated machine with its own packet filter: sudo systemctl disable --now firewalld"
	fi
	other=$(ss -Hlun '( sport = :500 or sport = :4500 )' 2>/dev/null || true)
	if [[ -n $other ]] && ! systemctl is-active --quiet segwd; then
		die "another program uses UDP port 500 or 4500 (strongSwan or libreswan?): $other"
	fi
fi
for m in xfrm_user esp4; do modprobe "$m" || die "the kernel has no module $m"; done

# --- Programs
id -u segw >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin segw
install -d /usr/local/bin /usr/local/libexec /usr/local/share/doc/segw
install -m 0755 "$here/bin/segwd" "$here/bin/segwctl" /usr/local/bin/
install -m 0755 "$here/files/segw-net" /usr/local/libexec/segw-net
install -m 0644 "$here"/files/{segwd.service,segw-net.service,segw-net-watch.service,segw-net-watch.timer} /etc/systemd/system/
install -m 0644 "$here/files/90-segw.conf" /etc/sysctl.d/90-segw.conf
printf 'xfrm_user\nesp4\n' >/etc/modules-load.d/segw.conf
install -m 0644 "$here"/*.md /usr/local/share/doc/segw/
# On SELinux systems, give the new files their proper labels.
if command -v restorecon >/dev/null; then restorecon -R /usr/local/bin /usr/local/libexec /etc/systemd/system 2>/dev/null || true; fi

# --- Configuration
if [[ $# == 1 ]]; then
	install -d -o root -g segw -m 0750 /etc/segw
	stamp=$(date +%Y%m%d-%H%M%S)
	for f in segwd.json segw.nft net.conf; do
		if [[ -f /etc/segw/$f ]]; then cp -p "/etc/segw/$f" "/etc/segw/$f.$stamp"; fi
	done
	list() { local out='' x; for x in "$@"; do out+="${out:+, }\"$x\""; done; echo "[$out]"; }
	copy() { install -o root -g segw -m 0640 "$1" "/etc/segw/$2"; }
	copy "$SEGW_CERT" segw.crt
	copy "$SEGW_KEY" segw.key
	chain=() cas=()
	for f in $SEGW_CHAIN; do copy "$f" "chain-$(basename "$f")"; chain+=("/etc/segw/chain-$(basename "$f")"); done
	for f in $HENB_CAS; do copy "$f" "trust-$(basename "$f")"; cas+=("/etc/segw/trust-$(basename "$f")"); done
	shared=false filter=segw.nft.in
	[[ $OTHER_SERVICES == yes ]] && shared=true filter=segw-shared.nft.in
	set -f # HENB_NAMES contains stars
	sed -e "s|@ID_TYPE@|$id_type|" -e "s|@FQDN@|$fqdn|" -e "s|@OUTER_IP@|$OUTER_IP|" -e "s|@POOL@|$POOL|" \
		-e "s|@CHAIN@|$(list ${chain[@]+"${chain[@]}"})|" -e "s|@HENB_CAS@|$(list "${cas[@]}")|" \
		-e "s|@HENB_NAMES@|$(list $HENB_NAMES)|" -e "s|@X2_HENBS@|$(list $X2_HENBS)|" -e "s|@CORE_NETS@|$(list $CORE_NETS)|" -e "s|@SHARED@|$shared|" \
		"$here/files/segwd.json.in" >/etc/segw/segwd.json
	set +f
	X2=yes x2=''
	[[ -n ${X2_HENBS// /} ]] || X2=no x2='#'
	ssh='#'
	[[ $SSH_OUTSIDE == yes ]] && ssh=''
	to='oifname != "@OUTER_IF@" ' from='iifname != "@OUTER_IF@" '
	[[ $ONE_INTERFACE == yes ]] && to='' from=''
	sed -e "s|@TO_INNER@|$to|" -e "s|@FROM_INNER@|$from|" -e "s|@OUTER_IF@|$OUTER_IF|g" -e "s|@POOL@|$POOL|g" -e "s|@CORE_NETS@|$(sed 's/  */, /g' <<<"$CORE_NETS")|g" -e "s|@SSH@|$ssh|" -e "s|@X2@|$x2|" \
		"$here/files/$filter" >/etc/segw/segw.nft
	for v in OUTER_IF OUTER_IP CORE_NETS POOL ONE_INTERFACE OTHER_SERVICES ANSWER_ARP X2; do echo "$v=\"${!v}\""; done >/etc/segw/net.conf
	chown root:segw /etc/segw/segwd.json
	chmod 0640 /etc/segw/segwd.json
	chmod 0644 /etc/segw/net.conf /etc/segw/segw.nft
fi
/usr/local/bin/segwd -config /etc/segw/segwd.json -check || die "the configuration is not good; nothing was started"
nft -c -f /etc/segw/segw.nft || die "the packet filter is not good; nothing was started"

# --- Start
sysctl -q -p /etc/sysctl.d/90-segw.conf
systemctl daemon-reload
systemctl enable --quiet segw-net.service segwd.service
if grep -qx 'OTHER_SERVICES="yes"' /etc/segw/net.conf; then
	systemctl enable --quiet segw-net-watch.timer
else
	systemctl disable --quiet --now segw-net-watch.timer
fi
systemctl restart segw-net.service segwd.service || { journalctl -u segw-net -u segwd -n 20 --no-pager >&2; die "the start failed"; }
if systemctl is-enabled --quiet segw-net-watch.timer; then systemctl restart segw-net-watch.timer; fi # needs segw-net
echo "$(/usr/local/bin/segwd -version) is running."
/usr/local/libexec/segw-net check || echo "Something above needs your attention; see INSTALL.md, 'When something is wrong'."
