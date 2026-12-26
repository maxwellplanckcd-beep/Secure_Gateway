#!/usr/bin/env bash
# Removes the HeNB Security Gateway. The configuration in /etc/segw and the deny list in
# /var/lib/segw stay, unless you add --purge.
set -euo pipefail
[[ $EUID == 0 ]] || { echo "run it with sudo" >&2; exit 1; }
systemctl disable --now segwd.service segw-net.service 2>/dev/null || true
if [[ -f /etc/segw/net.conf ]]; then
	. /etc/segw/net.conf
	ip route del "$POOL" dev "$OUTER_IF" 2>/dev/null || true
fi
# segwd leaves policies behind that block unencrypted traffic; they are useless without it.
ip xfrm state flush
ip xfrm policy flush
nft delete table inet segw 2>/dev/null || true
rm -f /usr/local/bin/segwd /usr/local/bin/segwctl /usr/local/libexec/segw-net \
	/etc/systemd/system/segwd.service /etc/systemd/system/segw-net.service \
	/etc/sysctl.d/90-segw.conf /etc/modules-load.d/segw.conf
rm -rf /usr/local/share/doc/segw
systemctl daemon-reload
if [[ ${1:-} == --purge ]]; then
	rm -rf /etc/segw /var/lib/segw
	userdel segw 2>/dev/null || true
	echo "Removed, including /etc/segw and /var/lib/segw."
else
	echo "Removed. /etc/segw and /var/lib/segw are still there; add --purge to remove them too."
fi
echo "IP forwarding stays on until the next start of the machine."
