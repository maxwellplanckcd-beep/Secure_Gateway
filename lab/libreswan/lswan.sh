#!/usr/bin/env bash
# Runs libreswan as the HeNB in the lab namespace henb, instead of strongSwan.
#
# Usage: lab/libreswan/lswan.sh start | up | down | rekey | rekey-ike | status | stop
# The certificate is chosen with HENB, as in sswan.sh. Its files are in /run/segw-lab/libreswan.
source "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"
need_root "$@"
rt="$RUN_DIR/libreswan"
henb=${HENB:-henb-0001}
whack() { ip netns exec henb /usr/libexec/ipsec/whack --ctlsocket "$rt/pluto.ctl" "$@"; }

case ${1:-} in
start)
	rm -rf "$rt"
	mkdir -p "$rt/nss"
	auth=rsasig
	openssl x509 -in "$PKI_DIR/$henb.crt" -noout -text | grep -q id-ecPublicKey && auth=ecdsa
	left=$(ip -n henb -4 -o addr show dev henb0 | awk '{sub("/.*", "", $4); print $4; exit}')
	sed -e "s|@RT@|$rt|g" -e "s|@LEFT@|$left|" -e "s|@LEFTAUTH@|$auth|" -e "s|@HENB@|$henb|g" \
		"$LAB_DIR/libreswan/ipsec.conf" >"$rt/ipsec.conf"
	# libreswan keeps its keys in an NSS database
	certutil -N -d "sql:$rt/nss" --empty-password
	openssl pkcs12 -export -in "$PKI_DIR/$henb.crt" -inkey "$PKI_DIR/$henb.key" -name "$henb" -passout pass:lab -out "$rt/henb.p12"
	pk12util -i "$rt/henb.p12" -d "sql:$rt/nss" -W lab >/dev/null
	rm "$rt/henb.p12"
	certutil -A -d "sql:$rt/nss" -n operator-root -t CT,, -i "$PKI_DIR/operator-root.crt"
	certutil -A -d "sql:$rt/nss" -n vendor-root -t CT,, -i "$PKI_DIR/vendor-root.crt"
	certutil -A -d "sql:$rt/nss" -n vendor-int -t ,, -i "$PKI_DIR/vendor-int.crt"
	setsid ip netns exec henb /usr/libexec/ipsec/pluto --config "$rt/ipsec.conf" --nssdir "$rt/nss" --rundir "$rt" \
		--logfile "$rt/pluto.log" --nofork </dev/null >"$rt/pluto.out" 2>&1 &
	echo $! >"$rt/pid"
	for _ in $(seq 50); do
		[[ -S $rt/pluto.ctl ]] && break
		sleep 0.1
	done
	ip netns exec henb /usr/libexec/ipsec/addconn --ctlsocket "$rt/pluto.ctl" --config "$rt/ipsec.conf" segw
	whack --listen >/dev/null
	;;
up) # whack returns 0 even if the SeGW refuses
	whack --initiate --name segw | tee "$rt/up.out"
	grep -q 'established Child SA' "$rt/up.out"
	;;
down) whack --terminate --name segw ;;
rekey) whack --rekey-child --name segw ;;
rekey-ike) whack --rekey-ike --name segw ;;
status) whack --trafficstatus ;;
stop)
	whack --shutdown >/dev/null 2>&1 || true
	[[ -f $rt/pid ]] && kill "$(cat "$rt/pid")" 2>/dev/null || true
	rm -f "$rt/pid"
	;;
*) sed -n '2,5p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2 ;;
esac
