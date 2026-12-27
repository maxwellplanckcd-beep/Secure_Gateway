#!/usr/bin/env bash
# Runs a lab strongSwan instance inside its lab namespace, isolated from the system's strongSwan.
#
# Usage: lab/strongswan/sswan.sh <henb|henb2|segw> <command>
#   start          copy config and credentials to /run/segw-lab/<role>, start charon, load config
#   up             (henb) bring the tunnel up and wait for the result
#   down           (henb) take the tunnel down
#   status         list the IKE and child SAs
#   log            follow the charon log
#   savelog NAME   copy the charon log to testdata/ref/NAME.charon.log
#   stop           stop charon
#
# The henb role uses the certificate henb-0001 by default. Pick another one with HENB, and
# override the IKE identity with HENB_ID (default: $HENB.vendor.test), and the expected identity
# of the SeGW with SEGW_ID (default: segw.operator.test):
#   HENB=henb-0002 lab/strongswan/sswan.sh henb start
# REMOTE_TS is what the HeNB wants to reach through the tunnel (default 172.16.0.0/24, the core).
#
# henb2 is a second HeNB with the same configuration. Its namespace comes from second_henb in
# lab/lib.sh; give it another certificate with HENB.
#
# Isolation: charon runs in the namespace of the same name, with a private, empty
# /run/strongswan (where its PID file and default sockets live), and is driven through its own
# socket /run/segw-lab/<role>.vici. The system's strongSwan service is not affected.
source "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"
need_root "$@"

usage() {
	sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//' >&2
	exit 2
}

role=${1:-}
cmd=${2:-}
case $role in
henb | henb2 | segw) ;;
*) usage ;;
esac

ns=$role
conf_dir="$LAB_DIR/strongswan/${role%2}"
rt="$RUN_DIR/$role"
uri="unix://$RUN_DIR/$role.vici"
charon=/usr/libexec/strongswan/charon
henb=${HENB:-henb-0001}
henb_id=${HENB_ID:-$henb.vendor.test}

die() {
	echo "sswan.sh $role: $*" >&2
	exit 1
}

running() {
	[[ -f $rt/charon.pid ]] && kill -0 "$(cat "$rt/charon.pid")" 2>/dev/null
}

# install_creds copies the certificates and the private key this role needs.
install_creds() {
	local x509 key cas=()
	if [[ $role == henb* ]]; then
		x509=$henb
		key=$henb
		# operator-root verifies the SeGW. The vendor CAs complete the HeNB's own chain,
		# so charon sends the intermediates in its CERT payloads.
		cas=(operator-root vendor-root vendor-int long-int-1 long-int-2 long-int-3 long-int-4)
	else
		x509=segw
		key=segw
		# vendor-root verifies the HeNBs; operator-root completes the SeGW's own chain.
		cas=(vendor-root operator-root)
	fi
	for f in "$x509.crt" "$key.key" "${cas[@]/%/.crt}"; do
		[[ -f $PKI_DIR/$f ]] || die "$PKI_DIR/$f is missing; run: go run ./cmd/mkpki -out lab/pki"
	done
	install -m 0644 "$PKI_DIR/$x509.crt" "$rt/swanctl/x509/"
	install -m 0600 "$PKI_DIR/$key.key" "$rt/swanctl/pkcs8/"
	for ca in "${cas[@]}"; do
		install -m 0644 "$PKI_DIR/$ca.crt" "$rt/swanctl/x509ca/"
	done
}

start() {
	ns_exists "$ns" || die "namespace $ns does not exist; run lab/netns-up.sh first"
	running && die "already running"

	mkdir -p "$RUN_DIR"
	chmod 0700 "$RUN_DIR"
	rm -rf "$rt"
	# every folder swanctl looks in, so it does not warn about the ones the lab leaves empty
	mkdir -p "$rt"/swanctl/{x509,x509ca,x509ocsp,x509aa,x509ac,x509crl,pubkey,private,rsa,ecdsa,pkcs8,pkcs12}
	sed "s|$RUN_DIR/${role%2}|$RUN_DIR/$role|g" "$conf_dir/strongswan.conf" >"$rt/strongswan.conf" # henb2 has its own folder
	sed -e "s/@HENB@/$henb/g" -e "s/@HENB_ID@/$henb_id/g" -e "s/@SEGW_ID@/${SEGW_ID:-segw.operator.test}/g" \
		-e "s|@REMOTE_TS@|${REMOTE_TS:-172.16.0.0/24}|g" "$conf_dir/swanctl.conf" >"$rt/swanctl/swanctl.conf"
	install_creds

	# ip netns exec runs the command in its own mount namespace, so the tmpfs mounted on
	# /run/strongswan here is invisible to the system. exec keeps the same PID throughout.
	setsid ip netns exec "$ns" sh -c '
		mkdir -p /run/strongswan &&
		mount -t tmpfs -o mode=0700 tmpfs /run/strongswan &&
		export STRONGSWAN_CONF="$1" &&
		exec "$2"' sh "$rt/strongswan.conf" "$charon" \
		</dev/null >"$rt/charon.out" 2>&1 &
	echo $! >"$rt/charon.pid"

	for _ in $(seq 50); do
		[[ -S $RUN_DIR/$role.vici ]] && break
		running || break
		sleep 0.2
	done
	if ! [[ -S $RUN_DIR/$role.vici ]]; then
		cat "$rt/charon.out" >&2
		die "charon did not start (log: $rt/charon.log)"
	fi

	SWANCTL_DIR="$rt/swanctl" swanctl --uri "$uri" --load-all
	echo "charon ($role) running in namespace $ns; log: $rt/charon.log"
}

stop() {
	if ! running; then
		echo "charon ($role) is not running"
		return 0
	fi
	local pid
	pid=$(cat "$rt/charon.pid")
	kill "$pid"
	for _ in $(seq 50); do
		kill -0 "$pid" 2>/dev/null || break
		sleep 0.1
	done
	kill -9 "$pid" 2>/dev/null || true
	rm -f "$rt/charon.pid" "$RUN_DIR/$role.vici"
	echo "charon ($role) stopped"
}

case $cmd in
start) start ;;
stop) stop ;;
up)
	[[ $role == henb* ]] || die "'up' is for the henb roles"
	swanctl --uri "$uri" --initiate --child s1
	;;
down)
	[[ $role == henb* ]] || die "'down' is for the henb roles"
	swanctl --uri "$uri" --terminate --ike henb
	;;
status) swanctl --uri "$uri" --list-sas ;;
log) tail -n 50 -f "$rt/charon.log" ;;
savelog)
	name=${3:?usage: sswan.sh $role savelog NAME}
	user_mkdir "$OUT_DIR"
	dest="$OUT_DIR/$name.charon.log"
	cp "$rt/charon.log" "$dest"
	[[ -n ${SUDO_USER:-} ]] && chown "$SUDO_USER:" "$dest"
	echo "saved $dest"
	;;
*) usage ;;
esac
