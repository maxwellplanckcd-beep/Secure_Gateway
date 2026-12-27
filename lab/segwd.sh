#!/usr/bin/env bash
# Runs segwd as the SeGW in the lab namespace segw.
#
# Usage: lab/segwd.sh <command>
#   start          build segwd, write its config to /run/segw-lab/segwd, load the packet filter, start
#   ctl ARGS...    talk to its API, for example: lab/segwd.sh ctl sessions
#   log            follow the log
#   stop           SIGTERM: every HeNB gets a Delete
#   kill           SIGKILL: simulates a crash
#
# Settings (environment), read by "start":
#   REVOCATION=none|crl|ocsp|both  (default none; the others need lab/labca.sh start)
#   REFRESH=1h  DPD=30s  RETRANSMIT=4s  REAUTH=24h  INIT_RATE=10
#   X2='"henb-0001.vendor.test", "henb-0002.vendor.test"'    HeNBs that may reach each other (none)
#   KEYLOG=1      write session keys to /run/segw-lab/segwd/keys (build tag keylog)
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
need_root "$@"

rt="$RUN_DIR/segwd"
pidfile="$rt/pid"
running() { [[ -f $pidfile ]] && kill -0 "$(cat "$pidfile")" 2>/dev/null; }

case ${1:-} in
start)
	ns_exists segw || { echo "run lab/netns-up.sh first" >&2; exit 1; }
	running && { echo "segwd is already running" >&2; exit 1; }
	mkdir -p "$rt"
	chmod 0700 "$RUN_DIR" "$rt"
	keylog='' tags=''
	[[ -n ${KEYLOG:-} ]] && keylog="$rt/keys" tags=keylog
	lab_build segwd "$rt/bin" "$tags"
	lab_build segwctl "$rt/bin" ''
	sed -e "s|@PKI@|$PKI_DIR|g" -e "s|@RUN@|$rt|g" -e "s|@REVOCATION@|${REVOCATION:-none}|" \
		-e "s|@REFRESH@|${REFRESH:-1h}|" -e "s|@DPD@|${DPD:-30s}|" -e "s|@RETRANSMIT@|${RETRANSMIT:-4s}|" \
		-e "s|@REAUTH@|${REAUTH:-24h}|" -e "s|@INIT_RATE@|${INIT_RATE:-10}|" -e "s|@KEYLOG@|$keylog|" \
		-e "s|@X2@|${X2:-}|" "$LAB_DIR/segwd/segwd.json" >"$rt/segwd.json"
	ip netns exec segw nft -f "$LAB_DIR/nft/segw-k.nft"
	setsid ip netns exec segw "$rt/bin/segwd" -config "$rt/segwd.json" </dev/null >>"$rt/segwd.log" 2>&1 &
	echo $! >"$pidfile"
	for _ in $(seq 50); do
		[[ -S $rt/api.sock ]] && "$rt/bin/segwctl" -api "unix:$rt/api.sock" metrics >/dev/null 2>&1 && break
		running || break
		sleep 0.1
	done
	running || { tail -5 "$rt/segwd.log" >&2; echo "segwd did not start" >&2; exit 1; }
	echo "segwd is running in namespace segw; log: $rt/segwd.log"
	;;
stop | kill)
	running || { echo "segwd is not running"; exit 0; }
	pid=$(cat "$pidfile")
	if [[ $1 == kill ]]; then kill -9 "$pid"; else kill "$pid"; fi
	for _ in $(seq 100); do
		kill -0 "$pid" 2>/dev/null || break
		sleep 0.1
	done
	rm -f "$pidfile"
	echo "segwd stopped"
	;;
ctl)
	shift
	exec "$rt/bin/segwctl" -api "unix:$rt/api.sock" "$@"
	;;
log) exec tail -n 50 -f "$rt/segwd.log" ;;
*)
	sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//' >&2
	exit 2
	;;
esac
