#!/usr/bin/env bash
# Runs the lab's CRL and OCSP server in the namespace core (172.16.0.2:8080).
#
# Usage: lab/labca.sh start | stop
#        lab/labca.sh revoke NAME | unrevoke NAME      for example: revoke henb-0001
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
need_root "$@"
rt="$RUN_DIR/labca"
mkdir -p "$rt"
touch "$rt/revoked.txt"
case ${1:-} in
start)
	lab_build labca "$rt/bin" ''
	setsid ip netns exec core "$rt/bin/labca" -pki "$PKI_DIR" -listen "$CORE_IP:8080" -revoked "$rt/revoked.txt" \
		</dev/null >>"$rt/labca.log" 2>&1 &
	echo $! >"$rt/pid"
	sleep 0.3
	kill -0 "$(cat "$rt/pid")" || { cat "$rt/labca.log" >&2; exit 1; }
	echo "labca is running; log: $rt/labca.log"
	;;
stop) [[ -f $rt/pid ]] && kill "$(cat "$rt/pid")" 2>/dev/null || true; rm -f "$rt/pid" ;;
revoke) echo "${2:?name of a certificate}" >>"$rt/revoked.txt" ;;
unrevoke) sed -i "/^${2:?name of a certificate}\$/d" "$rt/revoked.txt" ;;
*) sed -n '2,5p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2 ;;
esac
