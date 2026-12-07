#!/usr/bin/env bash
# Captures the traffic on the SeGW's outer interface (s-out): every IKE and ESP packet
# between the HeNB and the SeGW.
#
# Usage: lab/capture.sh start NAME   write testdata/ref/NAME.pcapng
#        lab/capture.sh stop
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
need_root "$@"

pidfile="$RUN_DIR/capture.pid"
filefile="$RUN_DIR/capture.file"

case ${1:-} in
start)
	name=${2:?usage: capture.sh start NAME}
	ns_exists segw || {
		echo "namespace segw does not exist; run lab/netns-up.sh first" >&2
		exit 1
	}
	[[ -f $pidfile ]] && kill -0 "$(cat "$pidfile")" 2>/dev/null && {
		echo "a capture is already running; run: lab/capture.sh stop" >&2
		exit 1
	}
	mkdir -p "$RUN_DIR" "$OUT_DIR"
	file="$OUT_DIR/$name.pcapng"
	[[ -e $file ]] && {
		echo "$file already exists; pick another name" >&2
		exit 1
	}
	setsid ip netns exec segw tshark -q -i s-out -w "$file" \
		</dev/null >"$RUN_DIR/capture.out" 2>&1 &
	echo $! >"$pidfile"
	echo "$file" >"$filefile"
	for _ in $(seq 50); do # wait until tshark is really capturing
		grep -q "Capturing on" "$RUN_DIR/capture.out" 2>/dev/null && break
		sleep 0.1
	done
	echo "capturing on segw/s-out into $file"
	;;
stop)
	[[ -f $pidfile ]] || {
		echo "no capture running"
		exit 0
	}
	pid=$(cat "$pidfile")
	file=$(cat "$filefile")
	kill -INT "$pid" 2>/dev/null || true # SIGINT lets tshark finish the file cleanly
	for _ in $(seq 50); do
		kill -0 "$pid" 2>/dev/null || break
		sleep 0.1
	done
	rm -f "$pidfile" "$filefile"
	[[ -n ${SUDO_USER:-} && -f $file ]] && chown "$SUDO_USER:" "$file"
	echo "saved $file ($(capinfos -c -M "$file" 2>/dev/null | awk '/Number of packets/ {print $NF}') packets)"
	;;
*)
	sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//' >&2
	exit 2
	;;
esac
