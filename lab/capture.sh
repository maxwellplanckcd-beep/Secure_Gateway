#!/usr/bin/env bash
# Captures the traffic on the SeGW's outer interface (s-out): every IKE and ESP packet
# between the HeNB and the SeGW.
#
# Usage: lab/capture.sh start NAME   write testdata/ref/NAME.pcapng
#        lab/capture.sh stop
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
need_root "$@"

pidfile="$RUN_DIR/capture.pid"
filefile="$RUN_DIR/capture.file" # line 1: the file tshark writes; line 2: its final place
outfile="$RUN_DIR/capture.out"   # tshark's own messages, shown whenever something goes wrong

# Why tshark writes into /tmp first: on Fedora, tshark runs in SELinux's confined Wireshark
# domain, which may not create files in your home folder, not even as root ("Permission
# denied"). /tmp is allowed. The finished capture is then copied into the repository by
# install(1), which is not confined.

die() {
	echo "capture.sh: $*" >&2
	exit 1
}

show_tshark_output() {
	echo "--- tshark said ($outfile):" >&2
	cat "$outfile" >&2 2>/dev/null || true
}

case ${1:-} in
start)
	name=${2:?usage: capture.sh start NAME}
	ns_exists segw || die "namespace segw does not exist; run lab/netns-up.sh first"
	if [[ -f $pidfile ]] && kill -0 "$(cat "$pidfile")" 2>/dev/null; then
		die "a capture is already running; run: lab/capture.sh stop"
	fi
	mkdir -p "$RUN_DIR"
	user_mkdir "$OUT_DIR"
	file="$OUT_DIR/$name.pcapng"
	[[ -e $file ]] && die "$file already exists; pick another name"
	tmpfile="$(mktemp -d /tmp/segw-capture.XXXXXX)/$name.pcapng"

	setsid ip netns exec segw tshark -q -i s-out -w "$tmpfile" \
		</dev/null >"$outfile" 2>&1 &
	pid=$!
	echo "$pid" >"$pidfile"
	printf '%s\n%s\n' "$tmpfile" "$file" >"$filefile"

	# Wait until tshark really captures, and fail loudly if it doesn't. tshark prints
	# "Capturing on ..." before it opens the interface, so that line alone proves nothing:
	# also require that tshark is still running a moment later and that the file exists.
	for _ in $(seq 50); do
		grep -q "Capturing on" "$outfile" 2>/dev/null && break
		kill -0 "$pid" 2>/dev/null || break
		sleep 0.1
	done
	sleep 0.5
	if ! kill -0 "$pid" 2>/dev/null || [[ ! -e $tmpfile ]]; then
		kill "$pid" 2>/dev/null || true
		rm -rf "$(dirname "$tmpfile")" "$pidfile" "$filefile"
		show_tshark_output
		die "tshark did not start capturing"
	fi
	echo "capturing on segw/s-out into $file"
	;;
stop)
	if [[ ! -f $pidfile ]]; then
		echo "no capture running"
		exit 0
	fi
	pid=$(cat "$pidfile")
	{
		read -r tmpfile
		read -r file
	} <"$filefile"
	# Give tshark a moment to read packets sent just before "stop" (for example the last
	# ping); SIGINT then lets it finish the file cleanly.
	sleep 1
	kill -INT "$pid" 2>/dev/null || true
	for _ in $(seq 50); do
		kill -0 "$pid" 2>/dev/null || break
		sleep 0.1
	done
	rm -f "$pidfile" "$filefile"
	if [[ ! -s $tmpfile ]]; then
		show_tshark_output
		die "no capture file was written: $tmpfile"
	fi
	install -m 0644 "$tmpfile" "$file"
	rm -rf "$(dirname "$tmpfile")"
	[[ -n ${SUDO_USER:-} ]] && chown "$SUDO_USER:" "$file"
	packets=$(capinfos -c -M "$file" | awk '/Number of packets/ {print $NF}')
	echo "saved $file ($packets packets)"
	;;
*)
	sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//' >&2
	exit 2
	;;
esac
