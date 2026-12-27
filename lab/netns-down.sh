#!/usr/bin/env bash
# Stops the lab strongSwan instances and the capture, then deletes the lab namespaces.
# Deleting a namespace also deletes its interfaces, routes and IPsec state.
# Usage: lab/netns-down.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
need_root "$@"

for role in henb henb2 segw; do
	"$LAB_DIR/strongswan/sswan.sh" "$role" stop >/dev/null 2>&1 || true
done
"$LAB_DIR/capture.sh" stop >/dev/null 2>&1 || true

for ns in henb henb2 nat segw core; do
	if ns_exists "$ns"; then
		ip netns del "$ns"
		echo "deleted namespace $ns"
	fi
done
