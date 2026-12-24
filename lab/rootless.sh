#!/usr/bin/env bash
# Runs a command in a private copy of the network where you are root, without sudo: the lab
# scripts then work, and nothing they do is visible outside. Everything disappears with the
# command, also after a crash.
#
# Usage: lab/rootless.sh COMMAND...      for example: lab/rootless.sh lab/test-segwd.sh nat
#        lab/rootless.sh bash            a shell to try things by hand
set -euo pipefail
(($#)) || { sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
# --kill-child: programs that the lab started end with the sandbox.
exec unshare --user --map-root-user --mount --net --pid --fork --kill-child --mount-proc \
	bash -c 'mount -t tmpfs tmpfs /run && exec "$@"' rootless "$@"
