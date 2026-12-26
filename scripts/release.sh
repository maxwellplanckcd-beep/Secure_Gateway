#!/usr/bin/env bash
# Builds the installable packages in dist/: segw-VERSION-linux-{amd64,arm64}.tar.gz and SHA256SUMS.
#
# Usage: scripts/release.sh VERSION        for example: scripts/release.sh 0.5.3
#        SKIP_CHECKS=1 scripts/release.sh 0.5.3-test     without tests, uncommitted changes allowed
set -euo pipefail
version=${1:?usage: scripts/release.sh VERSION}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[a-z0-9.]+)?$ ]] || { echo "'$version' doesn't look like 1.2.3" >&2; exit 2; }
cd "$(dirname "${BASH_SOURCE[0]}")/.."

if [[ ${SKIP_CHECKS:-0} != 1 ]]; then
	[[ -z $(git status --porcelain) ]] || { echo "commit your changes first" >&2; exit 1; }
	LAB=1 scripts/check.sh
fi

rm -rf dist
mkdir dist
export CGO_ENABLED=0 GOOS=linux SOURCE_DATE_EPOCH
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
for GOARCH in amd64 arm64; do
	export GOARCH
	name=segw-$version-linux-$GOARCH
	out=dist/$name
	mkdir -p "$out/bin" "$out/files" "$out/licenses"
	go build -trimpath -ldflags "-s -w -X main.release=$version" -o "$out/bin/" ./cmd/segwd ./cmd/segwctl
	for f in segwd segwctl; do
		# A build that can write session keys to disk must never leave the lab.
		if go version -m "$out/bin/$f" | grep -q -- '-tags='; then echo "$f was built with tags" >&2; exit 1; fi
	done
	cp deploy/release/{install.sh,uninstall.sh,segw-pki,segw.conf.example,INSTALL.md} "$out/"
	cp deploy/release/{segw-net,segw-net.service,segw-net-watch.service,segw-net-watch.timer,segwd.json.in,segw.nft.in,segw-shared.nft.in} deploy/{segwd.service,90-segw.conf} "$out/files/"
	chmod 755 "$out"/{install.sh,uninstall.sh,segw-pki} "$out/files/segw-net"
	# The programs contain Go's standard library and two of its extensions, all under this license.
	for f in "$(go env GOROOT)/LICENSE" /usr/share/licenses/golang/LICENSE; do
		if [[ -f $f ]]; then cp "$f" "$out/licenses/go.txt"; fi
	done
	[[ -f $out/licenses/go.txt ]] || { echo "Go's license not found" >&2; exit 1; }
	for m in crypto sys; do cp "$(go list -m -f '{{.Dir}}' "golang.org/x/$m")/LICENSE" "$out/licenses/golang.org-x-$m.txt"; done
	chmod -R u+w "$out"
	# The same commit gives the same archive, byte for byte.
	tar -C dist --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$SOURCE_DATE_EPOCH" -cf - "$name" | gzip -n >"dist/$name.tar.gz"
	rm -rf "$out"
done
(cd dist && sha256sum -- *.tar.gz >SHA256SUMS && cat SHA256SUMS)
