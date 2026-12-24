#!/usr/bin/env bash
# Runs the Go checks from PLAN.md §13 and stops at the first failure.
# The C/DPDK checks are added in Phase B0.
#
# Usage (from anywhere inside the repository):
#   scripts/check.sh
#   SKIP_VULN=1 scripts/check.sh   # skip govulncheck, which needs network access
#   LAB=1 scripts/check.sh         # also run the lab tests with strongSwan and libreswan (40 s)
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

# tool NAME prints the path of a dev tool: PATH first, then Go's bin directory,
# then the copy vendored in third_party/go/bin.
tool() {
	local name=$1 gobin
	gobin="$(go env GOPATH)/bin"
	if command -v "$name" >/dev/null 2>&1; then
		command -v "$name"
	elif [[ -x "$gobin/$name" ]]; then
		echo "$gobin/$name"
	elif [[ -x "$root/third_party/go/bin/$name" ]]; then
		echo "$root/third_party/go/bin/$name"
	else
		echo "check.sh: '$name' not found; see PLAN.md §2 (Go tools)" >&2
		return 1
	fi
}

step() { printf '\n==> %s\n' "$*"; }

step "gofmt"
# Only this project's Go files (tracked or new, not git-ignored). A plain
# `gofmt -l .` would also walk third_party/go/modcache.
mapfile -t gofiles < <(git ls-files --cached --others --exclude-standard -- '*.go')
if ((${#gofiles[@]} > 0)); then
	unformatted=$(gofmt -l "${gofiles[@]}")
	if [[ -n "$unformatted" ]]; then
		echo "not gofmt-formatted (run: gofmt -w <file>):"
		echo "$unformatted"
		exit 1
	fi
fi
echo "ok (${#gofiles[@]} files)"

step "go vet"
go vet ./...
echo ok

step "staticcheck"
"$(tool staticcheck)" ./...
echo ok

step "go test -race"
go test -race ./...

step "kernel IPsec tests (in a private network namespace)"
unshare -Urn env SEGW_XFRM_TEST=1 go test -race -count=1 ./internal/dataplane/xfrm

step "build with -tags keylog"
go vet -tags keylog ./...
echo ok

if [[ "${LAB:-0}" == 1 ]]; then
	step "lab tests"
	lab/test-segwd.sh
fi

if [[ "${SKIP_VULN:-0}" == 1 ]]; then
	step "govulncheck (skipped: SKIP_VULN=1)"
else
	step "govulncheck"
	"$(tool govulncheck)" ./...
fi

printf '\nAll checks passed.\n'
