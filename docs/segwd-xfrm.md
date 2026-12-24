# The `xfrm-full` branch: a complete SeGW with kernel IPsec

This branch holds a finished control plane (phases A2 to A9 of [PLAN.md](../PLAN.md)) and the parts
of milestone E that don't need DPDK. The Linux kernel encrypts the traffic (XFRM, "mode K"). It is
a reference to compare your own code with, not a replacement for it: `main` and the `phase/…`
branches don't depend on it.

**Contents:** [Try it](#1-try-it) · [Where to find what](#2-where-to-find-what) ·
[Run it for real](#3-run-it-for-real) · [Operate it](#4-operate-it) ·
[Differences from ARCHITECTURE.md](#5-differences-from-architecturemd) ·
[Tests](#6-tests) · [Limits](#7-limits)

## 1. Try it

You need no root rights. `lab/rootless.sh` makes a private copy of the network in which you are root:

```bash
go run ./cmd/mkpki -out lab/pki        # once: the test certificates
lab/test-segwd.sh                      # everything, about 40 seconds
```

By hand, in a shell inside that private network:

```bash
lab/rootless.sh bash
lab/netns-up.sh nat                    # HeNB - NAT - SeGW - core
lab/segwd.sh start                     # this SeGW
lab/strongswan/sswan.sh henb start     # strongSwan plays the HeNB
lab/strongswan/sswan.sh henb up
lab/ns henb ping -c3 172.16.0.2        # through the tunnel
lab/segwd.sh ctl sessions              # who is connected
lab/ns segw ip -s xfrm state           # what the kernel got
exit                                   # everything is gone
```

`KEYLOG=1 lab/segwd.sh start` builds with `-tags keylog` and writes the session keys to
`/run/segw-lab/segwd/keys`, in the format of Wireshark's tables.

## 2. Where to find what

| PLAN phase | Package | What is in it |
|---|---|---|
| A2 | `internal/ike/message` | the payload codec |
| A3, A4 | `internal/ike/crypto` | suites, key exchange, key derivation, SK and SKF protection, AUTH |
| A3 | `internal/ike/server` | sockets, dispatching, cookies, limits |
| A3 to A7 | `internal/ike/sa` | one `Session` per HeNB: `init.go` (IKE_SA_INIT), `auth.go` (IKE_AUTH), `child.go` (rekeys, Deletes), `session.go` (message IDs, retransmission, timers, DPD), `ikesa.go` (keys, fragments), `ts.go` (traffic selectors) |
| A4, A8 | `internal/auth`, `internal/auth/revoke` | certificate and identity checks, CRL, OCSP, deny list |
| A5 | `internal/dataplane` | the interface; `fake` for tests, `dptest` checks any backend |
| A6 | `internal/dataplane/xfrm` | kernel IPsec through netlink |
| A5, A7 | `internal/pool`, `internal/registry` | inner addresses, one session per HeNB |
| A9, E | `internal/config`, `internal/api`, `internal/metrics`, `internal/daemon` | everything around it |
| A9 | `internal/ike/peer`, `cmd/ikepeer` | the misbehaving test HeNB |
| — | `cmd/segwd`, `cmd/segwctl`, `cmd/labca` | daemon, admin tool, lab CRL and OCSP server |

A good reading order is one attach from top to bottom: `server.dispatchInit` → `sa.handleInit` →
`sa.receiveRequest` → `sa.handleAuth` → `auth.Authenticate` → `sa.installChild` → `xfrm.AddSA`.

## 3. Run it for real

Tested on Fedora 45 with kernel 7.3, inside network namespaces. The systemd unit has been checked
with `systemd-analyze`, and `segwd` has run under its system-call filter, but the unit itself has
never been installed on a machine.

```bash
go build -o /usr/local/bin/ ./cmd/segwd ./cmd/segwctl
useradd --system --no-create-home segw
install -d -o root -g segw -m 0750 /etc/segw
install -o root -g segw -m 0640 deploy/segwd.json segw.crt segw.key vendor-root.crt /etc/segw/
install -m 0644 deploy/90-segw.conf /etc/sysctl.d/ && sysctl --system
install -m 0644 deploy/segwd.service /etc/systemd/system/
ip route add 10.200.0.0/24 dev <outer interface>      # §8.3; make it permanent in your network setup
segwd -config /etc/segw/segwd.json -check             # finds most mistakes before the start
systemctl enable --now segwd
```

1. **Edit `/etc/segw/segwd.json`** first: names, addresses, `core_prefixes`, `pool`, the vendor's CA.
2. **Load a packet filter.** Start from `lab/nft/segw-k.nft` and change the interface names and
   prefixes. It drops everything except IKE, ESP and a little ICMP, so add your SSH access first.
3. **Use NTP.** With a wrong clock, valid certificates are refused and expired ones accepted.
4. **Set the HeNBs' rekey times below the hard limits here:** Child SA below 2 h, IKE SA below 8 h.
   This SeGW never starts a rekey. A HeNB that doesn't rekey in time is disconnected.

## 4. Operate it

`segwctl` uses `127.0.0.1:9180` unless told otherwise; with the example config it is
`segwctl -api unix:/run/segw/api.sock`, and needs membership in the group `segw`.

| Task | Command |
|---|---|
| Who is connected? | `segwctl sessions` |
| Which HeNB has this inner address? | `segwctl who 10.200.0.10` |
| Disconnect a HeNB (it may come back) | `segwctl kick henb-0001.vendor.test` |
| Block a HeNB and disconnect it | `segwctl deny henb-0001.vendor.test` |
| Allow it again | `segwctl allow henb-0001.vendor.test` |
| Load an edited deny file | `systemctl reload segwd` |
| Is all well? | `segwctl health` |
| New certificate or config | `systemctl restart segwd` (every HeNB reconnects) |

**A HeNB can't connect.** The HeNB only sees `AUTHENTICATION_FAILED`, by design. The reason is in the
log (`"msg":"IKE_AUTH refused"`, field `result`) and in the metric `segw_ike_auth_total{result=…}`:

| `result` | Meaning | Look at |
|---|---|---|
| `unknown_ca` | its chain doesn't end at one of `trust.henb_cas` | right vendor root? does the HeNB send its intermediates? |
| `expired` | certificate expired or not valid yet | the clocks of both sides |
| `id_mismatch` | the IKE identity is not a DNS name in the certificate | the HeNB's configuration |
| `bad_id`, `not_allowed`, `denied`, `not_authorized` | identity refused | `policy` in the config, deny list |
| `bad_signature` | wrong key, or SHA-1 | `policy.allow_rsa_sha1_auth`, only if you must |
| `psk_rejected` | the HeNB uses a pre-shared key | not allowed by TS 33.320 |
| `revoked` | CRL or OCSP says so | |
| `revocation_unknown` | no CRL or OCSP server answered, and `strict` is on | the servers; the URLs in the certificate |
| `no_proposal` | no common algorithms | `proposals` |
| `no_cp`, `ts_unacceptable`, `pool_exhausted` | tunnel parameters | the HeNB's configuration, `pool` |

**It connects, but no traffic flows.** Look at `/proc/net/xfrm_stat`: every counter names one reason
for dropping. `XfrmInTmplMismatch` or `XfrmInPolBlock` means a wrong inner source address,
`XfrmInStateSeqError` a replay, `XfrmInNoStates` an unknown SPI. Then check the route to the pool, `ip_forward`,
and `rp_filter`.

**Alarms worth having:**
- `segw_dataplane_ready` or `segw_clock_synced` is 0
- `segw_cert_expiry_seconds` is below 30 days
- `segw_keylog_enabled` is 1 (never in production)
- `segw_session_panics_total` rises: a bug, and the log has the stack
- `segw_pool_used` gets close to `segw_pool_size`
- `segw_ike_auth_total{result="revocation_unknown"}` or `segw_dpd_timeouts_total` rises fast

**When segwd isn't running,** tunnels carry no traffic after a normal stop. After a crash, the kernel
keeps existing tunnels alive until the restart, which removes them. In both cases the block policies
stay, so nothing leaves unencrypted. To remove them on a machine that is no longer a SeGW:
`ip xfrm policy flush`.

## 5. Differences from ARCHITECTURE.md

| § | Architecture | This branch | Why |
|---|---|---|---|
| 6.2 | a dispatcher goroutine owns the SPI maps | the two socket readers use them under a mutex | one hop less, less code |
| 6.5 | a retransmitted request gets the stored answer | only if its ICV is right | otherwise a spoofed small packet makes the SeGW send kilobytes to a victim |
| 6.10 | rate limit per source address | it comes after the cookie check | otherwise anyone could lock a HeNB out with its spoofed address |
| 6.11 | — | `lifetimes.reauth` (24 h), sent as `N(AUTH_LIFETIME)` | a rekey doesn't check the certificate again; this does |
| 6.12 | — | extra fields: `allowlist_file`, `require_pfs`, `pfs_groups`, `reauth`, `refresh`, `dns`, `rekey_overlap`, `switch_delay`, `fragment_size`, more `dos` limits | |
| 6.12 | `keylog_file` is a file | it is a folder | Wireshark has one table for IKE and one for ESP |
| 6.13 | API on 127.0.0.1 | also `unix:/path` | file permissions decide who may use it |
| 6.13 | — | SIGHUP reloads the deny list | |
| 8.1 | a reqid per Child SA; the kernel picks the newest state | reqid = inner address, and the `out` policy names the SPI | the switch to a new SA is one atomic step |
| 8.4 | nftables is the second line of defence | permanent `block` policies for the pool and the core prefixes | with the rules of §8.4 alone, the core's packets to a *disconnected* HeNB would leave unencrypted |

## 6. Tests

```bash
scripts/check.sh            # format, vet, staticcheck, unit tests with -race, kernel tests, govulncheck
LAB=1 scripts/check.sh      # plus the lab tests
lab/rootless.sh lab/test-segwd.sh soak 300
go test ./internal/ike/sa -run xxx -fuzz FuzzPayloads -fuzztime 1h
```

The lab tests use strongSwan 6.1 and libreswan 5.4 as HeNBs, with and without NAT, and cover the
negative matrix of PLAN.md §12.3 (N1 to N20). Two of them test the test itself: a leak detector that
never fires proves nothing. The `keylog` suite lets `tshark` decrypt a capture with segwd's key log.

Don't edit `lab/test-segwd.sh` while it runs: bash reads a script piece by piece.

## 7. Limits

- **IPv4 only**, one Child SA per HeNB, no extended sequence numbers, no MOBIKE.
- **Device authentication only.** The optional hosting party authentication of TS 33.320 (EAP-AKA) is missing.
- **A restart disconnects every HeNB.** Nothing is saved, and there is no second SeGW to take over.
- **The SeGW's RSA signatures are always PKCS#1 v1.5 with SHA-256.** A HeNB that accepts only RSA-PSS needs an ECDSA certificate on this side.
- **Narrower selectors are negotiated but not enforced.** If a HeNB asks for part of a core prefix, the kernel policy still covers the whole prefix.
- **An outbound SPI must be unique.** The HeNB chooses it. If two HeNBs choose the same one, the second gets `TEMPORARY_FAILURE` and must try again.
- **The private key is a file.** There is no HSM support, but only `crypto.Signer` is used, so it can be added.
- **Detecting a revocation takes up to 1.5 × `revocation.refresh`** for a HeNB that is already connected.
- **It has never met a real HeNB**, only strongSwan, libreswan and its own test client, and nobody but its author has reviewed it. Don't put it on a real network without an independent security review.
