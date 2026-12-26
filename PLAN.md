# SeGW Project Plan

Version 0.1 · 2026-11-29

A from-scratch HeNB Security Gateway (3GPP TS 33.320):
- an **IKEv2 control plane in Go** (`segwd`)
- an **ESP data plane in C/DPDK** (`segw-dp`)
- a **Linux kernel XFRM backend** that comes first and is kept as the baseline

The system design is in [ARCHITECTURE.md](ARCHITECTURE.md). This plan refers to its sections as "ARCH §n".

---

## 0. How this project works

- **Purpose:** learn Go, C and DPDK by building a real, standards-conformant SeGW, and own every line of protocol code for security reasons.
- **Who writes the code:** you do. Claude reviews, explains, and gives hints, not finished code, unless you ask for code. Lab scaffolding (bash, swanctl configs) can be written for you on request.
- **From scratch means:** protocol encoding and decoding, state machines, key schedule, policy, ESP framing, IPC.
- **It does not mean:** hand-written cryptographic primitives. AES, GCM, SHA, RSA, ECDH, X.509 and OCSP parsing come from the Go standard library / `x/crypto`, and from DPDK cryptodev (ARCH §12.5).
- **Branches:** one per phase, named `phase/<id>-<slug>` (e.g. `phase/A3-ike-sa-init`). Small commits.
- **A phase is done when** all of these hold:
  1. every "Done when" item passes
  2. the check script is clean
  3. review findings are resolved
  4. the branch is merged to `main`

  Milestone exits get a tag (`v0.1-A`, `v0.2-B`, …).
- **Asking for a review:** say "review phase A3". Claude then:
  - runs the checks (§13)
  - reads the diff against ARCH, the RFCs and TS 33.320
  - reports findings by file and line, ranked, with hints

## 1. v1 target

v1 is done when all of these hold:
- A strongSwan **and** a libreswan HeNB attach with certificates, get an inner IP, and carry traffic to the core prefixes. This must work with and without NAT, in **both** mode K and mode D.
- Rekeying (Child and IKE SA), DPD, Delete and reconnect-replacement work. A 24-hour soak shows no leaks.
- Every TS 33.320 negative case in §12.3 is rejected and counted.
- CRL and OCSP revocation work, including kicking a revoked active HeNB.
- The management API serves sessions, the deny list, and the identity ↔ inner IP binding. Metrics are exported.
- A core host without a route to the inner pool can still answer the HeNBs, because the SeGW answers ARP for their inner addresses (ARCH §8.7). This works in both modes.
- `segw-dp` can be restarted without dropping IKE SAs (resync). A dead `segwd` makes the data plane fail closed.
- srsENB + srsUE (ZMQ) run S1 and user traffic to Open5GS through the SeGW.
- A performance report compares mode K and mode D on real NICs.

Out of v1: see ARCH §1.

## 2. Setup (do once)

**Packages** (Fedora 44; versions available today in brackets):

```bash
sudo dnf install iperf3 tcpreplay hping3 conntrack-tools valgrind cppcheck \
                 libcmocka-devel dpdk dpdk-devel dpdk-tools        # dpdk 24.11.4 LTS
# already present: golang 1.26, strongswan 6.0.7, wireshark-cli (tshark), nftables, meson,
#                  ninja, gcc, clang, clang-tidy, gdb, openssl-devel, podman, libreswan-minimal
```

**Go tools:**

```bash
go install golang.org/x/tools/gopls@latest
go install honnef.co/go/tools/cmd/staticcheck@latest
go install github.com/go-delve/delve/cmd/dlv@latest
go install golang.org/x/vuln/cmd/govulncheck@latest
go install golang.org/x/tools/cmd/stringer@latest
```

**Repository:**
- `~/work/secgw` is currently an untracked folder inside your home-directory git repo. Run `git init` inside it, and add `work/secgw/` to the home repo's `.gitignore`.
- `.gitignore`: `dp/build*/`, `bin/`, `lab/pki/**/*.key`, large captures (`*.pcapng` outside `testdata/`), and the ETSI PDFs if the repository will ever be public.

**Repository layout (target):**

```
secgw/
  go.mod
  ARCHITECTURE.md  PLAN.md
  cmd/      segwd  mkpki  segwctl  ikepeer  dpctl
  internal/ config  ike/{message,crypto,sa,server}  auth  auth/revoke  pool  registry
            dataplane/{fake,xfrm,dpdk}  ipc  api  metrics  keylog
  dp/       meson.build  meson_options.txt  .clang-tidy
            src/        main.c  config.c  port.c  punt.c  esp_in.c  esp_out.c  crypto.c  sa.c  ipc.c  stats.c
            src/lib/    pure C (no DPDK): classify.c  esp.c  replay.c  ipc_codec.c
            tests/      cmocka tests, libFuzzer targets
  ipc/      PROTOCOL.md  segw_ipc.h  testdata/*.bin
  lab/      netns-up.sh  netns-down.sh  swanctl/  static-xfrm.sh  static-sa.conf  nft/  tools/
  testdata/ ref/ (pcaps, golden key vectors)
  docs/     test-reports/  perf/  runbook.md
  scripts/  check.sh
```

## 3. Milestones at a glance

| Milestone | Outcome | Phases | Weeks (part-time, ~10–15 h/week) |
|---|---|---|---|
| **A** | Go SeGW working on kernel XFRM (mode K) | A0–A9 | 17–25 |
| **B** | DPDK ESP data plane with hand-configured SAs | B0–B3 | 8–9 |
| **C** | Go ⇄ C IPC, mode D end-to-end | C1–C4 | 5–6 |
| **D** | Robustness in both modes | D1–D3 | 3–4 |
| **E** | Operations: config, metrics, API, deployment | E1–E3 | 2–3 |
| **F** | End to end with srsENB / srsUE / Open5GS | F1 | 2 |
| **G** | Performance on real NICs, mode K vs mode D | G1 | 2–3 |
| | **Total** | | **≈ 39–52 weeks (9–12 months)** |

These are estimates for someone learning both languages; they will move. Milestone A is the largest and the most important: after it you have a working SeGW.

---

## 4. Milestone A: Go IKEv2 SeGW on kernel XFRM

### A0. Repository, toolchain, Go fundamentals (1 week)
- [ ] `git init`, `.gitignore`, `go mod init <module path>`.
- [ ] `scripts/check.sh` runs the Go checks of §13.
- [ ] Warm-up `cmd/echo`: a UDP echo server that shuts down cleanly on SIGINT/SIGTERM (`signal.NotifyContext`). Add a table-driven test that starts it on 127.0.0.1:0 and talks to it.

**Learn:** modules and packages, slices, maps, structs, methods, interfaces, errors (`%w`, `errors.Is/As`), `defer`, table-driven tests, `context`, goroutine basics. Resources: Tour of Go, Effective Go, Go by Example.

**Done when:** `scripts/check.sh` is clean and the echo test passes under `-race`.

**Review focus:** package layout, error style, test style.

### A1. Lab, test PKI, reference captures (1–2 weeks)
- [ ] Lab scripts `lab/netns-up.sh` / `netns-down.sh` for the topology in ARCH §15, with NAT and no-NAT variants. These are bash, not Go; ask if you want them written for you.
- [ ] `cmd/mkpki` (Go):
  - Operator root CA → SeGW certificate (SAN dNSName and CN `segw.operator.test`).
  - Vendor root CA → vendor intermediate → HeNB certificates (SAN dNSName `henb-0001.vendor.test`, …). RSA-2048 by default, plus a P-256 variant.
  - **Negative variants:** expired, not yet valid, wrong SAN, unknown CA, a chain longer than four (leaf + 4 intermediates), a CA without `IsCA`.
  - Writes PEM files; keys get mode 0600.
- [ ] HeNB strongSwan in the `henb` namespace (`lab/swanctl/henb.conf`):
  - `auth = pubkey`, `vips = 0.0.0.0`
  - `proposals = aes128gcm16-prfsha256-ecp256`, `esp_proposals = aes128gcm16`
  - `remote_ts = 172.16.0.0/24`
- [ ] **Reference SeGW:** strongSwan in the `segw` namespace, using the same certificates (`lab/strongswan/sswan.sh segw start`; see `lab/README.md`). Bring a tunnel up and ping the core.
- [ ] **Golden vectors:**
  - Capture on `s-out` with tshark into `testdata/ref/*.pcapng`.
  - Run the reference SeGW's charon with `ike = 4` logging. Lab only: level 4 prints secrets. Check exactly what your version prints.
  - Copy the nonces, SPIs, shared DH secret, SKEYSEED and SK_* values into `testdata/ref/keys.json`.
- [ ] Enter the keys in Wireshark's IKEv2 decryption table and confirm IKE_AUTH decrypts.

**Learn:** `crypto/x509` (templates, `CreateCertificate`, SANs, `KeyUsage`, `BasicConstraints`), `encoding/pem`, `flag`, file permissions.

**Done when:**
- The reference tunnel passes traffic.
- Wireshark shows a decrypted IKE_AUTH.
- The golden vectors are committed.
- `mkpki` tests parse its own output and verify the chains (the negative ones must fail verification).

**Review focus:** certificate templates (CA flags, key usage, serials, validity), key file handling.

### A2. IKEv2 message encoding and decoding (2–3 weeks), ARCH §6.1, RFC 7296 §3
- [ ] Typed constants with `stringer`: exchange types (34–37), payload types (33–48, 53), notify types, transform types/IDs, ID types, auth methods, CP types/attributes, TS types. Use ARCH §6.5–6.6 for the numbers you need.
- [ ] Header (28 bytes):
  - Flags: Initiator `0x08`, Version `0x10`, Response `0x20`.
  - Length checks.
- [ ] Generic payload header and payload-chain walking:
  - Next Payload, Critical bit, length bounds.
  - Keep unknown payloads raw, along with their critical bit.
- [ ] Payloads:
  - SA → Proposal → Transform → attributes. The Key Length attribute is TV format, type 14 with the AF bit set, so `0x800E`.
  - KE, Nonce, Notify, Delete, IDi/IDr, CERT, CERTREQ, AUTH, CP (+ attributes), TSi/TSr, Vendor ID.
  - SK and SKF as opaque bodies; crypto comes in A4.
- [ ] `Decode([]byte) (*Message, error)` and `(*Message).Encode() ([]byte, error)`. The encoder recomputes lengths and the Next Payload chain.
- [ ] Typed errors (truncated, bad length, unsupported critical payload, …). **No panics.**
- [ ] Decide and document whether decoded payloads alias the input buffer or copy it.
- [ ] Tests:
  - round-trip per payload
  - decode the A1 reference IKE_SA_INIT request and response, then re-encode them **byte-identical**
  - a table of malformed inputs
- [ ] Fuzz targets: `FuzzDecodeMessage`, `FuzzDecodeSA`, `FuzzDecodeTS`, `FuzzDecodeCP`. Run each for ≥ 10 min (`go test -fuzz=FuzzDecodeMessage -fuzztime=10m ./internal/ike/message`).

**Learn:** `encoding/binary`, slice aliasing and `copy`, `iota`, `go generate`, interfaces, custom error types, fuzzing.

**Done when:** byte-identical round-trips of the reference messages, fuzzers clean, statement coverage ≥ 85 % for the package.

**Review focus:** bounds checks, aliasing, API shape.

### A3. Server skeleton + IKE_SA_INIT responder (2–3 weeks), ARCH §6.2–6.6
- [ ] `internal/ike/crypto`:
  - transform registry, prf (HMAC-SHA2-256/384/512), prf+
  - DH groups 19, 20, 31 (and 14) with the encodings in ARCH §6.6
  - SKEYSEED and key split with the right lengths per suite
  - NAT-D hash, CERTREQ hash
- [ ] **Golden-vector tests:** feed the A1 nonces, SPIs and DH secret into your derivation; the results must equal strongSwan's SKEYSEED and SK_*.
- [ ] `internal/ike/server`:
  - UDP 500/4500 sockets (non-ESP marker, keep-alives)
  - dispatcher, half-open index
  - actor goroutines (inbox, timers), half-open timeout (30 s)
- [ ] IKE_SA_INIT steps 1–12 of ARCH §6.5, except cookies (A9). Includes the `INVALID_KE_PAYLOAD` and `NO_PROPOSAL_CHOSEN` paths.
- [ ] A retransmitted IKE_SA_INIT gets the stored response, byte-identical.
- [ ] `internal/keylog` (build tag `keylog`) writes Wireshark IKEv2 decryption-table lines.
- [ ] `cmd/segwd`: loads the config subset needed so far and runs the server.

**Learn:** `net.UDPConn`, goroutines, channels, `select`, `time.Timer`, context cancellation, `crypto/ecdh`, `crypto/hmac`, `crypto/rand`, `math/big`.

**Done when:**
- strongSwan proceeds to send IKE_AUTH, and Wireshark decrypts it using your key log.
- With the HeNB proposal `aes128gcm16-prfsha256-ecp384-ecp256` and `segwd` allowing only ECP-256, you send `INVALID_KE_PAYLOAD(19)` and strongSwan retries successfully.
- `go test -race ./...` is clean.

**Review focus:** state ownership (no shared mutable state outside the actor), timers, key-derivation correctness, stateless replies.

### A4. IKE_AUTH with certificates (3 weeks), ARCH §6.5–6.7
- [ ] SK protection:
  - AES-GCM per RFC 5282 (AAD, nonce = salt ‖ IV, counter IV)
  - AES-CBC + HMAC-SHA2-256-128 (encrypt-then-MAC, `hmac.Equal`)
- [ ] `internal/auth`:
  - trust store (explicit pool, **never nil**)
  - pipeline steps 1–7 of ARCH §6.7
  - identity policy (allow/deny)
  - auth method 14 for RSA and ECDSA; method 1 gated by config; method 2 rejected
- [ ] Our side: `crypto.Signer`, the RFC 7427 AlgorithmIdentifier prefix, IDr, CERT chain, AUTH.
- [ ] IKE_AUTH response:
  - on failure, `SK{N(AUTHENTICATION_FAILED)}`
  - on success in this phase, IDr/CERT/AUTH plus a Child SA error notify. The IKE SA is established without a Child SA; the Child SA comes in A5.
- [ ] Tests:
  - every `mkpki` negative certificate rejected, each for the right reason
  - **verify the HeNB's AUTH from the A1 reference capture** using the golden keys
  - interop with RSA and with ECDSA HeNB certificates

**Learn:** `x509.Certificate.Verify` and `VerifyOptions`, `crypto/rsa`, `crypto/ecdsa`, `crypto.Signer`, `crypto/cipher` (AEAD, CBC), `crypto/subtle`.

**Done when:**
- strongSwan logs that the IKE_SA was established.
- Every negative case gets `AUTHENTICATION_FAILED` and increments the right counter.
- A strongSwan HeNB configured with `auth = psk` is rejected.

**Review focus:**
- the order of verification steps
- `Roots` never nil; `KeyUsages` set deliberately
- constant-time comparisons
- the signed-octets construction
- nothing secret in logs

### A5. Child SA, CP payload, pool, registry (1–2 weeks), ARCH §6.8–6.9, §7
- [ ] ESP proposal selection (AES-GCM-16, No ESN), inbound SPI allocation (≥ 256), traffic-selector narrowing, `CFG_REPLY`, KEYMAT split.
- [ ] `internal/pool` (static map + dynamic range + hold time), `internal/registry`.
- [ ] `internal/dataplane`: the interface, the `fake` backend, and the **shared conformance test suite** (ARCH §7 rules 1–8). For rule 8, the `fake` backend records which inner addresses it would answer ARP for.
- [ ] Session replacement for the same identity / `INITIAL_CONTACT`, with the old-actor termination handshake (ARCH §6.2).
- [ ] Error notifies: `FAILED_CP_REQUIRED`, `INTERNAL_ADDRESS_FAILURE`, `TS_UNACCEPTABLE`, `NO_PROPOSAL_CHOSEN`.

**Learn:** `net/netip`, fakes and interfaces for testing, `sync.RWMutex`.

**Done when:**
- strongSwan shows the CHILD_SA established and the assigned virtual IP.
- The fake backend records `AddSA(in)`, `AddSA(out)`, `SetRoute` in that order, all before the response.
- A reconnect with the same identity replaces the old session.

**Review focus:** call ordering, registry consistency, pool edge cases (exhaustion, hold, static conflicts).

### A6. Kernel XFRM backend (2–3 weeks), ARCH §8
- [ ] `internal/dataplane/xfrm` on `NETLINK_XFRM` with `x/sys/unix`:
  - NEWSA/DELSA/GETSA/UPDSA/NEWPOLICY/DELPOLICY/FLUSH
  - NLM_F_ACK on every change
- [ ] `lab/tools/xfrm_sizes.c`: print `sizeof`/`offsetof` of every struct you mirror, and check that your Go encoding matches.
- [ ] Events: subscribe to `XFRMNLGRP_EXPIRE` and `XFRMNLGRP_MAPPING`.
- [ ] Sockets:
  - `UDP_ENCAP_ESPINUDP` on 4500
  - bypass policies on both IKE sockets
- [ ] Lab: `ip_forward`, the pool route, and the nftables ruleset from ARCH §8.4 (`lab/nft/segw-k.nft`).
- [ ] ARP answers for the inner addresses (ARCH §8.7), switched on with `dataplane.answer_arp`:
  - a second netlink socket, `NETLINK_ROUTE`: `RTM_NEWNEIGH` / `RTM_DELNEIGH` with the flag `NTF_PROXY`, one entry per HeNB, on the core interface
  - add the entry as the last step of `SetRoute` and remove it as the first step of `DelRoute`; `Flush` removes all entries inside the pool, also those left by a crashed `segwd`
  - set `proxy_delay` of the core interface to 0 (the default delays each answer by up to 0.8 s)
  - refuse to start if the pool route leads to the core interface, because the kernel then never answers
- [ ] Lab: a switch for `lab/netns-up.sh` that gives `core` the pool as a directly connected network (`10.200.0.0/24 dev c0`) instead of the route through the SeGW. `core` then looks for the HeNBs with ARP, like a real MME without a route.
- [ ] Run the conformance suite against `xfrm` (root, inside the netns).
- [ ] Test oracle: read state back with `ip xfrm state` / `ip xfrm policy` / `ip neigh show proxy`. `vishvananda/netlink` is allowed in tests only.

**Learn:** system calls, netlink framing and attributes, C struct layout in Go, capabilities, cleaning up after partial failure, ARP and proxy ARP.

**Done when:**
- `ping` both ways between `henb` and `core` works without NAT and through the `nat` namespace.
- `tcpdump -ni s-out` shows only IKE and ESP / UDP 4500.
- A plaintext packet injected on `s-out` with a spoofed inner source is dropped.
- After teardown, zero XFRM states, policies and proxy ARP entries remain.
- With the lab switch above:
  - `answer_arp` off: `core` gets no ARP answer and can't reach the HeNB (this proves that the test works)
  - `answer_arp` on: ping works both ways, and `tcpdump -eni s-core arp` shows the answer with the MAC address of `s-core`
  - no answer for a pool address without a session, for the address of a HeNB that has disconnected, or for a request that arrives on `s-out`

**Review focus:** netlink error handling, struct layout, cleanup paths, no ARP answer without a session.

### A7. Lifecycle (2–3 weeks), ARCH §6.4–6.5, §11.2–11.5
- [ ] INFORMATIONAL: DPD reply, Delete IKE, Delete ESP (with the paired response).
- [ ] Our requests: DPD (using `QuerySA` last-used), Delete, the retransmission schedule (4 s × 1.8ⁿ, 5 tries), teardown on give-up.
- [ ] CREATE_CHILD_SA:
  - Child SA rekey, with and without PFS, including the outbound switch rule
  - IKE SA rekey, moving the Child SAs
  - `NO_ADDITIONAL_SAS`
- [ ] Time-based hard lifetimes, `Expire` events, `Mapping` → `UpdateSA`, and address updates from authenticated IKE.
- [ ] Internal admin-kick hook (the API comes in E2).

**Learn:** state machines, many timers, the race detector, goroutine-leak checks (`runtime.NumGoroutine` before and after tests).

**Done when:**
- **24-hour soak:** the strongSwan HeNB uses `rekey_time = 5m` (child) and `15m` (IKE) under continuous traffic. The goroutine count is stable, the XFRM state count returns to 2 per Child SA after each rekey (4 during the overlap), and rekey losses are measured and explained.
- Killing strongSwan gets the session torn down within the DPD delay plus about 165 s.
- Restarting strongSwan replaces the old session.
- A NAT port change recovers. Use `masquerade random` in the nat netns plus `conntrack -F` to force a new port.

**Review focus:** message-ID handling, retransmissions, rekey ordering, leaks.

### A8. Revocation, authorization, policy (1–2 weeks), ARCH §6.7
- [ ] `mkpki`:
  - CRLs (`x509.CreateRevocationList`)
  - certificates carrying CRL Distribution Points / AIA OCSP URLs
  - a SeGW certificate with AIA OCSP when an operator OCSP server is configured (§7.2.5.2.1)
- [ ] A small Go OCSP responder (`mkpki ocsp-serve`, using `ocsp.CreateResponse`) and a CRL file server, both in the `core` namespace.
- [ ] `internal/auth/revoke`:
  - CRL fetch, verification, `NextUpdate` caching
  - OCSP request, response verification, freshness checks, caching
  - strict and soft-fail modes
  - an HTTP transport with `Proxy: nil` and timeouts
- [ ] Re-check active sessions when a CRL refreshes; kick revoked ones.
- [ ] Deny-list file (reloaded on SIGHUP), allow patterns, the `Authorizer` interface with an allowlist implementation.

**Done when:**
- Revoked certificates are rejected through CRL and through OCSP.
- With the responder down, strict mode rejects and soft mode accepts and counts.
- Revoking an active HeNB's certificate deletes its session within one CRL refresh.

**Review focus:** signature and freshness checks on CRL and OCSP, cache expiry, timeouts.

### A9. Hardening and conformance (2–3 weeks), ARCH §6.10, §12
- [ ] Cookies (threshold 30, 3 per IP, secret rotation), a per-IP IKE_SA_INIT rate limit, a hard cap on half-open SAs.
- [ ] RFC 7383 fragmentation:
  - announce support
  - reassemble SKF with limits
  - fragment our own large IKE_AUTH responses (1,280-byte datagrams)
- [ ] `cmd/ikepeer`: a minimal **test initiator** built from your encoder. It must be able to send deliberately wrong messages for §12.3, plus floods. strongSwan may refuse to build some invalid messages.
- [ ] Automate the TS 33.320 negative matrix (§12.3).
- [ ] Fuzz campaign: all decoders, the SK decrypt path, fragment reassembly. ≥ 1 hour each; fix every finding.
- [ ] Interop: libreswan as the HeNB, in its own namespace or a container. Cover certificate auth, CP, NAT-T and fragmentation.
- [ ] `govulncheck` clean.

**Done when:**
- The matrix is all green and the fuzzers are clean.
- strongSwan **and** libreswan pass attach / rekey / DPD / replace.
- A HeNB with a large chain (RSA-4096 leaf + intermediate) connects using IKE fragmentation.

**Milestone A exit:** tag `v0.1-A`. You now have a working mode-K SeGW.

---

## 5. Milestone B: DPDK ESP data plane with hand-configured SAs

### B0. C toolchain (1 week)
- [ ] `dp/meson.build`:
  - `c_std=gnu11`, `warning_level=2` (`-Wall -Wextra`), `werror=true`
  - a `dpdk` feature option, so the pure library and its tests build without DPDK
- [ ] Pure C in `dp/src/lib/` (no DPDK headers). cmocka tests built with `-Db_sanitize=address,undefined`.
- [ ] `.clang-tidy` (meson then provides a `clang-tidy` target); `cppcheck` optional.
- [ ] Warm-up: a UDP echo server using `epoll` + `signalfd`, with its pure helper functions unit-tested.

**Learn:** C11, pointers and ownership, headers and linkage, `errno`, meson, sanitizers, gdb. Read *Modern C* (Gustedt) alongside.

**Done when:** `meson test` is clean under ASan/UBSan and clang-tidy is clean.

### B1. DPDK forwarder (2 weeks), ARCH §9.1–9.2
- [ ] Check the Fedora DPDK build has the drivers you need: `rpm -ql dpdk | grep -iE 'af_packet|af_xdp|virtio|ipsec_mb|openssl'`.
- [ ] Hugepages: 512 × 2 MB with `dpdk-hugepages.py`. Use `--no-huge` only for the very first experiments.
- [ ] `segw-dp` skeleton:
  - EAL init, argument parsing (ARCH §9.12), mbuf pool
  - two `net_af_packet` ports in the `segw` namespace
  - one worker forwarding outer ↔ core with static next-hop MACs
  - per-lcore counters and a telemetry command
  - clean stop on SIGINT/SIGTERM, then port stop/close and `rte_eal_cleanup`
- [ ] Lab:
  - Apply the AF_PACKET caveat setup (ARCH §9.2: no IP, `arp off`, nft `netdev` ingress drop).
  - Add static neighbour entries in the neighbouring namespaces, because there is no ARP yet.
  - Add temporary plain routes, so the DP acts as a simple router for this phase.

**Learn:** EAL, lcores, mbufs, mempools, burst I/O, `rte_ether_hdr` / `rte_ipv4_hdr`, telemetry.

**Done when:**
- ping and iperf3 pass through the DP.
- `dpdk-telemetry.py` shows your counters.
- After 10 minutes of iperf3, the mbuf pool's in-use count returns to its starting value.

### B2. Classification, punt, exception path (2 weeks), ARCH §9.3 steps 1–3, §9.5
- [ ] Pure `classify(buf, len)` returning ESP / ESP-in-UDP / IKE / keep-alive / ARP / ICMP / DROP. Add cmocka tests and a libFuzzer target.
- [ ] Exception path:
  - the `virtio_user` port; script the `segw-tap` IP and MAC setup
  - punt ring, main-lcore slow-path loop
  - `rte_meter` policer
- [ ] Core-port ARP responder (ARCH §9.5):
  - a pure function in `dp/src/lib/` that checks a request and builds the reply; cmocka tests and a libFuzzer target
  - in this phase it answers only for the core-port IP; the inner addresses follow in B3 and C2
- [ ] Remove the static neighbours on the outer side; the kernel now does ARP through the TAP.

**Done when:**
- `ping 198.51.100.1` from `henb` gets exactly one reply.
- `arping -I c0 172.16.0.1` from `core` gets exactly one reply per request, and a request for an unknown address gets none.
- `segwd` from Milestone A, running with the **fake** backend and bound on `segw-tap`, completes IKE with strongSwan through the punt path.
- An hping3 flood to UDP 500 raises the policer counter without reducing forwarding throughput.

### B3. ESP data path with hand-configured SAs (3–4 weeks), ARCH §9.3–9.8
- [ ] Pure helpers in `dp/src/lib/`:
  - the replay window (RFC 4303 Appendix A)
  - padding and trailer build/parse
  - nonce and AAD construction

  Add cmocka tests, plus a fuzz target on trailer parsing.
- [ ] Cryptodev: `crypto_aesni_mb` (or `crypto_openssl`), sessions, op pool, per-burst enqueue/drain (ARCH §9.6 RCU rule).
- [ ] Inbound and outbound pipelines (ARCH §9.3, §9.4). SAs come from `lab/static-sa.conf`, read at start-up; there is no IPC yet.
- [ ] `--answer-arp`: the ARP responder also answers for every inner address in the route table (here: from `lab/static-sa.conf`).
- [ ] Lab peer: the kernel XFRM in `henb`, set up by `lab/static-xfrm.sh` with the same keys and no IKE, in a raw-ESP variant and a UDP-encapsulated variant.
- [ ] Wireshark ESP SA entries for both directions.

**Learn:** mbuf headroom/tailroom (`rte_pktmbuf_prepend/adj/trim`), cryptodev ops, burst processing, atomics.

**Done when:**
- ping and iperf3 work between `henb` and `core` over ESP, raw and UDP-encapsulated, and Wireshark decrypts them.
- With the lab switch from A6 (`core` has no route through the SeGW), ping works with `--answer-arp` and fails without it.
- A replayed packet (tcpreplay) is dropped and counted.
- Traffic with a spoofed inner source is dropped (policy counter). To create it, a `henb` XFRM policy `src 0.0.0.0/0` lets `ping -I <other address>` be encrypted.
- With NAT-T, `ping -M do -s 1410 <henb inner>` from `core` passes (1,438-byte inner packet), and `-s 1411` is dropped and counted as MTU.

**Milestone B exit:** tag `v0.2-B`.

---

## 6. Milestone C: IPC and mode-D integration

### C1. IPC protocol spec and encoders (1 week), ARCH §10
- [ ] `ipc/PROTOCOL.md`: byte layouts of every message, the order of the GET_STATS counters, status codes, lifecycle.
- [ ] `ipc/segw_ipc.h`: C definitions with `_Static_assert` on every size and offset. Encode/decode functions in `dp/src/lib/ipc_codec.c`.
- [ ] `internal/ipc` (Go) encode/decode.
- [ ] Golden vectors in `ipc/testdata/*.bin`: Go writes and C reads, and C writes and Go reads.
- [ ] Fuzz both decoders.

**Done when:** the cross-language golden tests pass in both directions and the fuzzers are clean.

### C2. DP control thread and dynamic tables (2 weeks), ARCH §9.1, §9.7–9.8, §10.6
- [ ] IPC server on `rte_thread_create_control()`: `SO_PEERCRED` check, single client, heartbeat watchdog.
- [ ] Tables:
  - `rte_hash` with `RTE_HASH_EXTRA_FLAGS_RW_CONCURRENCY_LF` + `rte_hash_rcu_qsbr_add`
  - workers register and report quiescent state
  - deferred free: crypto session freed, memory zeroed
  - the main lcore registers as a reader too, because its ARP responder looks up the route table
- [ ] Handle every request; raise the EXPIRE / MAPPING / FIRST_USE events.
- [ ] `cmd/dpctl` (Go) drives the IPC by hand. Replace B3's static SA file with dpctl scripts.

**Learn:** RCU, lock-free readers, memory ordering, Unix-socket servers in C.

**Done when:**
- SAs are added and deleted during full-rate iperf3 with no crash and no leak; a delete stops traffic immediately.
- With `--answer-arp`, ARP answers for an inner address start with ROUTE_SET and stop with ROUTE_DEL or FLUSH.
- QUERY_SA counters agree with iperf3.
- 3 s of IPC silence triggers the watchdog FLUSH.

### C3. Go DPDK backend (1–2 weeks), ARCH §7, §10
- [ ] `internal/dataplane/dpdk`:
  - connection manager, request-id correlation, per-request timeouts
  - event channel
  - reconnect with back-off, resync from `segwd`'s state, `Ready()`

**Done when:** the shared conformance suite passes for `fake`, `xfrm` **and** `dpdk`.

### C4. Integration (1 week), ARCH §11.1, §11.6–11.7
- [ ] `segwd` with `dataplane.type = "dpdk"`, bound on `segw-tap`.
- [ ] Re-run the Milestone A end-to-end tests in mode D: attach, NAT, rekey, DPD, replacement, ARP answers.
- [ ] Chaos tests:
  - `kill -9 segw-dp` during iperf3 → resync, traffic returns
  - `kill -9 segwd` → fail closed, then the HeNB reconnects after the restart
  - `kill -STOP segwd` for 5 s → the DP flushes; after `-CONT` it resyncs

**Done when:** all of the above pass in both modes.

**Milestone C exit:** tag `v0.3-C`.

---

## 7. Milestone D: Robustness (3–4 weeks)

### D1. Lifecycle in mode D
- [ ] Rekey switching on FIRST_USE / Delete / fallback; overlap timers.
- [ ] EXPIRE soft/hard from DP counters: set a small `hard_packets` to trigger it.
- [ ] MAPPING after a NAT port change (`masquerade random` + `conntrack -F`).

### D2. MTU and fragmentation (decide O6)
- [ ] Reassemble fragmented outer ESP (`rte_ip_frag`).
- [ ] Handle oversized outbound packets: outer fragmentation, or ICMP "fragmentation needed" towards the inner sender.
- [ ] TCP MSS clamp to 1,398 in both directions. Verify with iperf3 TCP and with ping size sweeps.

### D3. Floods, exhaustion, soak
- [ ] `ikepeer` flood mode: cookies engage; the punt policer protects the workers.
- [ ] A deliberately tiny mbuf pool: drops are counted, nothing crashes, and it recovers.
- [ ] 24-hour soak in **both** modes, 5-minute child and 15-minute IKE rekeys under traffic. Goroutines, XFRM states, DP mempool in-use and SA counts must stay stable.

**Done when:** all pass, and a report is written in `docs/test-reports/`.

**Milestone D exit:** tag `v0.4-D`.

---

## 8. Milestone E: Operations (2–3 weeks)

### E1. Config, logging, metrics, health
- [ ] Complete config validation (ARCH §6.12), including `answer_arp` and `core_interface`.
- [ ] Structured `slog` fields.
- [ ] The Prometheus text exposition writer and the metrics in ARCH §14, including DP stats re-exported from GET_STATS.
- [ ] `/v1/health`, including clock sync: read the kernel's `STA_UNSYNC` status with `unix.Adjtimex`.

### E2. Management API and CLI (ARCH §6.13)
- [ ] Sessions, kick, the deny list (PUT also kicks), the binding lookup, `segwctl`.

### E3. Deployment
- [ ] systemd units with the hardening in ARCH §12.4, the `segw` user and group, a tmpfiles entry for `/run/segw`, a hugepage setup step.
- [ ] Release builds never set the `keylog` tag; CI checks that.
- [ ] `docs/runbook.md`: start/stop order, rotating the SeGW certificate, updating CAs and the deny list, DP restart, reading the metrics, a troubleshooting table.
  - One row for a missing way back: the HeNB's packets reach the MME, but nothing returns. If `tcpdump -ni <core interface> arp` shows `who-has <inner IP>` without an answer, add the route on the MME or switch on `answer_arp`.

**Done when:**
- A fresh VM install following the runbook works.
- Prometheus scrapes the metrics.
- An API kick works, and the binding lookup returns the right identity.

**Milestone E exit:** tag `v0.5-E`.

---

## 9. Milestone F: End to end with a real RAN stack (2 weeks)

- [ ] srsRAN 4G eNB + srsUE over ZMQ (no radio) on the HeNB side. strongSwan holds the tunnel, and srsENB binds S1 to the inner IP.
- [ ] Open5GS, either:
  - locally in the `core` namespace (container or build), or
  - the lab Open5GS host, with a return route to `10.200.0.0/24`. If you can't change its routing and it looks for the HeNBs with ARP in the SeGW's core network, use `answer_arp` instead.
- [ ] Keep UE packets ≤ 1,402 bytes, by setting the PDN MTU, or rely on the MSS clamp for TCP (ARCH §9.6).
- [ ] Tests:
  - S1 Setup over the tunnel; UE attach; ping and iperf3 from the UE
  - a Child SA rekey and a DPD cycle during UE traffic
  - a `segw-dp` restart during UE traffic

  Run all of them in both modes.

srsENB behaves as a macro eNB, which is fine: the SeGW doesn't depend on the eNB type.

**Done when:** all of the above pass in both modes.

**Milestone F exit:** tag `v0.6-F`.

---

## 10. Milestone G: Performance (2–3 weeks; needs hardware)

- [ ] **Hardware:**
  - two DPDK-supported 10G+ ports (Intel E810/X710 or NVIDIA ConnectX-5/6), or SR-IOV VFs in the lab VMs
  - a traffic-generator host
  - the laptop's Realtek NIC is not a target
- [ ] Multiple DP workers: RSS, one queue and one crypto queue pair per worker.
- [ ] **Load:**
  - `ikepeer` load mode measures tunnel set-up rate and maximum tunnel count.
  - For the encrypt path, send plaintext into the core port.
  - For the decrypt path, run a **second `segw-dp`** with mirrored hand-configured SAs as the HeNB-side encryptor.
- [ ] **Measurements:**
  - Mpps and Gbps per core at 64 / 512 / 1,400-byte inner packets, in both directions, in mode K and mode D on the same hardware
  - IKE set-up rate with RSA-2048 vs ECDSA P-256 HeNB certificates
- [ ] **Profiling:** `pprof` for `segwd`; `perf` plus flame graphs for `segw-dp`.

**Done when:** `docs/perf/report.md` documents the method, the numbers and the capacity decision (O9).

**Milestone G exit:** tag `v1.0`.

---

## 11. Stretch goals (after v1, any order)

- EAP-AKA hosting-party authentication: RFC 4739 multiple authentication, RFC 4187, Milenage in Go, a RADIUS or Diameter client to the AAA (§7.3, Annex A.2).
- OCSP inside IKEv2 (RFC 4806).
- IPv6, outer and inner.
- PKCS#11 / HSM behind `crypto.Signer`.
- Inline crypto offload (`rte_security`) on NICs that support it.
- High availability with SA and sequence-number sync. With `answer_arp`, the machine that takes over must also announce the inner addresses (gratuitous ARP), or the core keeps sending to the old MAC address.
- Dynamic neighbour resolution in the DP.
- Operator PKI enrolment for HeNBs (CMPv2, TS 33.310), which HeNB-to-HeNB X2 over IPsec needs.

---

## 12. Testing strategy

### 12.1 Layers

| Layer | What | Where |
|---|---|---|
| Unit | pure functions: encoders, crypto helpers, replay window, trailer, IPC codecs, pool | every phase |
| Golden vectors | strongSwan reference keys and messages (A1); cross-language IPC vectors (C1) | A2–A4, C1 |
| Fuzz | every decoder in Go and C, SK decrypt path, IKE fragment reassembly, classify, ARP requests | A2, A9, B2, B3, C1 |
| Conformance | one suite run against every Dataplane backend (ARCH §7) | A5, A6, C3 |
| Integration (lab) | netns topology, strongSwan / libreswan HeNBs, NAT and no-NAT | A3 onwards |
| Negative / conformance | the TS 33.320 matrix (§12.3) | A9, re-run in C4 |
| Chaos | process kills, IPC stalls, pool exhaustion, floods | C4, D3 |
| Soak | 24 hours with rekeys under traffic, leak checks | A7, D3 |
| Performance | §10 | G |

### 12.2 Interop matrix

| HeNB | Auth | NAT | Fragmentation | Mode K | Mode D |
|---|---|---|---|---|---|
| strongSwan 6.0.x | RSA-2048 | no / yes | off / on | A7 | C4 |
| strongSwan 6.0.x | ECDSA P-256 | yes | off | A7 | C4 |
| libreswan 5.x | RSA-2048 | no / yes | on | A9 | C4 |
| srsENB behind strongSwan | RSA-2048 | yes | off | F | F |

### 12.3 TS 33.320 negative matrix (each must be rejected **and** counted)

| # | Case | Expected result | Tool |
|---|---|---|---|
| N1 | PSK authentication (auth method 2) | AUTHENTICATION_FAILED | strongSwan `auth = psk` |
| N2 | HeNB certificate from an unknown CA | AUTHENTICATION_FAILED | `mkpki` variant |
| N3 | Expired / not-yet-valid HeNB certificate | AUTHENTICATION_FAILED | `mkpki` variant |
| N4 | IDi ≠ certificate SAN | AUTHENTICATION_FAILED | `ikepeer` |
| N5 | IDi type not FQDN | AUTHENTICATION_FAILED | `ikepeer` |
| N6 | More than 4 certificates | AUTHENTICATION_FAILED (O4) | `ikepeer` |
| N7 | Bad AUTH signature | AUTHENTICATION_FAILED | `ikepeer` |
| N8 | Revoked (CRL) / revoked (OCSP) / responder down in strict mode | AUTHENTICATION_FAILED | A8 lab |
| N9 | Denied identity | AUTHENTICATION_FAILED | deny list |
| N10 | No CP request | FAILED_CP_REQUIRED | `ikepeer` |
| N11 | Unacceptable proposals | NO_PROPOSAL_CHOSEN | strongSwan proposals |
| N12 | Wrong KE group | INVALID_KE_PAYLOAD, then success | strongSwan proposals |
| N13 | Unacceptable traffic selectors | TS_UNACCEPTABLE | `ikepeer` |
| N14 | Plaintext from outside to a core prefix | dropped (§4.4.3) | `ping` / `hping3` |
| N15 | ESP with a spoofed inner source | dropped, policy counter | static XFRM trick (B3) |
| N16 | Replayed ESP | dropped, replay counter | tcpreplay |
| N17 | Second connection with the same identity | old session removed (Annex A.1 step 9) | strongSwan restart |
| N18 | Silent peer | session removed after DPD | `kill -STOP` charon |
| N19 | IKE_SA_INIT flood | cookies required; workers unaffected | `ikepeer` flood |
| N20 | Garbage on UDP 500/4500 | dropped, no crash | fuzz corpus replay |

## 13. Review checklist (run before asking for review)

**Go** (`scripts/check.sh`):

```bash
test -z "$(gofmt -l .)"
go vet ./...
staticcheck ./...
go test -race ./...
govulncheck ./...
```

**C:**

```bash
meson setup dp/build-test dp -Ddpdk=disabled -Db_sanitize=address,undefined && meson test -C dp/build-test
meson setup dp/build dp && ninja -C dp/build          # -Werror build with DPDK
ninja -C dp/build clang-tidy
```

**What the review looks for:**
- correctness against ARCH, the RFCs and TS 33.320
- input handling (bounds, limits, no panics or crashes)
- secrets (no logging, constant-time comparisons, zeroing in C)
- concurrency (ownership, races, RCU rules)
- resource cleanup on every error path
- tests for every behaviour that was added

## 14. Reading list

| When | Read |
|---|---|
| A0 | Tour of Go, Effective Go, Go by Example |
| A2–A7 | RFC 7296 (main reference). RFC 5282, 5903, 8031, 3526, 6989 for A3–A4; RFC 7427 for A4; RFC 7383 for A9 |
| A3 onwards | *100 Go Mistakes and How to Avoid Them* (concurrency chapters first) |
| A4, A8 | RFC 5280, RFC 6960; TS 33.320 §5.2, §7.2–7.5; TS 33.310 §6.1 (download) |
| A6 | `ip-xfrm(8)`, `<linux/xfrm.h>`, the netlink man page `netlink(7)`; for ARP: RFC 826, RFC 1027 (proxy ARP), `arp(7)`, `rtnetlink(7)`, `ip-neighbour(8)` |
| B0 | *Modern C* (Gustedt); SEI CERT C rules for memory and integers |
| B1–C2 | DPDK Programmer's Guide (EAL, Mbuf, Mempool, Hash, LPM, RCU, Cryptodev, IPsec library); the l2fwd and l3fwd examples; the "Virtio_user as Exception Path" how-to |
| B3 | RFC 4303, RFC 3948, RFC 4106, RFC 6040 |
| Before freezing algorithms | TS 33.210 §5.3–5.4 (download): resolves O1 |

**Read for behaviour, never copy:** strongSwan `src/libcharon/sa/ikev2/` (tasks, `keymat_v2.c`); DPDK `examples/ipsec-secgw`; free5gc `ike` (Go).

## 15. Open decisions to resolve along the way

See ARCH §16 (O1–O11). The earliest needed:
- **O1** (algorithms): before A3 freezes the suite.
- **O2** (certificate profile): before A4.
- **O4** (more than 4 certificates): in A4.
- **O11** (ARP answers for the inner addresses): in A6.
- **O6** (DF / PMTU): in D2.
- **O7** (binding consumer): before E2.
