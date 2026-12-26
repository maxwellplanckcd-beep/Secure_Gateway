# SeGW: System Architecture

Version 0.1 · 2026-11-29 · Status: design baseline for implementation

This document describes a Security Gateway (SeGW) for LTE Home eNodeBs (HeNBs), written from scratch.
It follows 3GPP TS 33.320 v16.0.0 (Security of H(e)NB).

- **Control plane:** an IKEv2 responder written in Go (`segwd`).
- **Data plane:** ESP, handled either by the Linux kernel (XFRM, "mode K") or by a DPDK application written in C (`segw-dp`, "mode D").

The build order and milestones are in [PLAN.md](PLAN.md).

Notation used throughout:
- `§x.y` refers to TS 33.320 unless another document is named.
- "RFC 7296 §x" refers to IKEv2.
- Values marked **(ours)** are design choices to be tuned in testing.
- Values marked **(strongSwan default)** were copied from strongSwan 6.0.7's documented defaults as reference points.

---

## 1. Scope

**In v1**
- IKEv2 **responder only** (RFC 7296). The HeNB always initiates (§7.4).
- Certificate-based device authentication. Pre-shared-key authentication is rejected (§7.2.5.1).
- One Child SA per HeNB, ESP tunnel mode, IPv4 outer and inner addresses.
- Inner IP assignment with the CP payload, NAT traversal (UDP 4500), Dead Peer Detection (DPD), rekeying initiated by the HeNB, and Delete (§7.4).
- Revocation checking with CRL and OCSP, a deny list, and an optional authorization hook (§7.2.2, §7.5).
- Two data-plane backends behind one Go interface: kernel XFRM (mode K) and DPDK (mode D).
- A management API that exposes sessions and the **HeNB identity ↔ inner IP binding**. The HeNB GW and HeMS need this binding for the identity check in §4.4.9.

**Not in v1** (stretch goals or out of scope)
- EAP-AKA hosting-party authentication (§7.3, RFC 4739, RFC 4187).
- OCSP inside IKEv2 (RFC 4806).
- IPv6.
- IKEv1 and pre-shared keys.
- MOBIKE, transport mode, initiator mode.
- Direct HeNB–HeNB links (§11).
- The non-IPsec layer-2 backhaul option (§4.4.5).
- A second inner address for an L-GW (§4.4.7).
- High availability.

## 2. Terms

| Term | Meaning |
|---|---|
| HeNB | Home eNodeB: the femtocell, always the IKEv2 initiator |
| SeGW | Security Gateway: this system, always the IKEv2 responder |
| `segwd` | The Go control-plane daemon (IKEv2, policy, management) |
| `segw-dp` | The C/DPDK data-plane process (mode D only) |
| IKE SA | The IKEv2 security association that protects IKE messages |
| Child SA | A pair of ESP SAs (one inbound, one outbound) that carries HeNB traffic |
| SPI | Security Parameter Index: 8 bytes for IKE, 4 bytes for ESP |
| Outer IP | The HeNB's public address as the SeGW sees it, possibly after NAT |
| Inner IP | The address the SeGW assigns to the HeNB inside the tunnel ("remote IP" in §7.4) |
| Core prefixes | Operator networks a HeNB may reach: HeNB GW, MME, S-GW, HeMS, time server |
| CP payload | IKEv2 Configuration payload (RFC 7296 §3.15). Not "control plane" |
| Identity | The HeNB's FQDN: IDi in IKE_AUTH, equal to a dNSName SAN in its certificate (§7.2.5.2.1) |
| Mode K / mode D | Data plane in the Linux kernel (XFRM) / data plane in `segw-dp` (DPDK) |

## 3. System context

```
          untrusted access                                 operator security domain
 ┌────┐ LTE-Uu ┌──────┐ broadband  ┌───────────────┐       ┌─────────────────────────────────────┐
 │ UE ├───────►│ HeNB ├─(NAT/FW)──►│     SeGW      ├──────►│ HeNB GW · MME · S-GW · HeMS · NTP   │
 └────┘        └──────┘ IKEv2 +    │ (this system) │ core  │ (reached on the core prefixes)      │
                        ESP or     └───┬───────┬───┘ port  └─────────────────────────────────────┘
                        ESP-in-UDP     │       │
                        (port 4500)    │       │ management API (identity ↔ inner IP binding,
                                       │       │ sessions, deny list) → automation, HeNB GW, HeMS
                                       ▼
                         CRL / OCSP servers (operator or vendor, §7.2.2)
```

Every HeNB connection to the HeNB GW or core runs through the tunnel (§4.2.2, §4.4.5). The SeGW filters out all unauthenticated traffic (§4.4.3).

## 4. Requirements traceability (TS 33.320 v16.0.0)

| Clause | Requirement (paraphrased) | Where it is met |
|---|---|---|
| §4.4.3 | The HeNB authenticates the SeGW with a SeGW certificate signed by an operator-trusted CA | §6.7: SeGW credential; the test PKI's operator root |
| §4.4.3, §5.2 | The SeGW authenticates the HeNB with the HeNB certificate | §6.7: authentication pipeline |
| §4.4.3 | Access to the HeNB GW or core only after all required authentications | §6.5: no data-plane state before IKE_AUTH succeeds |
| §4.4.3 | Unauthenticated traffic from the HeNB is filtered at the SeGW | §8.4 (nftables + XFRM policies), §9.3 (DP classifier and policy) |
| §4.4.5 | IKEv2-based backhaul with integrity, confidentiality and replay protection | §6.6, §8, §9.6 |
| §4.4.5 | Compatible with common NAT/NAPT and firewall traversal | §6.3, NAT detection, UDP 4500 |
| §5.2 | FQDN identifiers; the SeGW's IP address is used as identifier when no DNS is available | §6.12 `identity.id_type` = `fqdn` or `ipv4` |
| §7.2.2 | The SeGW supports CRL or OCSP or both; which method and which servers is operator-configurable | §6.7 revocation |
| §7.2.2 | The SeGW may contact the CRL/OCSP servers named in the HeNB certificate | §6.7 revocation (`use_cert_urls`) |
| §7.2.4 | Process HeNB certificate paths of up to four certificates; intermediates from CERT payloads; root from the local store; check validity time; check revocation if configured | §6.7 steps 4–9 |
| §7.2.5.1 | IKEv2 profile of TS 33.210 §5.4.2, without pre-shared secrets; RSA signatures supported; IDi in the first IKE_AUTH; IDi usable for policy; CERTREQ in the IKE_SA_INIT response; certificate chain in IKE_AUTH; CERT encoding type 4 | §6.5, §6.6, §6.7; algorithm set to be confirmed (§16, O1) |
| §7.2.5.2.1 | HeNB certificate carries the FQDN in subjectAltName, equal to IDi | §6.7 step 6 |
| §7.2.5.2.1 | If the operator provides OCSP, the SeGW certificate carries the OCSP server information (not required with RFC 4806) | `mkpki` profile (PLAN A8) |
| §7.4 | The HeNB initiates; at least one tunnel; on request the SeGW should allocate an inner IP | §6.8 |
| §7.4 | NAT detection, UDP encapsulation, HeNB-initiated keep-alives, IKE and IPsec SA rekeying, DPD | §6.3, §6.5 |
| §7.4 | The HeNB offers ESP transforms; the SeGW selects per TS 33.210 §5.3 | §6.6 (confirm with O1) |
| §7.5 | Optional AAA authorization of the certificate identity, separate from revocation; OCSP may answer "revoked" for unauthorised devices | §6.7 authorization hook |
| Annex A.1 step 4 | A per-identity profile may force device-only or combined authentication | §6.12 `profiles` (v1: device only) |
| Annex A.1 step 6 | The SeGW handles the INTEGRITY_INFO notify by local policy | §6.5: log it, keep it for statistics |
| Annex A.1 step 9 | Delete any old IKE SA for the same HeNB | §6.5, §11.5 |
| §4.4.9 | The network verifies that the identity used at S1 equals, or securely maps to, the identity authenticated at the SeGW | §6.9: binding API consumed by the HeNB GW (O7) |
| §4.4.1 | Only algorithms of adequate cryptographic strength | §6.6 proposal configuration |
| §7.3, A.2 | Optional EAP-AKA hosting-party authentication | Stretch goal |

## 5. Deployment modes and processes

### 5.1 Mode K: Go control plane + kernel XFRM

```
            outer interface (198.51.100.1)                   core interface (172.16.0.1)
 HeNB ═════════════════╦══════════════════════════════════════════════╦══════════► core prefixes
                       ║ UDP 500 / UDP 4500 (IKE)                      ║
                       ║ ESP or ESP-in-UDP → Linux XFRM (decrypt/encrypt, replay, lifetimes)
                       ▼                                               ║
              ┌──────────────────────────── segwd (Go) ───────────────────────────────┐
              │ IKE sockets · IKE SAs · auth/revocation · pool · registry · API       │
              │ dataplane/xfrm: XFRM netlink (states, policies, EXPIRE/MAPPING events)│
              └───────────────────────────────────────────────────────────────────────┘
```

### 5.2 Mode D: Go control plane + DPDK data plane

```
HeNB ═══► [outer port]                                            [core port] ═══► core prefixes
              │                                                        ▲
   ┌──────────▼──────────────────── segw-dp (C, DPDK) ─────────────────┴───────────┐
   │ classify: ESP / ESP-in-UDP ───► inbound ESP (decrypt, replay, policy) ──► core │
   │           IKE, ARP, ICMP ─────► punt (rate-limited) ──► virtio_user TAP ───┐  │
   │ core ───► route by inner dst ─► outbound ESP (encrypt) ──► outer port      │  │
   │ control thread: IPC server · SA tables (RCU) · crypto sessions · watchdog  │  │
   └───────────────────────▲────────────────────────────────────────────────────┼──┘
                           │ Unix SOCK_SEQPACKET (§10)            TAP interface │ holds the
                           │                                     SeGW outer IP  ▼ in the kernel
   ┌───────────────────────┴───────────── segwd (Go) ───────────────────────────────┐
   │ IKE sockets bound to the TAP address · IKE SAs · auth · pool · registry · API  │
   │ dataplane/dpdk: IPC client (requests, events, heartbeat, resync)               │
   └────────────────────────────────────────────────────────────────────────────────┘
```

### 5.3 Processes and privileges

| Process | Mode | Runs as | Privileges needed | Why |
|---|---|---|---|---|
| `segwd` | K | user `segw` | `CAP_NET_BIND_SERVICE`, `CAP_NET_ADMIN` | bind UDP 500; install XFRM states and policies, and ARP entries (§8.7) |
| `segwd` | D | user `segw` | `CAP_NET_BIND_SERVICE` | bind UDP 500. No XFRM, no kernel ESP |
| `segw-dp` | D | root (v1) | hugepages, `/dev/vhost-net`, NIC access | DPDK EAL, virtio_user exception path |

Both processes run with core dumps disabled (systemd `LimitCORE=0`). `segwd` also calls `prctl(PR_SET_DUMPABLE, 0)` (§12.3).

---

## 6. Control plane: `segwd` (Go)

### 6.1 Package map

```
cmd/segwd            main: load config, wire components, run until signal
cmd/mkpki            test PKI generator (lab only)
cmd/segwctl          CLI client for the management API
cmd/ikepeer          test initiator for negative tests and load (PLAN A9, G)
cmd/dpctl            developer tool that speaks the IPC protocol directly (PLAN C2)
internal/config      load + validate JSON config
internal/ike/message codec: header, payloads, SK/SKF framing (no crypto, no state)
internal/ike/crypto  transform registry, DH groups, prf/prf+, key derivation, SK protection,
                     AUTH octets, RFC 7427 encoding, NAT-D hashes, cookies
internal/ike/sa      IKE SA and Child SA state, exchange handlers ("tasks"), retransmission, timers
internal/ike/server  sockets, non-ESP marker, dispatcher, half-open table, DoS limiter
internal/auth        trust store, chain verification, identity policy, authorizer
internal/auth/revoke CRL cache, OCSP client and cache
internal/pool        inner IP allocation (static map + dynamic range)
internal/registry    sessions; identity ↔ inner IP ↔ outer address binding
internal/dataplane   Dataplane interface + fake/ (in-memory, for tests), xfrm/, dpdk/
internal/ipc         IPC message encode/decode (shared by dataplane/dpdk and cmd/dpctl)
internal/api         management HTTP API
internal/metrics     counters/gauges + Prometheus text exposition writer
internal/keylog      Wireshark key log (compiled only with the `keylog` build tag)
```

Allowed dependencies: the Go standard library, `golang.org/x/sys/unix`, and `golang.org/x/crypto/ocsp`. Nothing else (§12.5).

### 6.2 Concurrency model

```
 UDP :500  reader ──┐                          ┌──► IKE SA actor (goroutine) ──┐
 UDP :4500 reader ──┼──► dispatcher ───────────┼──► IKE SA actor               ├──► Dataplane (K or D)
 dataplane events ──┘    (owns SPI → actor)    └──► …                          └──► registry (RWMutex)
```

- **Readers** (one goroutine per socket):
  - Read a datagram. On 4500, handle the marker and keep-alives (§6.3).
  - Parse only the fixed 28-byte IKE header.
  - Pass `{bytes, src, dst, local port}` to the dispatcher.
  - Readers never do crypto.
- **Dispatcher** (one goroutine):
  - Owns `map[SPIr]*actor` and the half-open index `map[{SPIi, src addr:port}]*actor`. The index lets it recognise a retransmitted IKE_SA_INIT.
  - Runs the cookie check (§6.10) and creates actors.
  - Routes messages by SPI, and routes data-plane events by child SPI to the owning actor.
  - Sends to actor inboxes without blocking. A full inbox means the message is dropped, and the peer retransmits.
- **Actor** (one goroutine per IKE SA):
  - Owns all state of that IKE SA and its Child SAs.
  - Loop: `select` on the inbox, its timers, and `ctx.Done()`.
  - Calls the Dataplane synchronously with a timeout context.
  - Sends through the shared `*net.UDPConn`, which is safe for concurrent use.
  - A `recover` at the top of the actor turns a panic into "tear this SA down, count it, log it". It never crashes the daemon.
- **Registry:** identity → actor handle, inner IP → identity, and identity → session record. Protected by `sync.RWMutex`. The API and session replacement read it.
- **Replacing a session** (same identity reconnects, §11.5): the new actor asks the old actor, through its inbox, to terminate and remove its data-plane state. It waits for the confirmation (with a timeout) before installing state for the same inner IP.
- **Shutdown:** cancel the root context. Actors optionally send Delete and remove their data-plane state. The dispatcher exits, then `Flush`.

### 6.3 Packet I/O

- **Sockets:** UDP 500 and UDP 4500 on the SeGW outer address. In mode K that address is on the outer interface; in mode D it is on the TAP interface.
- **Receiving on 4500** (RFC 3948):
  - A 1-byte datagram `0xFF` is a NAT keep-alive: ignore it. In mode K the kernel already drops these once `UDP_ENCAP` is set.
  - If the first 4 bytes are zero, that is the non-ESP marker: strip it and process the rest as IKE.
  - Anything else is ESP. In mode K the kernel consumed it; in mode D `segw-dp` never punts it. If it arrives anyway, drop it.
- **Sending on 4500:** prepend 4 zero bytes.
- **Addressing:** reply from the local port the request arrived on, to the request's source address and port.
- **Peer address update** (RFC 7296 §2.23): when an *authenticated* (decrypted and verified) IKE message arrives from a new address or port, update the IKE SA's peer address. If it changed, also update the Child SAs (`UpdateSA`). Never update on unauthenticated input.
- **Size limits:** read buffer 65,535 bytes. Maximum IKE message after fragment reassembly: 32 KiB **(ours)**.

### 6.4 State machines

**IKE SA (responder)**

```
 (none) ──IKE_SA_INIT ok──► HALF_OPEN ──IKE_AUTH ok──► ESTABLISHED ──Delete│DPD fail│hard expiry│kick──► DELETING ──► DESTROYED
                               │                            │
                               │ half-open timeout          │ HeNB rekeys the IKE SA (CREATE_CHILD_SA):
                               │ or IKE_AUTH failure        │ the Child SAs move to the new IKE SA;
                               ▼                            │ the old IKE SA waits in REKEYED until the
                           DESTROYED                        ▼ HeNB deletes it, then DESTROYED
                                                         REKEYED
```

**Child SA**

```
 IKE_AUTH:  install IN ──► add OUT ──► SetRoute(OUT) ──► ACTIVE
 rekey:     new: install IN ──► add OUT ──► PENDING_OUT ──(old deleted by HeNB │ first packet on new IN │
                                                           5 s fallback (ours))──► SetRoute(new OUT) ──► ACTIVE
            old: ACTIVE ──► REKEYED (inbound still accepted) ──(HeNB Delete │ 60 s overlap timeout (ours))──► DELETED
 any:       ACTIVE ──(Delete │ hard expiry │ IKE SA deleted)──► DELETED (remove route, OUT, IN, in that order)
```

The new outbound SA is used only once the HeNB has certainly installed its new inbound SA. The HeNB installs that SA when it receives our CREATE_CHILD_SA response, which may arrive after our first ESP packet if we switched immediately. Before freezing this rule, confirm it against RFC 7296 §2.8 and strongSwan's `child_rekey.c`.

### 6.5 Exchange handling (responder rules)

**Message IDs and retransmission (RFC 7296 §2.1–2.3)**
- **Requests from the HeNB:**
  - Expect `msgid == next_expected`: process it, cache the response, then increment `next_expected`.
  - `msgid == next_expected − 1` is a retransmission: resend the cached response byte-for-byte and process nothing.
  - Any other msgid: drop.
- **A retransmitted IKE_SA_INIT** (same SPIi, same source, half-open SA exists): resend the stored response.
- **Requests we send** (DPD, Delete): our own msgid counter starting at 0, window size 1.
  - Retransmit at 4 s × 1.8ⁿ for 5 retransmissions and give up after about 165 s **(strongSwan defaults `retransmit_timeout`/`retransmit_base`/`retransmit_tries`)**.
  - Giving up destroys the IKE SA and all its Child SAs.

**IKE_SA_INIT request (exchange 34, msgid 0)**
1. **Header:** major version 2, I flag set, R flag clear, SPIi ≠ 0, SPIr = 0. Otherwise drop.
2. **Retransmission check:** if the half-open index has this request, resend the stored response.
3. **DoS check** (§6.10): if the cookie threshold is reached and the request has no valid `N(COOKIE)` as its first payload, reply with only `N(COOKIE)` and keep no state.
4. **Required payloads:** SA, KE, Ni (nonce 16–256 bytes).
   - Read the optional notifies: `NAT_DETECTION_SOURCE_IP` (16388), `NAT_DETECTION_DESTINATION_IP` (16389), `SIGNATURE_HASH_ALGORITHMS` (16431), `IKEV2_FRAGMENTATION_SUPPORTED` (16430).
   - An unknown payload with the critical bit set gets `UNSUPPORTED_CRITICAL_PAYLOAD` (1).
   - Ignore unknown status notifies and Vendor IDs.
5. **Proposal selection:** take the first proposal, in the HeNB's order, that offers at least one allowed transform of every required type (ENCR, PRF, KE; plus INTEG for non-AEAD). Pick one transform of each type. None → `NO_PROPOSAL_CHOSEN` (14).
6. **KE group check:** if the KE payload's group differs from the selected proposal's group, reply `INVALID_KE_PAYLOAD` (17) with the 2-byte group number we want and keep no state. The HeNB retries.
7. **Validate the peer's KE value** (§6.6). Invalid → reject the request (RFC 6989) and keep no state.
8. **Generate SPIr** (8 random bytes, non-zero, unique), **Nr** (32 random bytes), and our key pair. Compute the shared secret.
9. **Derive** SKEYSEED and the seven keys (§6.6).
10. **NAT detection:**
    - If the received SOURCE hash ≠ hash(packet source address:port), the HeNB is behind NAT.
    - If the DESTINATION hash ≠ hash(our address:port), we are behind NAT.
    - Either case means ESP must be UDP-encapsulated.
11. **Response:**
    - SA: one proposal, keeping the HeNB's proposal number.
    - KE, Nr.
    - `N(NAT_DETECTION_SOURCE_IP)` and `N(NAT_DETECTION_DESTINATION_IP)`.
    - CERTREQ: encoding 4, then SHA-1 of the SubjectPublicKeyInfo of each trusted HeNB CA.
    - `N(SIGNATURE_HASH_ALGORITHMS)` with 2, 3, 4.
    - `N(IKEV2_FRAGMENTATION_SUPPORTED)` once RFC 7383 is implemented.
12. **Store** the exact bytes of the request (RealMessage1) and of our response (RealMessage2). State becomes HALF_OPEN; start the half-open timer (30 s, **strongSwan default**).

**IKE_AUTH request (exchange 35, msgid 1)**
1. **Arrival:** usually on port 4500 after a NAT was detected. Look up the SA by SPIr; it must be HALF_OPEN.
2. **Decrypt** (§6.6). For fragments, reassemble the SKF payloads first; each fragment is decrypted and verified on its own (RFC 7383). Integrity failure → drop silently.
3. **Address update:** the message is authenticated now, so apply the §6.3 address update (port float to 4500).
4. **Required payloads:** IDi, AUTH, SA, TSi, TSr, at least one CERT.
   - CP is required by policy (`require_cp`). Missing → `FAILED_CP_REQUIRED` (37) in the response, and the IKE SA is not kept.
   - `N(INITIAL_CONTACT)` (16384) is optional; IDr is optional.
   - `N(INTEGRITY_INFO)` (private-use status type, Annex A.1) is logged and counted.
5. **Authentication pipeline** (§6.7). Any failure → response `SK{N(AUTHENTICATION_FAILED)}` (24), then destroy the SA locally.
6. **Session replacement:** if `INITIAL_CONTACT` is present, or the registry already has an IKE SA for this identity, terminate the old session first (§6.2, §11.5; Annex A.1 step 9).
7. **CP payload:** allocate the inner IP (§6.8). Pool exhausted → `INTERNAL_ADDRESS_FAILURE` (36), and the IKE SA is not kept.
8. **Child SA:**
   - Select the ESP proposal: AES-GCM-16, "No ESN". Nothing acceptable → `NO_PROPOSAL_CHOSEN`.
   - Allocate our inbound SPI: random, outside 0–255.
   - Narrow the traffic selectors (§6.8). Empty → `TS_UNACCEPTABLE` (38).
   - In all three failure cases, the IKE SA is not kept, because a HeNB without a tunnel is useless.
9. **KEYMAT** = prf+(SK_d, Ni | Nr). Install inbound, then outbound, then route (§7).
10. **Response:** `SK{IDr, CERT…, AUTH, CP(CFG_REPLY), SA, TSi, TSr}`. State becomes ESTABLISHED. Register the binding and start the DPD and lifetime timers.

**CREATE_CHILD_SA request (exchange 36)**
- **Child SA rekey** (contains `N(REKEY_SA)`, 16393):
  - The notify's SPI is the one the HeNB expects on inbound packets, which is our outbound SPI.
  - Select the proposal. If KEi is present (PFS), compute a new shared secret.
  - KEYMAT = prf+(SK_d, [g^ir(new)] | Ni | Nr).
  - Install the new inbound SA and add the new outbound SA without routing it.
  - Respond `SK{SA, Nr, [KEr], TSi, TSr}`, then follow the switch rule in §6.4.
- **IKE SA rekey** (SA payload with protocol IKE, no `REKEY_SA`, KEi required):
  - New SPIs. SKEYSEED' = prf(SK_d(old), g^ir(new) | Ni | Nr); keys = prf+(SKEYSEED', Ni | Nr | SPIi' | SPIr').
  - Respond `SK{SA, Nr, KEr}` and move the Child SAs to the new IKE SA.
  - The HeNB then deletes the old IKE SA. Message IDs on the new IKE SA start at 0.
- **A request for an additional Child SA:** respond `NO_ADDITIONAL_SAS` (35). v1 supports one Child SA per HeNB.
- **Collisions:** the SeGW never starts a rekey, so the collision cases in RFC 7296 §2.8.1 cannot occur. The HeNB's own requests are serialised by window size 1.

**INFORMATIONAL request (exchange 37)**
- **Empty:** respond empty. This is DPD from the HeNB.
- **Delete (protocol IKE):** respond empty, then remove the IKE SA and all its Child SAs.
- **Delete (protocol ESP, list of SPIs):**
  - Each listed SPI is one the HeNB expects inbound, which is our outbound SPI.
  - Respond with a Delete listing *our* inbound SPIs of those Child SAs, then remove them.
  - A Delete for the old SA after a rekey triggers the outbound switch (§6.4).
- **Other** (status notifies only): respond empty.

**Requests the SeGW sends**
- **DPD:** empty INFORMATIONAL. Sent when neither an IKE message nor inbound ESP arrived for `dpd_delay` (30 s **(ours)**). Inbound ESP activity is checked with `QuerySA` (last-used time).
- **Delete:** sent on admin kick, revocation, hard lifetime, or shutdown.

### 6.6 Cryptography

**Transforms (IANA numbers checked against Wireshark's IKEv2 dissector tables)**

| Use | Transform | ID | Go implementation |
|---|---|---|---|
| IKE encryption (preferred) | ENCR_AES_GCM_16, Key Length attribute (type 14) = 128 or 256 | 20 | `crypto/aes` + `cipher.NewGCM` |
| IKE encryption (fallback) | ENCR_AES_CBC, 128 or 256 | 12 | `crypto/aes` + `cipher.NewCBCEncrypter/Decrypter` |
| IKE integrity (only with CBC) | AUTH_HMAC_SHA2_256_128 | 12 | `crypto/hmac` + `sha256`, output truncated to 16 bytes |
| PRF | PRF_HMAC_SHA2_256 (also 384, 512) | 5 (6, 7) | `crypto/hmac` |
| Key exchange | ECP-256, ECP-384, Curve25519, MODP-2048 | 19, 20, 31, 14 | `crypto/ecdh`; MODP with `math/big` |
| ESP | ENCR_AES_GCM_16, 128/256; ESN transform = No ESN | 20; ESN 0 | kernel `rfc4106(gcm(aes))` / DPDK cryptodev AES-GCM |
| Peer authentication | Digital Signature (RFC 7427) | auth method 14 | `crypto/rsa` (PKCS#1 v1.5, SHA-256), `crypto/ecdsa` |
| Peer authentication (legacy, **off by default**) | RSA Digital Signature (SHA-1) | auth method 1 | `crypto/rsa` (O3) |
| **Rejected** | Shared Key Message Integrity Code | auth method 2 | §7.2.5.1 |

With AEAD there is no INTEG transform, and SK_ai/SK_ar have length 0 (RFC 5282). The set TS 33.210 makes mandatory must be confirmed before v1 (O1).

`math/big` is not constant-time, so MODP-2048 can leak timing information about our private exponent. Prefer groups 19 and 31; enable 14 only for HeNBs that need it.

**Key derivation (RFC 7296 §2.13–2.14, §2.17, §1.3)**

```
SKEYSEED = prf(Ni | Nr, g^ir)
{SK_d | SK_ai | SK_ar | SK_ei | SK_er | SK_pi | SK_pr} = prf+(SKEYSEED, Ni | Nr | SPIi | SPIr)
prf+(K, S) = T1 | T2 | T3 | …   T1 = prf(K, S | 0x01)   Tn = prf(K, Tn-1 | S | n)   (n ≤ 255)

Child SA:          KEYMAT = prf+(SK_d, Ni | Nr)                 (IKE_AUTH, and rekeys without PFS)
                   KEYMAT = prf+(SK_d, g^ir(new) | Ni | Nr)     (CREATE_CHILD_SA with KE)
                   order: all initiator→responder keys first (encryption key, then integrity key),
                          then all responder→initiator keys
IKE SA rekey:      SKEYSEED' = prf(SK_d(old), g^ir(new) | Ni | Nr), then as above with the new SPIs
```

Key lengths with PRF_HMAC_SHA2_256:
- SK_d, SK_pi, SK_pr: 32 bytes each.
- SK_ai/ar: 0 bytes with AEAD, 32 bytes with AUTH_HMAC_SHA2_256_128.
- SK_ei/er: AES-GCM uses key + 4-byte salt (20 or 36 bytes); AES-CBC uses the key alone (16 or 32 bytes).
- ESP AES-GCM keymat per direction: key + 4-byte salt (RFC 4106 §8.1).

**KE payload encodings**
- **ECP-256/384 (RFC 5903):**
  - The KE data is X ‖ Y, each the field size: 32 or 48 bytes.
  - Go's `PublicKey.Bytes()` returns `0x04 ‖ X ‖ Y`: drop the first byte when sending. When receiving, prepend `0x04` and call `ecdh.P256().NewPublicKey`, which rejects invalid points.
  - The shared secret is the X coordinate, which is exactly what `ECDH()` returns for NIST curves.
- **Curve25519 (RFC 8031):** 32 bytes. `ECDH()` returns an error for low-order inputs; treat that as an invalid KE.
- **MODP-2048 (RFC 3526, g = 2):**
  - KE data is gʸ mod p as 256 big-endian bytes, left-padded with zeros.
  - Reject the value unless 1 < y < p−1 (RFC 6989).
  - The shared secret is also left-padded to 256 bytes.

**SK payload protection**
- **AES-GCM (RFC 5282):**
  - SK body = IV (8) ‖ ciphertext ‖ ICV (16).
  - Nonce = salt (the last 4 bytes of SK_e*) ‖ IV.
  - AAD = every byte from the start of the IKE header through the SK payload's 4-byte generic header. That is 32 bytes when SK is the first payload; for SKF the AAD also includes the Fragment Number and Total Fragments fields.
  - Plaintext = inner payloads ‖ padding ‖ Pad Length (1).
  - The IV must never repeat under one key: use a per-direction counter.
- **AES-CBC + HMAC (RFC 7296 §3.14):**
  - IV is 16 random bytes; the plaintext, including Pad Length, is padded to a multiple of 16.
  - ICV = HMAC-SHA-256 truncated to 16 bytes, over everything from the start of the IKE header to the end of the ciphertext.
  - Verify the ICV in constant time (`hmac.Equal`) **before** decrypting.
- The IKE header Length and the SK payload length both include the IV and the ICV.

**AUTH payload (RFC 7296 §2.15, RFC 7427)**

```
InitiatorSignedOctets = RealMessage1 | Nr | prf(SK_pi, IDi body)     (verify the HeNB with this)
ResponderSignedOctets = RealMessage2 | Ni | prf(SK_pr, IDr body)     (sign our AUTH with this)
ID body = ID Type (1) | RESERVED (3) | Identification Data           (no generic payload header)
RealMessageN = the IKE_SA_INIT message bytes exactly as sent or received (without the non-ESP
               marker; after a cookie round it is the final request, the one carrying the cookie)
```

- **Auth method 14** (RFC 7427): AUTH data = ASN.1 length (1 byte) ‖ AlgorithmIdentifier (DER) ‖ signature value. The DER values come from RFC 7427 Appendix A:
  - sha256WithRSAEncryption: `30 0D 06 09 2A 86 48 86 F7 0D 01 01 0B 05 00`, length byte `0F`.
  - ecdsa-with-SHA256: `30 0A 06 08 2A 86 48 CE 3D 04 03 02`, length byte `0C`.
- **Signature values:** RSA uses `rsa.SignPKCS1v15` / `VerifyPKCS1v15` with SHA-256 over the signed octets. ECDSA under method 14 is DER (`ecdsa.SignASN1` / `VerifyASN1`), unlike methods 9–11.
- **Choosing the method:** we sign with method 14 if the HeNB sent `SIGNATURE_HASH_ALGORITHMS`; otherwise we use method 1, and only if `allow_rsa_sha1_auth` is enabled.

**Other hashes**
- **NAT-D** (RFC 7296 §2.23): SHA-1(SPIi ‖ SPIr ‖ IPv4 address (4 bytes) ‖ port (2 bytes, network order)). Use the SPIs exactly as they appear in that message's header; SPIr is zero in the request.
- **Cookie** (RFC 7296 §2.6): `<VersionIDofSecret> | Hash(Ni | IPi | SPIi | <secret>)`. Rotate the secret periodically and accept the previous version for a short while.
- **CERTREQ** (RFC 7296 §3.7): encoding 4, then the SHA-1 of the DER SubjectPublicKeyInfo of each trusted HeNB CA, 20 bytes each, concatenated.

### 6.7 Authentication pipeline, trust, revocation, authorization

Steps run in this order, cheapest first:

1. **IDi type** must be ID_FQDN (2); otherwise AUTHENTICATION_FAILED. Normalise to lower case.
2. **Identity policy:** the deny list, the allow patterns, and the per-identity profile (v1: `auth = "device"`).
3. **CERT payloads:**
   - Every CERT must use encoding 4.
   - At most `max_peer_certs` of them (default 4, §7.2.4, O4).
   - The first CERT is the leaf, which must hold the key that verifies AUTH (RFC 7296 §3.6).
   - Parse them with `x509.ParseCertificate`.
4. **Chain:** call `leaf.Verify(VerifyOptions{...})` with these options:
   - `Roots` = the configured HeNB CA pool. **It must never be nil**: Go then falls back to the system web-PKI roots.
   - `Intermediates` = the other CERTs.
   - `CurrentTime` = now. The SeGW clock must be NTP-synchronised; alarm if it is not.
   - `KeyUsages` = `[]x509.ExtKeyUsage{x509.ExtKeyUsageAny}`. An empty list means ServerAuth, which rejects HeNB certificates whose EKU lists only clientAuth. Tighten this once the TS 33.310 profile is confirmed (O2).
5. **Path length:** accept a verified chain only if it has ≤ `max_peer_certs` certificates, counting the leaf and intermediates but not the root.
6. **Identity binding:** the IDi must equal, case-insensitively, one of the leaf's dNSName SANs (§7.2.5.2.1).
7. **AUTH verification:** auth method 14 or 1 (§6.6). Method 2 (PSK) is rejected outright.
8. **Revocation** (§7.2.2), when configured:
   - `mode`: `none` | `crl` | `ocsp` | `both`.
   - Sources: the operator URLs in config and/or the URLs inside the certificate (`use_cert_urls`: CRL Distribution Points, AIA OCSP).
   - **CRL:** fetch, then `x509.ParseRevocationList`, then `CheckSignatureFrom(issuer)`. Respect `NextUpdate` and cache until then. Look up the serial in `RevokedCertificateEntries`.
   - **OCSP** (`golang.org/x/crypto/ocsp`):
     - Build the request; verify the response signature from the issuer or a delegated responder.
     - Check `ThisUpdate` and `NextUpdate`. `Good` is required; `Revoked` rejects. Cache until `NextUpdate`.
     - An OCSP "revoked" can also mean "not authorised" (§7.5 NOTE).
   - `strict: true` rejects when no answer can be obtained; `false` soft-fails, logs, and counts it (O8).
   - The HTTP client uses its own `http.Transport{Proxy: nil}` with short timeouts. The lab laptop exports `*_proxy` variables, which the default client would honour.
   - When a CRL refreshes, active sessions are re-checked; revoked identities are deleted (§11.8).
9. **Authorization** (§7.5): `Authorizer.Authorize(ctx, identity, leaf) error`. v1 uses an allowlist file; a later version can call an AAA server.

The SeGW credential is its certificate, its chain, and a `crypto.Signer` private key; the signer interface keeps a later move to PKCS#11/HSM possible. IDr is the SeGW FQDN, or its IPv4 address when `id_type = "ipv4"` (§5.2). If the HeNB sent an IDr that differs from ours, we still answer with our own; the HeNB then decides.

### 6.8 Inner address pool and traffic selectors

- **Allocation:**
  - Static first: `pool.static` maps identity → inner IP. This keeps the binding stable for the HeNB GW (O5).
  - Otherwise dynamic, from `pool.cidr`, excluding the network and broadcast addresses.
  - After a session ends, its address is held for `pool.hold_time` (10 min **(ours)**), so a quick reconnect gets the same IP.
- **CP reply:** `CFG_REPLY` (type 2) with `INTERNAL_IP4_ADDRESS` (1). Add `INTERNAL_IP4_DNS` (3) if configured.
- **Traffic selector narrowing** (RFC 7296 §2.9):
  - TSi becomes `{TS_IPV4_ADDR_RANGE (7), protocol 0, ports 0–65535, inner IP – inner IP}`, provided it lies within the HeNB's TSi.
  - TSr becomes the configured core prefixes ∩ the HeNB's TSr.
  - Either one empty → `TS_UNACCEPTABLE`.

### 6.9 Session registry and identity binding

Each session record holds:
- identity, leaf certificate serial and issuer
- inner IP, outer address:port, NAT flag
- IKE SPIs, Child SPIs (in/out)
- established time, last rekey time, last DPD
- state

The **binding** inner IP → identity (plus outer address) is published through the API (§6.13) and in logs. It is the input to the §4.4.9 identity check at the HeNB GW, and to the HeMS identity check when the HeMS link runs without TLS (§4.4.4). How the HeNB GW consumes it is an integration decision (O7).

### 6.10 DoS protection and limits

| Limit | Default | Source |
|---|---|---|
| Half-open SAs before cookies are required | 30 | strongSwan default `cookie_threshold` |
| Half-open SAs from one source IP before cookies | 3 | strongSwan default `cookie_threshold_ip` |
| Half-open timeout | 30 s | strongSwan default `half_open_timeout` |
| Hard cap on half-open SAs | 5,000 | ours |
| IKE_SA_INIT rate per source IP | 10/s | ours |
| Max IKE SAs | from capacity config | ours |
| Max CERT payloads | 4 | §7.2.4 (O4) |
| Max reassembled IKE message | 32 KiB | ours |
| Max fragments per message / reassembly timeout | 16 / 10 s | ours |
| IKE fragment size we send | 1,280 bytes (whole IP datagram) | strongSwan default `fragment_size` |
| Actor inbox | 16 messages | ours |

Cheap checks always run before expensive ones: header checks and cookies before DH; decrypting and parsing before chain building; signature checks before network revocation lookups. In mode D, `segw-dp` also rate-limits punted IKE packets before they reach the kernel (§9.5).

### 6.11 Timers and lifetimes

| Timer | Default | Notes |
|---|---|---|
| Retransmission of our requests | 4 s × 1.8ⁿ, 5 retransmits, ≈165 s total | strongSwan defaults |
| DPD idle delay | 30 s | ours; "idle" means no IKE message and no inbound ESP |
| Child SA hard lifetime (time) | 2 h | ours; must exceed the HeNB's rekey interval |
| IKE SA hard lifetime (time) | 8 h | ours; must exceed the HeNB's IKE rekey interval |
| Child SA hard packet limit | 0xFFFF0000 | below 2³² because v1 has no ESN and the sequence number must never wrap (RFC 4303 §3.3.3) |
| Child SA byte limits | 0 (off) | optional |
| Old Child SA kept after a rekey | 60 s | ours; then deleted locally if the HeNB has not deleted it |
| Outbound-switch fallback after a rekey | 5 s | ours (§6.4) |
| IPC heartbeat / data-plane fail-closed | 1 s / 3 s | ours (§10.6) |
| Inner IP hold time | 10 min | ours |
| CRL/OCSP HTTP timeout | 5 s | ours |

Time-based lifetimes are enforced by `segwd` in both modes. Byte and packet limits are enforced by the data plane, which reports `EXPIRE` events. In mode K, `segwd` also sets the hard time limit on the XFRM state as a safety net.

### 6.12 Configuration

The config file is JSON (`encoding/json`, no external parser). Durations are strings parsed with `time.ParseDuration`. Example:

```json
{
  "identity":   { "id_type": "fqdn", "fqdn": "segw.operator.test",
                  "cert": "/etc/segw/segw.crt", "chain": ["/etc/segw/operator-int.crt"],
                  "key": "/etc/segw/segw.key" },
  "listen":     { "address": "198.51.100.1", "ike_port": 500, "natt_port": 4500 },
  "trust":      { "henb_cas": ["/etc/segw/vendor-root.crt"], "max_peer_certs": 4 },
  "policy":     { "allow": ["*.vendor.test"], "deny_file": "/var/lib/segw/deny.txt",
                  "require_cp": true, "allow_rsa_sha1_auth": false,
                  "profiles": { "*": { "auth": "device" } } },
  "proposals":  { "ike": ["aes128gcm16-prfsha256-ecp256", "aes128gcm16-prfsha256-x25519"],
                  "esp": ["aes128gcm16-noesn"] },
  "lifetimes":  { "child_hard": "2h", "ike_hard": "8h", "child_hard_packets": 4294901760 },
  "pool":       { "cidr": "10.200.0.0/24", "hold_time": "10m",
                  "static": { "henb-0001.vendor.test": "10.200.0.10" } },
  "core_prefixes": ["172.16.0.0/24"],
  "revocation": { "mode": "both", "strict": true, "use_cert_urls": true,
                  "crl_urls": [], "ocsp_url": "", "http_timeout": "5s" },
  "dataplane":  { "type": "xfrm", "dpdk_socket": "/run/segw/dp.sock", "heartbeat": "1s",
                  "core_interface": "s-core", "answer_arp": false },
  "dos":        { "cookie_threshold": 30, "cookie_threshold_ip": 3, "half_open_timeout": "30s" },
  "timers":     { "dpd_delay": "30s", "retransmit_timeout": "4s", "retransmit_base": 1.8,
                  "retransmit_tries": 5 },
  "api":        { "listen": "127.0.0.1:9180" },
  "log":        { "level": "info", "keylog_file": "" }
}
```

- **Proposal strings** use a small syntax of our own: `<encr><keybits>[gcm16]-prf<hash>-<group>` for IKE, and `<encr><keybits>gcm16-<esn|noesn>` for ESP. `segwd` refuses to start on unknown tokens.
- **Validation** at start-up covers: files readable; private key matches certificate; `henb_cas` non-empty; pool and core prefixes don't overlap; static addresses inside the CIDR; `child_hard_packets` < 2³²; with `answer_arp` in mode K, `core_interface` exists and the pool route doesn't lead to it (§8.7).

### 6.13 Management API

Plain `net/http` with Go 1.22+ method patterns. v1 listens on 127.0.0.1 only; remote access comes later with mutual TLS.

| Method and path | Purpose |
|---|---|
| `GET /v1/sessions` | List sessions (§6.9 records, no keys) |
| `GET /v1/sessions/{identity}` | One session |
| `DELETE /v1/sessions/{identity}` | Admin kick: send Delete and remove state |
| `GET /v1/bindings/{innerIP}` | Identity, outer address and time bound to an inner IP (§4.4.9 consumer) |
| `GET /v1/deny`, `PUT /v1/deny/{identity}`, `DELETE /v1/deny/{identity}` | Deny list (PUT also kicks an active session) |
| `GET /v1/health` | `segwd` status, data-plane readiness, clock-sync status |
| `GET /metrics` | Prometheus text exposition format (§14) |

### 6.14 Logging and key logging

- `log/slog` with the JSON handler. Every log line about an IKE SA carries `ike_spi_i`, `ike_spi_r`, `identity` and `peer`.
- **Keys are never logged.** `internal/keylog` is compiled only with `-tags keylog`. With that tag, and `log.keylog_file` set, the daemon writes Wireshark's IKEv2 decryption table entries (SPIs, SK_ei/SK_er, SK_ai/SK_ar, algorithms) and ESP SA entries. It logs a warning at start-up and sets the metric `segw_keylog_enabled 1`. Production builds never use the tag.

---

## 7. Data-plane abstraction (Go)

```go
// Sketch: the final names are the implementer's choice.
type Dir uint8 // In, Out

type SA struct {
    SPI          uint32
    Dir          Dir
    Local        netip.AddrPort // SeGW outer address; the port matters only when Encap is set
    Remote       netip.AddrPort // HeNB outer address as seen (after NAT)
    Encap        bool           // UDP-encapsulated ESP (NAT detected)
    Inner        netip.Addr     // In: the only allowed inner source. Out: the inner destination
    Alg          Alg            // AESGCM16_128 | AESGCM16_256
    Keymat       []byte         // key || 4-byte salt, exactly as taken from KEYMAT
    ReplayWindow uint16         // In only
    SoftBytes, HardBytes, SoftPackets, HardPackets uint64 // 0 = unlimited
    Owner        uint64         // correlation id for logs and events
}

type Dataplane interface {
    AddSA(ctx context.Context, sa SA) error
    UpdateSA(ctx context.Context, spi uint32, dir Dir, remote netip.AddrPort, encap bool) error
    DelSA(ctx context.Context, spi uint32, dir Dir) error
    SetRoute(ctx context.Context, inner netip.Addr, outSPI uint32) error // atomically replaces any previous route
    DelRoute(ctx context.Context, inner netip.Addr) error
    QuerySA(ctx context.Context, spi uint32, dir Dir) (SAStats, error)  // bytes, packets, drops, last used
    Flush(ctx context.Context) error
    Events() <-chan Event // Expire{SPI, Dir, Hard} | Mapping{SPI, Remote} | FirstUse{SPI}
    Ready() bool
}
```

Rules every backend must follow, checked by one shared conformance test suite run against `fake`, `xfrm` and `dpdk`:
1. **Order on setup:** inbound `AddSA` → outbound `AddSA` → `SetRoute`, all **before** the IKE response is sent. On teardown: `DelRoute` → `DelSA(out)` → `DelSA(in)`.
2. An outbound SA carries traffic only after `SetRoute` points the inner IP at it. Until then it is installed but idle; this is what makes rekeying without a gap possible (§6.4).
3. **Errors:** `AddSA` with an existing SPI and direction returns `ErrExists`; unknown SPI returns `ErrNotFound`; a full table returns `ErrNoSpace`.
4. `Expire{Hard: true}` means the data plane has already stopped using the SA.
5. `Mapping` is reported only for packets that passed the ESP integrity check.
6. `FirstUse` is reported once per inbound SA, on its first successfully decrypted packet.
7. `Keymat` slices handed to `AddSA` may be zeroed by the caller after the call returns. The dpdk backend keeps its own copy for resync (§12.3).
8. With `answer_arp` on, the backend answers ARP on the core side for exactly those inner addresses that have a route. Answers start with `SetRoute` and end with `DelRoute` or `Flush`. With it off, the backend never answers for an inner address (§8.7).

## 8. Mode K: kernel XFRM backend

### 8.1 State and policy layout for one HeNB

HeNB outer address H (NAT port `hp`), SeGW S, inner IP I, core prefix C (one policy set per prefix). R is a reqid unique to the Child SA. The `ip xfrm` lines below are illustrative only; the backend builds the same objects through netlink.

```
# inbound SA (keymat initiator→responder)
ip xfrm state add src H dst S proto esp spi 0x<in> reqid R mode tunnel replay-window 32 \
    aead 'rfc4106(gcm(aes))' 0x<key‖salt> 128 encap espinudp <hp> 4500 0.0.0.0
# outbound SA (keymat responder→initiator)
ip xfrm state add src S dst H proto esp spi 0x<out> reqid R mode tunnel \
    aead 'rfc4106(gcm(aes))' 0x<key‖salt> 128 encap espinudp 4500 <hp> 0.0.0.0
# policies
ip xfrm policy add src C   dst I/32 dir out tmpl src S dst H proto esp reqid R mode tunnel
ip xfrm policy add src I/32 dst C   dir in  tmpl src H dst S proto esp reqid R mode tunnel
ip xfrm policy add src I/32 dst C   dir fwd tmpl src H dst S proto esp reqid R mode tunnel
```

- **No NAT:** drop the `encap` clause.
- **`fwd` policy:** decrypted traffic is forwarded rather than delivered locally, so a gateway needs this policy.
- **Replay window:** the legacy replay field is a 32-bit bitmap, so a window above 32 needs the `XFRMA_REPLAY_ESN_VAL` attribute even without ESN. Check what was installed with `ip -s xfrm state`.
- **SetRoute in mode K:**
  - The first call installs the outbound state and the policies.
  - A later call, during a rekey, installs the new outbound state under the same reqid. The kernel prefers the newest valid state for a template.
  - `DelSA` of the old outbound state completes the switch.
- **UpdateSA:** a NAT port change re-installs the states with the new encap ports. An address change also re-installs the policies.
- **SPI allocation:** random SPI ≥ 256, then `XFRM_MSG_NEWSA`. If that returns `EEXIST`, retry with a new random SPI.

### 8.2 Sockets
- **UDP 4500:** `setsockopt(fd, IPPROTO_UDP, UDP_ENCAP (100), UDP_ENCAP_ESPINUDP (2))` (values from `<linux/udp.h>`). From then on, the kernel decapsulates ESP-in-UDP and passes IKE packets (with the non-ESP marker) to the socket.
- **Both IKE sockets:** a per-socket bypass policy, `setsockopt(fd, IPPROTO_IP, IP_XFRM_POLICY (17), xfrm_userpolicy_info{action: XFRM_POLICY_ALLOW, dir: in|out})`, set once per direction. IKE then never matches a tunnel policy, even if someone configures broad prefixes.

### 8.3 Routing and sysctls
- `net.ipv4.ip_forward = 1`.
- **A route must cover the inner pool**, e.g. `ip route add 10.200.0.0/24 dev <outer>`. Without one, packets from the core to inner addresses fail the route lookup before the XFRM `out` policy is consulted.
- With `rp_filter = 1`, keeping the pool route on the outer interface also lets decrypted packets pass reverse-path checks. If decrypted packets go missing, check `rp_filter` first.
- **The core needs a way back too:** either a route to the inner pool through the SeGW's core address, or ARP answers from the SeGW (§8.7).

### 8.4 Filtering (§4.4.3)

The XFRM `in` and `fwd` policies already drop plaintext packets that claim an inner source address. nftables adds defence in depth:

```
table inet segw {
  chain input {
    type filter hook input priority 0; policy drop;
    ct state established,related accept
    iif "lo" accept
    iifname "s-out" udp dport { 500, 4500 } accept
    iifname "s-out" meta l4proto esp accept
    iifname "s-out" icmp type { echo-request, destination-unreachable } limit rate 10/second accept
  }
  chain forward {
    type filter hook forward priority 0; policy drop;
    iifname "s-out"  ip saddr 10.200.0.0/24 ip daddr 172.16.0.0/24 meta ipsec exists accept
    iifname "s-core" ip saddr 172.16.0.0/24 ip daddr 10.200.0.0/24 accept
  }
}
```

Older nftables releases spell `meta ipsec` as `meta secpath`.

### 8.5 Events
Subscribe to the netlink multicast groups `XFRMNLGRP_EXPIRE` and `XFRMNLGRP_MAPPING`:
- **EXPIRE** (`xfrm_user_expire`, carrying a hard flag) becomes `Expire`.
- **MAPPING** becomes `Mapping`. The kernel raises it for ESP-in-UDP arriving from a new source address or port.

There is no `FirstUse` event in mode K. The backend polls the new inbound state's lifetime counters (`XFRM_MSG_GETSA`) while a rekey is pending.

### 8.6 Netlink implementation notes
- Use a `NETLINK_XFRM` socket through `golang.org/x/sys/unix`. Messages: `XFRM_MSG_NEWSA`, `DELSA`, `GETSA`, `UPDSA`, `NEWPOLICY`, `DELPOLICY`, `FLUSHSA`, `FLUSHPOLICY`.
- Copy the structs from `/usr/include/linux/xfrm.h`: `xfrm_usersa_info`, `xfrm_usersa_id`, `xfrm_userpolicy_info`, `xfrm_user_tmpl`, `xfrm_algo_aead`, `xfrm_encap_tmpl`, `xfrm_user_expire`, `xfrm_user_mapping`.
- **Verify every struct's size and field offsets against a small C program** (`sizeof`/`offsetof`). Target amd64 only.
- Attributes are 4-byte aligned. Request `NLM_F_ACK` and read the `NLMSG_ERROR` reply for every change.
- `github.com/vishvananda/netlink` may be used **only in tests**, as an oracle that reads back what you installed. It is never a runtime dependency.

### 8.7 The way back: ARP answers for the inner addresses

**The problem.** A HeNB's packets reach the MME with the inner IP as their source. The MME must send its answers to the SeGW, because no machine in the core network has that address. There are two ways to get them there:

| | On the MME and S-GW | On the SeGW |
|---|---|---|
| **Route** (preferred) | a route to the inner pool through the SeGW's core address | nothing |
| **ARP answers** (`answer_arp`) | nothing | answers ARP requests for the inner addresses with its own MAC address (proxy ARP, RFC 1027) |

ARP answers are for core hosts whose routing can't be changed. They help only if the host is in the same Ethernet segment as the SeGW's core interface **and** sends ARP requests for the inner address itself. A host that sends the packets to its default gateway needs a route there.

```
MME                                   SeGW, core interface                    HeNB
 │ ◄──────────── S1 packet from 10.200.0.1 ──────── decrypted ◄═══════ ESP ════ │
 │ ARP: who has 10.200.0.1? ─────────► route for 10.200.0.1? yes                │
 │ ◄──────── 10.200.0.1 is at <MAC of the SeGW>                                 │
 │ answer to 10.200.0.1 ─────────────► XFRM `out` policy, encrypt ═══ ESP ════► │
```

**Mode K** uses the kernel's proxy ARP with one entry per HeNB, the same as `ip neigh add proxy 10.200.0.1 dev s-core`:
- Send `RTM_NEWNEIGH` on a `NETLINK_ROUTE` socket: `ndmsg` with family `AF_INET`, the index of the core interface and the flag `NTF_PROXY`, plus the attribute `NDA_DST` with the inner IP. `RTM_DELNEIGH` removes the entry.
- The kernel answers only if all of these hold:
  - forwarding is on for the core interface
  - the entry exists on the interface where the request arrived
  - the route to the inner IP leads to a **different** interface; the pool route on the outer interface (§8.3) does that
- Set `net.ipv4.neigh.<core>.proxy_delay` to 0. The default delays each answer by a random time of up to 0.8 s.
- Don't use `net.ipv4.conf.<core>.proxy_arp = 1`. It answers for every address that the SeGW can reach through another interface, not only for HeNBs.
- **If outer and core are the same interface** (not planned for v1), the third condition fails. Point the pool route to an empty `dummy` interface then. XFRM takes the packets before they get there.

**Mode D** answers from the route table of `segw-dp` (§9.5). There it is switched on with `--answer-arp` (§9.12).

**Security.** An ARP answer attracts traffic, so:
- it is off by default
- it covers only inner addresses with an active session, never the whole pool
- it is given only on the core side, never on the outer interface
- the pool must not overlap with addresses that are in use in the core network

---

## 9. Mode D: DPDK data plane (`segw-dp`, C)

DPDK version: Fedora 44's `dpdk` package (24.11 LTS) is the baseline. Building 26.11 LTS from source is optional. Pin one version.

### 9.1 Threads

```
main lcore      : init, then the slow-path loop: virtio_user port ⇄ punt ring, ARP responder (core port),
                  stats aggregation. Has its own TX queue on the outer port.
worker lcores   : rx outer queue i → inbound pipeline → tx core queue i
  (1..N)          rx core queue i  → outbound pipeline → tx outer queue i
                  one cryptodev queue pair each; report RCU quiescent state once per loop iteration
control thread  : rte_thread_create_control(): IPC server, SA/route table writes, crypto session
                  create/free, RCU reclamation, fail-closed watchdog
```

- TX queues are not thread-safe, so every lcore that transmits on a port has its own TX queue.
- Workers hand punted packets to the main lcore through an `rte_ring` (multi-producer, single-consumer).
- v1 runs one worker. Milestone G adds workers and RSS.

### 9.2 Ports and devices

| Port | Lab device (in netns `segw`) | Production |
|---|---|---|
| outer (0) | `--vdev=net_af_packet0,iface=s-out` (DPDK docs also show the alias `eth_af_packet`) or `net_af_xdp0,iface=s-out` | physical NIC port bound to vfio-pci, or an mlx5 bifurcated port |
| core (1) | `--vdev=net_af_packet1,iface=s-core` | physical NIC port |
| exception (2) | `--vdev=virtio_user0,path=/dev/vhost-net,queues=1,queue_size=1024,iface=segw-tap` | same |

- **The exception TAP:**
  - It gets the SeGW outer IP, plus the **same MAC address as the outer port** (`ip link set segw-tap address <outer MAC>`).
  - Frames punted to it are then accepted by the kernel, and frames the kernel sends can go out unchanged.
  - `segwd` binds UDP 500/4500 on this address.
- **The AF_PACKET caveat (lab only):**
  - AF_PACKET receives a *copy* of each frame, so the kernel would also process frames arriving on `s-out`.
  - Prevent it: give `s-out` and `s-core` no IP address, run `ip link set <dev> arp off`, disable IPv6 on them, and drop their ingress in an nftables `netdev` chain (`type filter hook ingress device "s-out" priority 0; policy drop;`). AF_PACKET sees frames before that hook.
  - Verify in the lab that a ping gets exactly one reply.
  - AF_XDP redirects frames exclusively, so it doesn't need this.

### 9.3 Inbound pipeline (outer → core)

1. **Ethernet:** destination MAC must be the port MAC or broadcast. EtherType 0x0806 (ARP) → punt. 0x0800 (IPv4) → continue. Anything else → drop (counted).
2. **Outer IPv4:**
   - Version 4 and IHL 5; packets with options are dropped in v1.
   - Total length ≤ frame length, header checksum OK, destination = outer IP.
   - Fragments: dropped in v1; reassembled in Milestone D.
3. **Classification:**
   - Protocol 50 → ESP.
   - Protocol 17, destination port 500 → punt.
   - Protocol 17, destination port 4500:
     - a 1-byte payload `0xFF` → drop (keep-alive, counted)
     - first 4 payload bytes zero → punt (IKE)
     - otherwise → ESP-in-UDP
   - Protocol 1 (ICMP) → punt.
   - Anything else → drop.
4. **ESP length check:** ≥ 8 (SPI + sequence) + 8 (IV) + 16 (ICV) + 2 (trailer). Look up the SPI in `sa_in`. A miss, a dead SA, or an encapsulation mismatch → drop (counted).
5. **Replay pre-check:** sequence 0, or left of the window, or already seen → drop.
6. **AEAD decrypt and verify** through cryptodev (§9.6). ICV failure → drop (counted). This is the only expensive step.
7. **Replay window update**, only after the ICV is good (RFC 4303 §3.4.3, Appendix A).
8. **Address change:** if the outer source address or port differs from the SA's remote, raise a rate-limited `MAPPING` event. Do not change the SA; `segwd` decides.
9. **Trailer:** read Pad Length and Next Header. Next Header must be 4 (IPv4) and Pad Length must fit; optionally check the padding bytes are 1, 2, 3, …
10. **Strip headers:** remove outer Ethernet, IPv4, [UDP], ESP header, IV, trailer and ICV. Validate the inner IPv4 header (version, IHL, total length = remaining bytes).
11. **Policy:** inner source = `sa->inner` **and** inner destination ∈ core prefixes. Otherwise drop (counted as spoof/policy).
12. **Forward:** decrement TTL (drop if ≤ 1) and update the checksum incrementally. Update the per-lcore SA counters and check the limits (§9.8). Raise `FIRST_USE` once.
13. **Transmit:** prepend Ethernet (source = core port MAC, destination = core next-hop MAC) and send on the core port.

### 9.4 Outbound pipeline (core → outer)

1. **Ethernet and IPv4 checks** as above, except that ARP goes to the main lcore's responder and not to the kernel (§9.5). Inner source ∈ core prefixes.
2. **Route lookup:** look up the inner destination in the route table (hash keyed by inner IP) to get the outbound SA. Miss → drop (counted).
3. **TTL:** decrement and update the checksum. Hard limit reached or SA dead → drop.
4. **Sequence number:** `seq = atomic_fetch_add(&sa->seq, 1) + 1`, using C11 atomics or DPDK's `rte_stdatomic.h` wrappers. If `seq` would pass 0xFFFFFFFF → drop. The hard packet limit should already have stopped the SA (RFC 4303 §3.3.3).
5. **ESP build:**
   - SPI and sequence number.
   - IV = the 64-bit big-endian value of `seq`. It is unique per key because the sequence never wraps (RFC 4106 §3.1).
   - Inner packet, then padding `1, 2, …, n` so that (inner length + n + 2) mod 4 = 0.
   - Pad Length, Next Header = 4, and 16 bytes of tailroom for the ICV.
6. **Encrypt** with AAD = SPI ‖ seq (8 bytes).
7. **Outer headers:**
   - If encapsulated, UDP: source 4500, destination = SA remote port, checksum 0 (RFC 3948 §2.1).
   - IPv4: version 4, IHL 5, TTL 64, protocol 50 or 17, source = outer IP, destination = SA remote. DF = 0 in v1 (O6).
   - DSCP copied from the inner packet; outer ECN set to Not-ECT, which is RFC 6040 compatibility mode.
   - Compute the header checksum.
8. **Transmit:** Ethernet (source = outer port MAC, destination = outer next-hop MAC). If the frame exceeds the outer MTU → drop and count in v1. Milestone D adds fragmentation and MSS clamping.

### 9.5 Punt path
- **Outer → kernel:** classified IKE, ARP and ICMP packets pass a per-worker `rte_meter` srTCM policer (for example 2,000 pps in total, split across workers). They then go to the punt ring, and the main lcore sends them to the virtio_user port.
- **Kernel → outer:** the main lcore reads the virtio_user port and transmits on the outer port (its own TX queue). Only ARP and IPv4 frames are accepted.
- **Core port ARP:** the main lcore answers ARP requests itself. Workers hand it the frames through a ring of their own; when that ring is full, they drop the frame and count it.
  - **Accepted requests:** at least 28 bytes after the Ethernet header, hardware type 1, protocol type 0x0800, address lengths 6 and 4, operation 1 (request), and a sender MAC that is unicast and equals the Ethernet source. Everything else is dropped and counted.
  - **Answered addresses:** the core-port IP; with `--answer-arp` also every inner IP in the `route` table (§8.7). Other addresses get no answer.
  - **Reply:** operation 2, sent only to the requester, with the core port's MAC as the sender, padded to 60 bytes.
  - Neighbour resolution in v1 is static next-hop MACs (§9.9).

### 9.6 ESP and crypto details

- **Cryptodev** (one device):
  - Lab: `--vdev=crypto_aesni_mb`, backed by intel-ipsec-mb. After installing Fedora's `dpdk`, check that this PMD is included (`rpm -ql dpdk | grep -i ipsec_mb`).
  - Alternative: `--vdev=crypto_openssl`.
  - One queue pair per worker.
  - Pools: mbufs (`rte_pktmbuf_pool_create`), crypto ops (`rte_crypto_op_pool_create`), sessions (`rte_cryptodev_sym_session_pool_create`).
- **AEAD transform:**
  - `RTE_CRYPTO_AEAD_AES_GCM`, key 16 or 32 bytes, IV (nonce) length 12, digest 16, AAD 8 (12 with ESN, not in v1).
  - Nonce = salt (4) ‖ IV (8).
  - The simplest portable choice: copy the nonce and the AAD bytes into the crypto op's private area, and point the op's IV offset and AAD pointer there.
- **Sessions:** created and freed only on the control thread. `rte_cryptodev_sym_session_create` in current DPDK takes `(dev_id, xforms, mempool)`; check the header of the installed version. **After creating the session, zero the keymat in the SA record** (`explicit_bzero`). The data plane does not need it again.
- **Asynchronous crypto and RCU:** a worker must not report its RCU quiescent state while crypto ops that reference SAs are still in flight. v1 rule: each iteration enqueues a burst, then dequeues until all of it is back, then reports quiescent. No SA pointer survives past the report.
- **Replay window:** 64 by default (RFC 4303 "SHOULD"), configurable to 1,024 because multiple cores reorder packets. RSS on the outer addresses normally keeps one HeNB's inbound SA on one worker. A per-SA `rte_spinlock` around the window update is still taken for correctness, and is uncontended.
- **Per-packet overhead** (AES-GCM-16, IPv4): outer IPv4 20 + [UDP 8] + ESP header 8 + IV 8 + padding 0–3 + trailer 2 + ICV 16.
  - On a 1,500-byte outer MTU, the largest inner packet is **1,438 bytes with NAT-T, 1,446 without**.
  - Clamp TCP MSS to 1,398 (1,438 − 40) in Milestone D.
  - S1-U adds GTP-U/UDP/IP (36 bytes) inside, so UE packets must stay ≤ 1,402 bytes.

### 9.7 Tables and RCU

| Table | Key → value | Implementation |
|---|---|---|
| `sa_in` | SPI → `struct sa *` | `rte_hash`, `RTE_HASH_EXTRA_FLAGS_RW_CONCURRENCY_LF`, `rte_hash_rcu_qsbr_add` |
| `sa_out` | SPI → `struct sa *` | same (used by DEL_SA / QUERY_SA) |
| `route` | inner IPv4 → outbound `struct sa *` | same |
| core prefixes | prefix → allowed | small array, or `rte_lpm` with `rte_lpm_rcu_qsbr_add` |

Readers are lock-free: the workers, and the main lcore for ARP answers (§9.5), so it reports its quiescent state too. Only the control thread writes. A deleted SA is freed (session freed, memory zeroed) only after the RCU grace period, through the hash's RCU defer queue.

`struct sa` holds:
- SPI, direction, flags
- remote address and port packed in one 64-bit atomic, so `UPDATE_SA` changes both atomically
- inner IP
- crypto session pointer
- replay state + spinlock
- 64-bit atomic `seq`
- **per-lcore** byte/packet/drop counters, cache-line aligned to avoid false sharing
- limits; `dead` and `first_used` flags (atomic)

### 9.8 Lifetimes and events
- Byte counts use the inner IPv4 total length. The kernel's accounting in mode K can differ slightly; the limits are safety nets, not billing.
- At the soft limit, raise `EXPIRE{soft}` once. At the hard limit, mark the SA `dead`, drop its packets, and raise `EXPIRE{hard}` once.
- Events go to `segwd` over IPC. If no client is connected, they are counted and discarded; resync rebuilds the state anyway.

### 9.9 Neighbours (v1)
- Static next-hop MAC per port, from command-line arguments.
- The outer side's ARP is handled by the kernel through the punt path. The core side's ARP is answered by the main lcore (§9.5).
- One next-hop MAC on the core side is enough for a router or a single core host. If the MME and the S-GW are both directly in the SeGW's core segment, v1 needs one MAC per host (for example a repeatable `--core-neigh IP=MAC`) or dynamic resolution.
- Dynamic resolution (ARP snooping, or reading the kernel neighbour table over netlink) is post-v1.

### 9.10 Counters and telemetry
- Per-lcore counters:
  - rx/tx per port
  - punted, punt-policed
  - ARP on the core port: answered, not ours, malformed, ring full
  - `esp_in_ok`; drops for no-SA, replay, auth, trailer, spoof/policy, TTL
  - `esp_out_ok`; drops for no-route, MTU, sequence exhausted
  - mbuf and crypto enqueue failures
- Aggregated on read.
- Exposed through `rte_telemetry_register_cmd` (`/segw/stats`, `/segw/sa_count`), and through `GET_STATS` over IPC so that `segwd` can export them to Prometheus.

### 9.11 Failure behaviour
- **IPC client gone for 3 × heartbeat:** FLUSH everything (fail closed), then wait for a new connection.
- **mbuf or crypto-op allocation failure, or crypto enqueue failure:** drop and count.
- **A table is full on ADD_SA:** reply `NO_SPACE`.

### 9.12 Command line
EAL arguments, then `--`, then application arguments:
- `--outer-ip`, `--outer-nexthop-mac`
- `--core-ip`, `--core-nexthop-mac`
- `--ipc-socket` (default `/run/segw/dp.sock`), `--ipc-uid` (uid allowed to connect)
- `--answer-arp` (off by default)
- `--punt-pps`, `--replay-window-max`, `--max-sas`, `--heartbeat-timeout-ms`

Dynamic state (SAs, routes, core prefixes) arrives only over IPC.

### 9.13 v1 limitations (deliberate)
- IPv4 only; AES-GCM only; no ESN.
- One outer and one core port.
- Static next-hop MACs.
- No outer fragments (until Milestone D); no IP options.

---

## 10. IPC protocol (`segwd` ⇄ `segw-dp`)

The authoritative byte-level spec will be `ipc/PROTOCOL.md` (PLAN C1). It must agree with this section.

### 10.1 Transport and access
- **Socket:** a Unix-domain `SOCK_SEQPACKET` socket at `/run/segw/dp.sock`, mode 0660, group `segw`. SEQPACKET preserves message boundaries and is reliable.
- **Who listens:** `segw-dp` listens; `segwd` connects.
- **Access control:** `segw-dp` checks `SO_PEERCRED` and accepts only the configured uid. It accepts **one** client at a time and closes any extra connection.
- **Size:** maximum message size 4,096 bytes.

### 10.2 Header (16 bytes)

| Offset | Size | Field | Notes |
|---|---|---|---|
| 0 | 1 | `version` | 1 |
| 1 | 1 | `type` | §10.3 |
| 2 | 2 | `flags` | bit 0 = RESPONSE, bit 1 = EVENT |
| 4 | 4 | `length` | total bytes including the header |
| 8 | 4 | `req_id` | set by `segwd`, echoed in the response; 0 for events |
| 12 | 4 | `status` | 0 in requests and events; the status code in responses (§10.5) |

- **Encoding:** integers are **little-endian**. IPv4 addresses are 4 bytes in **network order**. SPIs travel as little-endian integers and are converted to network order on the wire.
- **Reserved fields** must be zero.
- **Strict decoding:**
  - `length` must equal the received size.
  - A fixed-size message must have exactly its size; ADD_SA must be exactly `92` or `108` bytes of body.
  - Unknown `version` or `type` → `UNSUPPORTED`.

### 10.3 Messages

| Type | Name | Direction | Body (request) | Body (response) |
|---|---|---|---|---|
| 0x01 | HELLO | segwd → dp | `u32 api_version, u32 heartbeat_ms` | `u32 api_version, u32 max_sas, u32 alg_bitmap` (bit0 AES-GCM-128, bit1 AES-GCM-256) |
| 0x02 | HEARTBEAT | segwd → dp | empty | empty |
| 0x03 | SET_CORE_PREFIXES | segwd → dp | `u16 count, u16 rsv`, then `count` × `{addr[4], u8 len, u8 rsv[3]}` | empty |
| 0x10 | ADD_SA | segwd → dp | §10.4 | empty |
| 0x11 | UPDATE_SA | segwd → dp | `u32 spi, u8 dir, u8 flags, u16 rsv, addr[4] remote_ip, u16 remote_port, u16 rsv` | empty |
| 0x12 | DEL_SA | segwd → dp | `u32 spi, u8 dir, u8 rsv[3]` | empty |
| 0x13 | QUERY_SA | segwd → dp | `u32 spi, u8 dir, u8 rsv[3]` | `u64 bytes, u64 packets, u64 replay_drops, u64 auth_fail, u64 last_used_ns` (CLOCK_MONOTONIC; 0 = never) |
| 0x14 | FLUSH | segwd → dp | empty | empty |
| 0x15 | ROUTE_SET | segwd → dp | `addr[4] inner_ip, u32 out_spi` | empty |
| 0x16 | ROUTE_DEL | segwd → dp | `addr[4] inner_ip, u32 rsv` | empty |
| 0x17 | GET_STATS | segwd → dp | empty | `u32 count, u32 rsv`, then `count` × `u64`, in the counter order defined in PROTOCOL.md |
| 0x80 | EXPIRE | dp → segwd (event) | `u32 spi, u8 dir, u8 kind (1 soft, 2 hard), u16 rsv` | none |
| 0x81 | MAPPING | dp → segwd (event) | `u32 spi, addr[4] new_ip, u16 new_port, u16 rsv` | none |
| 0x82 | FIRST_USE | dp → segwd (event) | `u32 spi, u32 rsv` | none |

`dir`: 1 = inbound, 2 = outbound. `flags` bit 0 = UDP encapsulation.

### 10.4 ADD_SA body

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | `spi` (u32) |
| 4 | 1 | `dir` (1 in, 2 out) |
| 5 | 1 | `alg` (1 = AES-GCM-16/128, 2 = AES-GCM-16/256) |
| 6 | 1 | `flags` (bit 0 UDP encap) |
| 7 | 1 | `keymat_len` (20 for alg 1, 36 for alg 2) |
| 8 | 4 | `local_ip` (outer, network order) |
| 12 | 4 | `remote_ip` (outer, network order) |
| 16 | 2 | `local_port` (4500 if encap, else 0) |
| 18 | 2 | `remote_port` (HeNB port if encap, else 0) |
| 20 | 4 | `inner_ip` (network order) |
| 24 | 2 | `replay_window` (inbound; 0 for outbound) |
| 26 | 2 | reserved |
| 28 | 4 | reserved |
| 32 | 8 | `soft_bytes` |
| 40 | 8 | `hard_bytes` |
| 48 | 8 | `soft_packets` |
| 56 | 8 | `hard_packets` |
| 64 | 8 | `owner` (correlation id) |
| 72 | `keymat_len` | `keymat` = key ‖ 4-byte salt, exactly as taken from KEYMAT |

The body is `72 + keymat_len` bytes: 92 for AES-128, 108 for AES-256.

### 10.5 Status codes
0 `OK` · 1 `MALFORMED` · 2 `UNSUPPORTED` · 3 `EXISTS` · 4 `NOT_FOUND` · 5 `NO_SPACE` · 6 `INTERNAL`

### 10.6 Connection lifecycle

1. `segwd` connects and sends `HELLO`. If the `api_version` doesn't match, both sides close.
2. `segwd` sends `SET_CORE_PREFIXES`, then `FLUSH`.
3. **Resync:**
   - For each Child SA `segwd` holds: `ADD_SA(in)`, `ADD_SA(out)` for the routed outbound SA, `ROUTE_SET`.
   - Pending outbound SAs from an unfinished rekey are re-added without a route.
4. `segwd` marks the data plane **ready** and starts accepting new IKE_SA_INIT requests again. While it is not ready, new IKE_SA_INIT requests are dropped silently, and HeNBs retry.
5. **Heartbeat:**
   - `segwd` sends `HEARTBEAT` every `heartbeat_ms` (1 s). Any request counts as traffic.
   - If `segw-dp` receives nothing for 3 × `heartbeat_ms`, it FLUSHes and closes the connection (fail closed).
6. **When `segwd` starts fresh**, it holds no SAs, so step 3 adds nothing. The FLUSH removes everything a previous `segwd` instance left behind.

### 10.7 Ordering rules
- `segw-dp` processes requests in the order received and answers every request.
- `segwd` may pipeline requests, correlated by `req_id`.
- Events may interleave with responses.
- Within one actor, data-plane calls are sequential (§7 rule 1).

---

## 11. Key sequences

### 11.1 HeNB attach (mode D; mode K is the same with XFRM in place of IPC)

```
HeNB                      segw-dp                       segwd
 │ IKE_SA_INIT (UDP 500) ──► punt ─► TAP ──────────────► dispatcher → new actor
 │                                                       proposal, DH, SKEYSEED, NAT-D
 │ ◄──────────────────────── TAP ◄────────────────────── SA, KE, Nr, NAT-D×2, CERTREQ, SIG_HASH_ALGS
 │ IKE_AUTH (UDP 4500, marker) ► punt ─► TAP ──────────► decrypt; auth pipeline §6.7; pool; child
 │                           ◄── ADD_SA(in) ──────────── 
 │                           ──► OK ─────────────────────►
 │                           ◄── ADD_SA(out), ROUTE_SET ─
 │ ◄──────────────────────── TAP ◄────────────────────── IDr, CERT, AUTH, CP(CFG_REPLY), SA, TSi, TSr
 │ ESP-in-UDP ──────────────► decrypt → core                registry: identity ↔ inner IP ↔ outer
```

### 11.2 Child SA rekey (initiated by the HeNB)

```
HeNB ── CREATE_CHILD_SA {N(REKEY_SA: our out SPI), SA, Ni, [KEi], TSi, TSr} ──► segwd
segwd: KEYMAT'; ADD_SA(in')  ADD_SA(out')  (no route yet)
HeNB ◄── {SA, Nr, [KEr], TSi, TSr} ── segwd
HeNB ── INFORMATIONAL {Delete(ESP: HeNB's old inbound SPI = our old out)} ──► segwd
segwd: ROUTE_SET(inner → out')            ◄─ or earlier on FIRST_USE(in'), or after the 5 s fallback
       DEL_SA(out_old), DEL_SA(in_old)
HeNB ◄── {Delete(ESP: our old in SPI)} ── segwd
```

### 11.3 IKE SA rekey
The HeNB sends `CREATE_CHILD_SA {SA(protocol IKE, new SPIi), Ni, KEi}`. `segwd` computes SKEYSEED', creates the new IKE SA with SPIr', and moves the Child SAs; no data-plane change is needed. It answers with `{SA, Nr, KEr}`. The HeNB then deletes the old IKE SA on the old SA, and `segwd` destroys that state.

### 11.4 DPD failure
No IKE traffic and no inbound ESP (`QuerySA.last_used`) for 30 s, so `segwd` sends an empty INFORMATIONAL. It retransmits after waits of 4, 7.2, 13, 23.3 and 42 s, then gives up after a final 75.6 s wait (≈165 s in total). Then it removes the data-plane state (route, out, in), releases the inner IP into hold, and destroys the IKE SA.

### 11.5 Same HeNB reconnects (reboot, new NAT mapping)
The new IKE_AUTH carries the same identity, possibly with `N(INITIAL_CONTACT)`. The new actor asks the old actor to terminate. The old actor removes its data-plane state, optionally sends Delete to the old peer address (best effort), and confirms. The new actor then installs its state and answers. The static inner IP is reused (Annex A.1 step 9).

### 11.6 `segw-dp` restarts
Traffic stops and IKE SAs stay up. `segwd` notices the closed socket, marks the data plane not-ready, and reconnects with back-off. Then it runs HELLO → SET_CORE_PREFIXES → FLUSH → resync → ready. HeNBs notice nothing beyond the loss during the gap, as long as it is shorter than their DPD timeout.

### 11.7 `segwd` restarts
`segw-dp` misses 3 heartbeats, FLUSHes and fails closed. HeNB tunnels stop. HeNBs detect the failure by DPD, or by retransmission failure, and reconnect once the new `segwd` is up. That `segwd` starts with FLUSH and no state.

### 11.8 Revocation or admin kick
A CRL refresh, an OCSP re-check, `PUT /v1/deny/{identity}`, or `DELETE /v1/sessions/{identity}` makes the actor send `INFORMATIONAL{Delete(IKE)}`. It then removes the data-plane state and destroys the IKE SA. If the cause was revocation or the deny list, the next IKE_AUTH from that HeNB fails at §6.7 step 2 or step 8.

---

## 12. Security architecture

### 12.1 Trust boundaries

| # | Boundary | Trust |
|---|---|---|
| TB1 | Internet ⇄ outer port | untrusted: anything may arrive |
| TB2 | Punt path ⇄ kernel ⇄ `segwd` IKE sockets | untrusted content; rate-limited and filtered |
| TB3 | `segwd` ⇄ `segw-dp` IPC | local and privileged: peer uid checked, socket permissions |
| TB4 | Core port ⇄ operator network | trusted domain, still filtered to core prefixes and inner IPs |
| TB5 | `segwd` ⇄ CRL/OCSP servers | the transport may be plain HTTP; integrity comes from signature checks on the CRL and OCSP responses |
| TB6 | Management API ⇄ operators and automation | v1: localhost only; later mutual TLS |

### 12.2 Threats and mitigations

| Threat | Mitigation |
|---|---|
| IKE_SA_INIT flood burning CPU on DH | cookies, per-IP rate limit, half-open cap, punt policer (mode D) |
| Malformed or oversized IKE messages exploiting parser bugs | Go memory safety, bounds-checked decoders, size and count limits, continuous fuzzing |
| IKE_AUTH floods with large certificate chains | `max_peer_certs`, fragment caps; cheap checks before expensive ones (§6.10) |
| Rogue or cloned device | certificate chain to configured vendor CAs only, IDi = SAN, revocation, deny list, authorization hook |
| Downgrade to weak algorithms | proposals restricted by config; SHA-1 signatures off by default; PSK always rejected |
| ESP replay | anti-replay window (kernel or DP) |
| An authenticated HeNB spoofing another inner source | inbound policy: inner source must equal that SA's inner IP (XFRM `in`/`fwd` policy; DP step 11) |
| A HeNB claiming another identity at S1 or at the HeMS | binding API (§6.9), used by the HeNB GW and HeMS (§4.4.9, §4.4.4) |
| NAT mapping hijack with spoofed UDP | address updates only from authenticated IKE (§6.3) or ICV-verified ESP (`MAPPING`, then `segwd` decides) |
| ARP answers attracting traffic meant for another machine | off by default; only for inner addresses with an active session, only on the core side; the pool must not overlap with the core (§8.7) |
| Unauthenticated traffic reaching the core | DP classifier drops everything except ESP/IKE/ARP/ICMP; nftables in mode K |
| A local user abusing the IPC socket | 0660 permissions, `SO_PEERCRED` uid check, a single client |
| Key leakage through logs, core dumps or swap | no keys in logs (key logging only in `keylog` builds); core dumps disabled; DP zeroes keymat after session creation |
| Supply-chain compromise | Go dependencies limited to stdlib + `x/sys` + `x/crypto`; `go.sum` pinned; `govulncheck`; DPDK pinned to one LTS |
| SeGW clock wrong, so certificate validity checks are wrong | NTP sync required; `/v1/health` reports it; alarm if unsynchronised |

### 12.3 Key material
- **SeGW private key:** a file with mode 0600, owned by `segw`, loaded behind `crypto.Signer`. PKCS#11/HSM is later.
- **IKE SA keys:** exist only in `segwd` memory.
- **Child SA keymat:** sent to the data plane once; `segw-dp` zeroes its copy after creating the crypto session. `segwd` keeps keymat for resync after a `segw-dp` restart (§10.6). This is a deliberate trade-off: the SeGW never initiates rekeys, so it cannot get fresh keys on demand. The alternative is to drop all tunnels on a data-plane restart.
- **Go cannot guarantee that memory is wiped,** because the garbage collector may copy slices. Clear key slices on a best-effort basis; rely on process isolation and disabled core dumps.

### 12.4 Privileges and hardening
- **systemd units:** `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `LimitCORE=0`, `AmbientCapabilities=` as in §5.3, `RestrictAddressFamilies=AF_INET AF_UNIX AF_NETLINK`.
- `segwd` also calls `prctl(PR_SET_DUMPABLE, 0)` at start-up.

### 12.5 Dependency policy
- **Go runtime dependencies:** the standard library, `golang.org/x/sys`, `golang.org/x/crypto` (ocsp only).
- **C runtime dependencies:** DPDK, plus what its PMDs need (intel-ipsec-mb, or OpenSSL for `crypto_openssl`).
- **Test-only:** cmocka, the vishvananda/netlink test oracle.
- **No hand-written cryptographic primitives anywhere.**

### 12.6 Secure coding rules
- **Go:**
  - Never panic on input: actors recover.
  - Bounds-check every decoder.
  - Constant-time comparisons for secrets (`hmac.Equal`, `subtle.ConstantTimeCompare`): ICVs, cookies.
  - No reflection-based decoding of network input.
  - `go test -race` clean; fuzz targets for every decoder.
- **C:**
  - Every `mbuf` freed exactly once on every path.
  - Lengths checked before every header read, including multi-segment buffers.
  - No `malloc`, locks (other than the per-SA replay spinlock), system calls or logging per packet.
  - Byte-order macros everywhere; every return code checked.
  - `explicit_bzero` for key material.
  - Pure parsing and ESP helper functions written against plain buffers, so they can be unit-tested and fuzzed without DPDK.

## 13. Failure modes

| Failure | Effect | Behaviour |
|---|---|---|
| `segw-dp` crash | tunnels carry no traffic; IKE SAs stay | `segwd` reconnects and resyncs (§11.6) |
| `segwd` crash | data plane fails closed after 3 s | HeNBs reconnect after the restart (§11.7) |
| IPC socket stalls | heartbeats missed | fail closed, then reconnect and resync |
| CRL/OCSP unreachable | revocation unknown | `strict`: reject new HeNBs; otherwise soft-fail, count, log (O8) |
| The core has no way back to the inner pool | the HeNB's packets reach the MME, no answers return, S1 doesn't come up | not visible to IKE: the tunnel stays up, only the outbound SA's counters stay at 0; add the route or switch on `answer_arp` (§8.7) |
| Inner pool exhausted | new HeNBs get no address | `INTERNAL_ADDRESS_FAILURE`, counted, alarm |
| SeGW certificate expires | every HeNB rejects the SeGW | metric for days until expiry; alarm well before |
| SeGW clock unsynchronised | wrong validity decisions | health check reports it; alarm |
| A HeNB never rekeys | hard lifetime reached | SA deleted; the HeNB reconnects |
| mbuf or crypto pool exhausted (mode D) | drops | counters; size the pools in Milestone G |

## 14. Observability

Prometheus text exposition, written by `internal/metrics` without client libraries:

- `segw_ike_sa_active`, `segw_ike_sa_half_open` (gauges)
- `segw_ike_sa_init_total{result="ok|cookie|invalid_ke|no_proposal|dropped"}`
- `segw_ike_auth_total{result="ok|unknown_ca|expired|id_mismatch|bad_signature|psk_rejected|revoked|denied|too_many_certs|no_cp|pool_exhausted|ts_unacceptable"}`
- `segw_child_sa_active`, `segw_rekey_total{type="ike|child"}`, `segw_dpd_timeouts_total`
- `segw_deletes_total{by="peer|local",reason}`
- `segw_pool_used`, `segw_pool_size`
- `segw_revocation_checks_total{method="crl|ocsp",result}`
- `segw_dataplane_ready`, `segw_dataplane_resyncs_total`
- `segw_dp_*` (re-exported from GET_STATS in mode D)
- `segw_cert_expiry_seconds`, `segw_clock_synced`, `segw_keylog_enabled`

## 15. Lab topology

```
 netns henb               netns nat                         netns segw                        netns core
┌────────────────┐      ┌──────────────────────┐     ┌──────────────────────────────┐      ┌────────────────┐
│ strongSwan     │      │ nftables masquerade  │     │ mode K: segwd, XFRM, nft     │      │ test targets,  │
│ (HeNB), later  │      │                      │     │ mode D: segw-dp + segw-tap   │      │ later Open5GS  │
│ srsENB         │      │                      │     │         + segwd              │      │ (MME, S-GW)    │
│ henb0          ├──────┤ nat-in       nat-out ├─────┤ s-out                 s-core ├──────┤ c0             │
│ 192.168.100.2  │      │ 192.168.100.1        │     │ 198.51.100.1     172.16.0.1  │      │ 172.16.0.2     │
└────────────────┘      │          198.51.100.2│     └──────────────────────────────┘      │ route          │
                        └──────────────────────┘                                          │ 10.200.0.0/24  │
                                                                                          │ via 172.16.0.1 │
 inner pool 10.200.0.0/24 · core prefix 172.16.0.0/24 · names under .test (RFC 2606)      └────────────────┘
```

- **No-NAT variant:** `henb0` sits directly on 198.51.100.0/24, as 198.51.100.10.
- **Mode D:** `s-out` and `s-core` carry no IP addresses (§9.2). `segw-tap` holds 198.51.100.1 and the MAC of `s-out`. The DP's outer next hop is `nat-out` (one static MAC). In the core netns, 172.16.0.1 is answered by the DP's ARP responder.
- **Core without a route** (PLAN A6): `core` gets `10.200.0.0/24 dev c0` instead of the route through 172.16.0.1, so it looks for the HeNBs with ARP. This tests `answer_arp` (§8.7).
- **Several strongSwan instances on one host** (the HeNB emulator, the PLAN A1 reference SeGW, and the system's own strongSwan) would clash on `/run/strongswan`, where charon keeps its PID file and default sockets. `lab/strongswan/sswan.sh` starts each lab charon in its namespace with a private tmpfs on `/run/strongswan`, its settings from `STRONGSWAN_CONF`, and its own vici socket under `/run/segw-lab/` (details in `lab/README.md`).

## 16. Open decisions

| # | Decision | Default until decided |
|---|---|---|
| O1 | Mandatory algorithms from TS 33.210 §5.3 / §5.4.2 (Rel-16); download the spec | AES-GCM-16-128, PRF-HMAC-SHA2-256, groups 19/31 (14 optional) |
| O2 | Certificate profile from TS 33.310 §6.1 (key usage/EKU, key sizes) for HeNB, SeGW and CA certificates | Accept any EKU; RSA ≥ 2048 or P-256 |
| O3 | Accept auth method 1 (RSA with SHA-1) for HeNBs without RFC 7427 | Off |
| O4 | Reject paths of more than 4 certificates, or only guarantee processing up to 4 | Reject > 4 (configurable) |
| O5 | Static vs dynamic inner IPs | Static when provisioned, else dynamic with hold time |
| O6 | Outer DF and PMTU policy | DF = 0, inner MSS clamp (Milestone D) |
| O7 | How the HeNB GW and HeMS consume the identity binding | REST lookup by inner IP |
| O8 | Strict vs soft-fail revocation | Strict |
| O9 | Capacity targets (HeNB count, Gbps, tunnel set-up rate) | Measured in Milestone G |
| O10 | IPv6 outer and inner | Post-v1 |
| O11 | Whether the SeGW answers ARP for the inner addresses, or the core gets a route to the pool (§8.7) | Route; `answer_arp` off |

## 17. References

- **3GPP:**
  - TS 33.320 v16.0.0 (in this folder)
  - TS 33.210 (NDS/IP; IKEv2 and ESP profiles)
  - TS 33.310 (NDS/AF; certificate profiles, CMPv2 enrolment)
  - TS 36.300 v12.10.0 §4.6 (HeNB architecture; in this folder)
- **IETF:**
  - RFC 7296 (IKEv2)
  - RFC 4303 (ESP), RFC 3948 (UDP encapsulation of ESP), RFC 4106 (AES-GCM in ESP), RFC 5282 (AEAD in IKEv2)
  - RFC 5903 (ECP groups), RFC 8031 (Curve25519 in IKEv2), RFC 3526 (MODP groups), RFC 6989 (DH value checks)
  - RFC 7383 (IKEv2 fragmentation), RFC 7427 (signature authentication)
  - RFC 4868 (HMAC-SHA-256/384/512 in IPsec)
  - RFC 5280 (X.509/CRL), RFC 6960 (OCSP; obsoletes RFC 2560, which TS 33.320 cites)
  - RFC 6040 (ECN in tunnels)
  - RFC 826 (ARP), RFC 1027 (proxy ARP)
  - Stretch: RFC 4739, RFC 4187, RFC 4806
- **DPDK (doc.dpdk.org):**
  - Programmer's Guide: EAL, Mbuf, Mempool, Hash, LPM, RCU, Cryptodev, IPsec library
  - How-to: "Virtio_user as Exception Path"
  - NIC guides: AF_PACKET, AF_XDP
  - Crypto guides: AESNI-MB, OpenSSL
- **Linux:** `<linux/xfrm.h>`, `<linux/udp.h>`, `ip-xfrm(8)`, `ip-neighbour(8)`, `arp(7)`, `rtnetlink(7)`, `nft(8)`.
