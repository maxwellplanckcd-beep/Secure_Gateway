# Lab

Network namespaces and strongSwan instances for testing the SeGW on one machine. The
topology and addresses are ARCHITECTURE.md §15:

```
 henb               nat                         segw                           core
 henb0 ──────── nat-in   nat-out ─────── s-out            s-core ───────── c0
 192.168.100.2  .100.1   198.51.100.2    198.51.100.1     172.16.0.1       172.16.0.2
                         (masquerade)    (SeGW outer)                       (HeNB GW / MME stand-in)

 inner pool for HeNBs: 10.200.0.0/24     names: *.vendor.test (HeNBs), segw.operator.test
```

Every script runs itself through `sudo` when needed, so you'll be asked for your password.

## Phase A1: the reference tunnel and its captures

The **reference SeGW** is strongSwan doing what `segwd` will do later. Its capture and its
log are the ground truth that your own code is compared against in Phases A2–A4.

```bash
go run ./cmd/mkpki -out lab/pki               # test certificates (git-ignored)
lab/netns-up.sh nat                           # namespaces; "direct" = without NAT
lab/strongswan/sswan.sh segw start            # reference SeGW in namespace segw
lab/strongswan/sswan.sh henb start            # HeNB emulator in namespace henb
lab/capture.sh start nat-rsa                  # capture on the SeGW outer interface
lab/strongswan/sswan.sh henb up               # IKE_SA_INIT + IKE_AUTH; expect "CHILD_SA s1{1} established"
lab/ns henb ping -c3 172.16.0.2               # traffic through the tunnel
lab/capture.sh stop                           # → testdata/ref/nat-rsa.pcapng
lab/strongswan/sswan.sh segw savelog nat-rsa  # → testdata/ref/nat-rsa.charon.log
lab/netns-down.sh                             # stops everything, deletes the namespaces
```

Do it twice, once with `netns-up.sh nat` and once with `netns-up.sh direct`. With NAT, IKE moves
to UDP 4500 and ESP is UDP-encapsulated; without NAT it is plain ESP (IP protocol 50).

### The golden vectors

The reference SeGW logs at level 4 (`ike = 4` in `strongswan/segw/strongswan.conf`), which prints
the key material of every IKE SA. Each value is a header line plus a hex dump:

```
[IKE] Sk_ei secret => 20 bytes @ 0x7fa69401a630
[IKE]    0: E1 DF AF 37 ED BB 68 2E 5D 2B 8D C1 91 11 03 46  ...7..h.]+.....F
[IKE]   16: A5 62 3E D0                                      .b>.
```

| Log label | What it is (ARCHITECTURE.md §6.6) |
|---|---|
| `key exchange secret` | the shared Diffie-Hellman secret g^ir |
| `nonces` | Ni ‖ Nr |
| `SKEYSEED` | prf(Ni ‖ Nr, g^ir) |
| `Sk_d`, `Sk_pi`, `Sk_pr` | 32 bytes each (PRF-HMAC-SHA2-256) |
| `Sk_ei`, `Sk_er` | 20 bytes each: 16-byte AES key + 4-byte GCM salt |

There is no `Sk_ai`/`Sk_ar` with AES-GCM. The SPIs come from the capture or from
`sswan.sh segw status`. These values become the test vectors for your key derivation in
Phase A3: same inputs in, same keys out.

**Seeing the decrypted packets:** `lab/show.sh` takes the SPIs and keys from a capture and its log
and sets up the decryption for you:

```bash
lab/show.sh nat-rsa          # every IKE packet, all fields
lab/show.sh nat-rsa 4 -x     # one packet, with the raw bytes
lab/show.sh nat-rsa 9 -x     # the same for an ESP packet
lab/show.sh nat-rsa gui      # open it in Wireshark, already decrypted
```

The log has no ESP keys, so the script derives them from `Sk_d` and the two nonces
(RFC 7296 §2.17). It covers the Child SA made by IKE_AUTH, not rekeyed ones.

**Doing it by hand in Wireshark:** Edit → Preferences → Protocols → ISAKMP → IKEv2 Decryption Table.
Add one row:

| Field | Value |
|---|---|
| Initiator's SPI, Responder's SPI | from IKE_SA_INIT (frame 2 of the capture), 16 hex characters each |
| SK_ei, SK_er | the `Sk_ei` / `Sk_er` hex from the log, salt included (40 hex characters) |
| Encryption algorithm | `AES-GCM-128 with 16 octet ICV [RFC5282]` |
| SK_ai, SK_ar | empty |
| Integrity algorithm | `NONE [RFC4306]` |

Wireshark then reassembles the IKE_AUTH fragments, shows the decrypted payloads, and marks each
integrity check `[correct]`. The same works on the command line, with the hex values unquoted:

```bash
tshark -r testdata/ref/nat-rsa.pcapng -V -Y 'frame.number >= 3 && frame.number <= 6' \
  -o 'uat:ikev2_decryption_table:<SPIi>,<SPIr>,<SK_ei>,<SK_er>,"AES-GCM-128 with 16 octet ICV [RFC5282]",,,"NONE [RFC4306]"'
```

Captures taken on the SeGW show every inbound tunnel packet twice: once as ESP, and once as the
decrypted inner packet, which the Linux kernel re-injects on the interface it arrived on.

## segwd instead of the reference SeGW

`lab/segwd.sh` runs this repository's own SeGW in the namespace `segw`, and `lab/test-segwd.sh` tests
it. With `lab/rootless.sh` in front, neither needs root:

```bash
lab/test-segwd.sh                                       # all suites, about 40 seconds
lab/rootless.sh lab/test-segwd.sh security              # one suite
lab/rootless.sh bash                                    # a shell, to use the scripts below by hand
```

| Script | Does |
|---|---|
| `segwd.sh start \| stop \| kill \| ctl … \| log` | build and run segwd; `ctl` is `segwctl` |
| `labca.sh start \| stop \| revoke NAME \| unrevoke NAME` | CRL and OCSP server in the core; start segwd with `REVOCATION=both` |
| `libreswan/lswan.sh start \| up \| rekey \| rekey-ike \| down \| stop` | libreswan as the HeNB |
| `nft/segw-k.nft` | the packet filter `segwd.sh` loads |
| `test-release.sh IMAGE PACKAGE` | installs a release package on a virtual machine, with `lab/rootless.sh` in front |

`cmd/ikepeer` sends what strongSwan refuses to send: `lab/ns henb go run ./cmd/ikepeer list` shows the
cases. More about segwd: [docs/segwd-xfrm.md](../docs/segwd-xfrm.md).

## Other HeNB certificates

`HENB` picks the HeNB certificate (default `henb-0001`); `HENB_ID` overrides its IKE identity
(default `$HENB.vendor.test`).

```bash
lab/strongswan/sswan.sh henb stop
HENB=henb-0002 lab/strongswan/sswan.sh henb start    # ECDSA instead of RSA
HENB=henb-expired lab/strongswan/sswan.sh henb start # negative case: expect AUTHENTICATION_FAILED
lab/strongswan/sswan.sh henb up
```

strongSwan refuses to build some invalid messages itself, for example an identity that its own
certificate doesn't contain. `cmd/ikepeer` covers those.

## Useful commands

| Command | Does |
|---|---|
| `lab/strongswan/sswan.sh <henb\|segw> status` | IKE and child SAs with byte counters |
| `lab/strongswan/sswan.sh <henb\|segw> log` | follow the charon log |
| `lab/strongswan/sswan.sh henb down` | close the tunnel (`up` opens it again) |
| `lab/ns segw ip xfrm state` / `ip xfrm policy` | the kernel IPsec state strongSwan installed |
| `lab/ns segw tcpdump -ni s-out` | watch the outer interface live |
| `lab/ns nat conntrack -F` | flush the NAT table: the HeNB gets a new NAT port (`conntrack-tools`) |
| `lab/ns <ns> <command>` | anything else, inside a namespace |

## How it stays isolated

- **The system's strongSwan service keeps running untouched.**
  - Each lab charon runs in its own network namespace, so its IPsec state lives in that namespace's kernel tables.
  - It gets a private, empty `/run/strongswan`, where charon keeps its PID file and default sockets.
  - It reads its settings through `STRONGSWAN_CONF`. Nothing in `/etc/strongswan` is read or changed.
- **Runtime files live in `/run/segw-lab/`** (root only): the copied configs, keys, logs and the vici sockets. They disappear at reboot.
- **The `*_proxy` variables are removed** before anything runs in a namespace. They point at `127.0.0.1`, which inside a namespace is that namespace's own loopback.

## Files

| File | Purpose |
|---|---|
| `lib.sh` | shared addresses and helpers |
| `netns-up.sh`, `netns-down.sh` | create / delete the namespaces |
| `ns` | run a command in a namespace |
| `capture.sh` | capture on the SeGW outer interface |
| `show.sh` | show a capture's IKE and ESP packets, decrypted |
| `strongswan/sswan.sh` | start, drive and stop a lab strongSwan |
| `strongswan/henb/` | HeNB emulator config (`swanctl.conf` has `@HENB@` placeholders) |
| `strongswan/segw/` | reference SeGW config (log level 4) |

**Security:** captures and level-4 logs contain session keys. That's fine for the lab's
throw-away test PKI, and it's the point of the golden vectors. Never use these settings with
real keys. The private keys in `lab/pki/` are git-ignored; the captures and logs in
`testdata/ref/` are meant to be committed.
