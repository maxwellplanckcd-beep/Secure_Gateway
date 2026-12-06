# third_party: vendored specs, sources, Go modules and tools

Downloaded 2026-11-29. Everything [PLAN.md](../PLAN.md) and [ARCHITECTURE.md](../ARCHITECTURE.md) need that can live inside the project folder is here, so the project can be worked on offline. Checksums of every downloaded file are in [MANIFEST.sha256](MANIFEST.sha256); check them with `cd third_party && sha256sum -c MANIFEST.sha256`.

## Layout

```
third_party/
  README.md  MANIFEST.sha256  go-offline.env
  specs/rfc/     26 RFCs (plain text, rfc-editor.org)
  specs/3gpp/    TS 33.210, TS 33.310, TS 23.003 (Release 16, ETSI)
  src/           DPDK 24.11.4 and strongSwan 6.0.7 (tarballs + extracted), free5gc-ike → module cache
  keys/          strongSwan release signing key
  go/modcache/   project-local Go module cache (dependencies, tool sources, reference module)
  go/bin/        Go dev tools built from that cache
```

The specs already in the project root stay where they are: TS 33.320 v16.0.0, TS 36.300 v12.10.0 and the HLD.

## Specifications

| File | What | Used for |
|---|---|---|
| `specs/3gpp/ts_133210v160500p.pdf` | TS 33.210 v16.5.0 (NDS/IP) | §5.3 ESP profile, §5.4.2 IKEv2 profile (ARCH O1) |
| `specs/3gpp/ts_133310v161600p.pdf` | TS 33.310 v16.16.0 (NDS/AF) | §6.1 certificate profiles (ARCH O2), §9 CMPv2 enrolment |
| `specs/3gpp/ts_123003v161200p.pdf` | TS 23.003 v16.12.0 (numbering, addressing, identification) | HeNB FQDN format (TS 33.320 §7.2.5.2.1) |
| `specs/rfc/rfc7296.txt` | IKEv2 | main protocol reference |
| `rfc4301`, `rfc4303`, `rfc3948` | IPsec architecture, ESP, ESP-in-UDP | data plane |
| `rfc4106`, `rfc3602`, `rfc4543`, `rfc4868` | AES-GCM in ESP, AES-CBC, AES-GMAC, HMAC-SHA-2 | transforms |
| `rfc5282` | AEAD in IKEv2 | SK payload with AES-GCM |
| `rfc5903`, `rfc8031`, `rfc7748`, `rfc3526`, `rfc6989` | ECP groups, Curve25519 in IKEv2, X25519, MODP groups, DH checks | key exchange |
| `rfc7383`, `rfc7427`, `rfc4478` | IKE fragmentation, signature authentication, re-authentication lifetime | IKE features |
| `rfc7815` | minimal IKEv2 initiator | `cmd/ikepeer` |
| `rfc8221`, `rfc8247` | ESP and IKEv2 algorithm requirements | algorithm choice (TS 33.210 §5.3 points to RFC 8221) |
| `rfc5280`, `rfc6960` | X.509/CRL, OCSP | revocation |
| `rfc6040` | ECN in tunnels | outer header construction |
| `rfc4739`, `rfc4187`, `rfc4806` | multiple auth, EAP-AKA, OCSP in IKEv2 | stretch goals |

## Sources (for reading and building; never copied into project code)

| Item | Version | From | Verified by |
|---|---|---|---|
| DPDK | 24.11.4 (same as the Fedora 44 `dpdk` package) | fast.dpdk.org/rel | SHA-512 identical to Fedora dist-git `rpms/dpdk` (f44) `sources` |
| strongSwan | 6.0.7 (same as the installed package) | download.strongswan.org/old/6.x | PGP signature good, key `948F 158A 4E76 A27B F3D0 7532 DF42 C170 B34D BA77` (Andreas Steffen); key file byte-identical to the copy Fedora's package build verifies against |
| free5gc `ike` | v1.2.1 | Go module proxy | Go checksum database (sum.golang.org) |

Where to look:

| Topic | Path |
|---|---|
| DPDK IPsec example gateway | `src/dpdk-stable-24.11.4/examples/ipsec-secgw/` |
| DPDK forwarding examples | `src/dpdk-stable-24.11.4/examples/l2fwd/`, `l3fwd/` |
| DPDK guides (offline, reStructuredText) | `src/dpdk-stable-24.11.4/doc/guides/` (prog_guide, howto/virtio_user_as_exception_path.rst, nics/af_packet.rst, cryptodevs/aesni_mb.rst) |
| DPDK API headers | `src/dpdk-stable-24.11.4/lib/` (hash, lpm, rcu, cryptodev, ipsec, …) |
| strongSwan IKEv2 tasks | `src/strongswan-6.0.7/src/libcharon/sa/ikev2/tasks/` |
| strongSwan key derivation | `src/strongswan-6.0.7/src/libcharon/sa/ikev2/keymat_v2.c` |
| strongSwan certificate AUTH | `src/strongswan-6.0.7/src/libcharon/sa/ikev2/authenticators/pubkey_authenticator.c` |
| strongSwan XFRM programming | `src/strongswan-6.0.7/src/libcharon/plugins/kernel_netlink/kernel_netlink_ipsec.c` |
| free5gc Go IKEv2 messages | `src/free5gc-ike/message/` |

## Go modules

The cache at `go/modcache` is a normal Go module cache (`GOMODCACHE` layout), with `cache/download` usable as a file-based module proxy. Contents:

| Module | Version | Role |
|---|---|---|
| `golang.org/x/sys` | v0.50.0 | runtime dependency (`unix`: sockets, netlink, `UDP_ENCAP`, `prctl`, `Adjtimex`) |
| `golang.org/x/crypto` | v0.59.0 | runtime dependency (`ocsp` only) |
| `github.com/vishvananda/netlink` | v1.3.1 (+ `netns` v0.0.5) | **tests only**: XFRM read-back oracle (ARCH §8.6) |
| `github.com/free5gc/ike` | v1.2.1 | reading material only, never imported |
| tool modules | see below | sources of the dev tools, so they rebuild offline |

**Online (normal):** nothing to do. In Phase A0 run `go mod init`, then `go get golang.org/x/sys@v0.50.0 golang.org/x/crypto@v0.59.0` as soon as code imports them. Run `go mod vendor` when you want the conventional `vendor/` directory committed with the project.

**Offline:** `source third_party/go-offline.env` first. Then `go get` / `go build` / `go mod vendor` resolve from this cache. This was tested with networking blocked and an empty module cache: a fresh module added `x/sys`, `x/crypto/ocsp` and `netlink`, built, ran, and produced `vendor/`.

## Go dev tools (`go/bin`)

| Tool | Version | Note |
|---|---|---|
| `gopls` | v0.23.0 | v0.24.0 needs Go 1.27; the installed toolchain is Go 1.26.10 |
| `staticcheck` | honnef.co/go/tools v0.8.2 | |
| `dlv` | delve v1.27.2 | |
| `govulncheck` | golang.org/x/vuln v1.10.0 | still needs network for the vulnerability database |
| `stringer` | golang.org/x/tools v0.53.0 | |

Use them with `export PATH=$PWD/third_party/go/bin:$PATH` (from the project root), or by sourcing `go-offline.env`. To point VS Code's Go extension at this `gopls`, set `"go.alternateTools": {"gopls": "<project>/third_party/go/bin/gopls"}`.

## Not vendored here (and why)

| Item | Why not | How to get it |
|---|---|---|
| System packages (DPDK runtime, cmocka, iperf3, tcpreplay, hping3, conntrack-tools, valgrind, cppcheck) | need root to install; RPMs belong to the OS | `sudo dnf install …` (PLAN §2). For an offline machine: `dnf download --resolve <pkgs>` into a folder, then install from it |
| Go toolchain | system-wide (`golang` 1.26.10 package) | `dnf` |
| intel-ipsec-mb | only needed to build DPDK from source; Fedora ships `intel-ipsec-mb-devel` | `dnf` |
| Container images (reference strongSwan SeGW, libreswan HeNB) | built when Milestone A1/A9 needs them | `podman pull`, then `podman save -o …` to keep a copy |
| srsRAN 4G, Open5GS | Milestone F only; srsRAN is already built in `~/work/altera_sdr` | fetch when F starts |
| Go vulnerability database | changes daily | `govulncheck` fetches it online |

## Keeping it in git

When the repository is initialised (PLAN A0):
- **Commit:** this README, `MANIFEST.sha256`, `go-offline.env`, `specs/rfc/` (the IETF Trust license allows redistributing RFCs as whole documents).
- **Do not commit:**
  - `src/`, `go/`: large, and reproducible from the versions above
  - `specs/3gpp/` and the root-level ETSI PDFs: ETSI copyright; keep them out of any public repository

  Suggested `.gitignore` lines: `third_party/src/`, `third_party/go/`, `third_party/specs/3gpp/`.

## Refreshing

Re-run the same steps with new versions, verify the same way (Fedora dist-git checksums, PGP signatures, Go checksum database), then regenerate `MANIFEST.sha256`:

```bash
cd third_party && { find specs keys go/bin -type f -print0; find src -maxdepth 1 -type f -print0; } \
  | sort -z | xargs -0 sha256sum > MANIFEST.sha256
```
