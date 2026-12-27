# HeNB Security Gateway: installation and operation

The SeGW ends the IPsec tunnels of your HeNBs (3GPP TS 33.320) and passes their traffic to the
core network. `segwd` does IKEv2 and certificates; the Linux kernel encrypts.

```
HeNBs ══ internet ══► OUTER_IF [ SeGW ] ──► inner network ──► MME, S-GW, ...
```

> **Before you use this with real subscribers:** nobody but its author has reviewed this software,
> and it has not been tested with a real HeNB, MME or S-GW. Start with a test network.

## 1. What you need

- **A dedicated machine** (or VM) with systemd and a kernel of the 6.x or 7.x series. Tested on Fedora 45, Debian 13 and Ubuntu 24.04.
- **The program `nft`:** `sudo apt install nftables` or `sudo dnf install nftables`, if it isn't there.
- **Two network interfaces:** one to the internet with a fixed IPv4 address, one to the core. They must be set up, including the routes to the core, before the installation.
- **The right time** through NTP. With a wrong clock, valid certificates are refused.
- **UDP ports 500 and 4500 and IP protocol 50 (ESP)** open in any firewall in front of the SeGW.
- **In the core:** a route for the HeNBs' inner addresses (`POOL`) to the inner address of the SeGW. Without it, answers never come back.
- **No other firewall or IPsec software on it**, such as firewalld, strongSwan or libreswan.

For a test network, one interface or a machine with other tasks is possible too: see section 7.

## 2. Make the certificates

Do this on your own computer, not on the SeGW. You need `openssl`.

```bash
./segw-pki init                              # once: your two CAs, protected by a password
./segw-pki segw 198.51.100.1                 # for the SeGW: its fixed IP address
./segw-pki henb 0001.henb.example.net        # for each HeNB
```

- **The SeGW** is known by what the HeNBs connect to: its fixed IP address, or a domain name if they look one up in DNS (`segw-pki segw segw.example.net`).
- **A HeNB** always has a name (TS 33.320 requires it), but only inside its certificate. It doesn't have to exist in DNS, so you can make one up.

HeNBs that support only RSA work with this; add `ecdsa` for a shorter ECDSA key.
**Back up the folder `pki/ca` and keep it offline:** whoever has it and the password can create HeNBs
that your SeGW trusts.

If the HeNBs come with certificates of their vendor, skip the `henb` step and put the vendor's CA
certificates in `HENB_CAS`.

## 3. Install the SeGW

Copy the unpacked package and the three files from `pki/segw/` to the SeGW, into the same folder. Then:

```bash
cp segw.conf.example segw.conf
nano segw.conf                               # names, interface, addresses
sudo ./install.sh segw.conf
```

The installer checks your settings before it changes anything, then starts the SeGW and shows a list
of checks. All of them should say `ok`. You can repeat them at any time:

```bash
sudo /usr/local/libexec/segw-net check
```

## 4. Connect a HeNB

`pki/henb/<name>/UPLOAD.txt` says which files to upload and what to set. The important settings:

| On the HeNB | Value |
|---|---|
| SeGW address | `OUTER_IP` |
| SeGW identity | `SEGW_NAME`: the same address (type IPv4), or the domain name (type FQDN) |
| Its own identity (type FQDN) | exactly the name in its certificate |
| Trusted CA | `segw-ca.crt` |
| Remote networks (traffic selectors) | your `CORE_NETS`, or 0.0.0.0/0; the SeGW allows only `CORE_NETS` (and `POOL` for X2) |
| Inner address | requested from the SeGW |
| Rekey times | IKE SA below 8 h, Child SA below 2 h |

**The MME and the S-GW need no certificates.** Enter the MME's address in the HeNB. The HeNB learns the S-GW's
address from the MME, so both must be in `CORE_NETS`.

Then see whether it is connected:

```bash
sudo segwctl sessions
```

**Packet size:** behind a NAT, 1,438 bytes fit into the tunnel. GTP-U takes 36 of them, so the phones'
packets should be at most 1,402 bytes. Set the MTU in the core accordingly.

**Handovers over X2.** Normally a HeNB reaches only the core, and handovers go through the MME (S1). To let
HeNBs talk to each other directly, name them in `X2_HENBS`, for example `X2_HENBS="*.henb.example.net"`, and run
`sudo ./install.sh segw.conf`; every HeNB reconnects.

- **Both sides must be listed.** They reach each other through their tunnels and the SeGW, and need no further certificates (TS 33.320 §4.3.4).
- **Only X2 passes:** X2AP (SCTP port 36422) and GTP-U (UDP port 2152). A ping from one HeNB to another is blocked.
- **On the HeNB,** the remote networks must include `POOL`; 0.0.0.0/0 does.
- **The X2 address of a HeNB is its inner address.** If you enter the neighbours by hand, give the HeNBs fixed inner addresses (section 5). Otherwise they ask for it through the MME, which must pass on the S1AP messages *eNB* and *MME Configuration Transfer*.
- `sudo segwctl session <name>` shows `"x2": true`.

## 5. Operate it

| Task | Command |
|---|---|
| Who is connected? | `sudo segwctl sessions` |
| Which HeNB has this inner address? | `sudo segwctl who 10.200.0.1` |
| Block a HeNB for good (stolen, broken) | `sudo segwctl deny 0001.henb.example.net`; give its replacement a new name |
| Show the blocked HeNBs | `sudo segwctl deny` |
| Allow it again | `sudo segwctl allow 0001.henb.example.net` |
| Disconnect it once | `sudo segwctl kick 0001.henb.example.net` |
| Is all well? | `sudo segwctl health`, `sudo segwctl metrics` |
| Log | `journalctl -u segwd -f` |
| Restart (every HeNB reconnects) | `sudo systemctl restart segwd` |
| Change names, addresses or networks | edit `segw.conf`, `sudo ./install.sh segw.conf` |
| Change anything else | edit `/etc/segw/segwd.json`, `sudo systemctl restart segwd` |
| Upgrade | unpack the new package, `sudo ./install.sh` |
| Remove | `sudo ./uninstall.sh` |

- **`install.sh segw.conf` writes `/etc/segw/segwd.json` anew.** The old file stays next to it with a date in its name; copy your own changes back.
- **After changing `POOL`, restart the machine.** Until then, the route for the old addresses stays, and with `ANSWER_ARP` the SeGW still answers for them.
- **A fixed inner address for a HeNB:** `"static": { "0001.henb.example.net": "10.200.0.10" }` under `pool` in `segwd.json`.
- **The SeGW's certificate runs out after 825 days.** The metric `segw_cert_expiry_seconds` counts down. To renew it, move the old files out of `pki/segw`, run `segw-pki segw` again, and copy the new `segw.crt` and `segw.key` over those in `/etc/segw`. Then `sudo chown root:segw /etc/segw/segw.*`, `sudo chmod 640 /etc/segw/segw.*`, and restart segwd.
- **Revocation lists (CRL, OCSP) are off**, because your own CA publishes none; `segwctl deny` does the job. For vendor certificates that name a CRL or OCSP server, set `revocation.mode` to `both`.
- **After a change to the network settings of the machine:** `sudo systemctl reload segw-net`. It puts the route for the HeNBs and the packet filter back; the HeNBs stay connected.

## 6. When something is wrong

Start with `sudo /usr/local/libexec/segw-net check` and `journalctl -u segwd -n 50`.

**A HeNB can't connect.** It only sees `AUTHENTICATION_FAILED`, by design. The log has the reason in the field `result`:

| `result` | Meaning |
|---|---|
| `unknown_ca` | its certificate isn't signed by one of `HENB_CAS`; or an intermediate CA is missing: add that one to `HENB_CAS` |
| `not_allowed` | its name doesn't match `HENB_NAMES` |
| `id_mismatch` | the identity set on the HeNB isn't the name in its certificate |
| `expired` | the certificate is not valid now: check the clocks |
| `denied` | it is on the deny list |
| `bad_signature` | wrong key; or an old HeNB that signs with SHA-1 (`policy.allow_rsa_sha1_auth`, only if you must) |
| `psk_rejected` | it uses a pre-shared key; TS 33.320 requires certificates |
| `no_proposal`, or the message `no acceptable IKE proposal` | no common algorithms: compare the HeNB's with `proposals` in `segwd.json` |
| `no_cp`, `ts_unacceptable` | it must request an inner address, and its remote networks must include `CORE_NETS` |

**The log says "the HeNB doesn't accept the SeGW".** The HeNB is fine, but it refuses the SeGW's certificate and starts over again and again. The same line shows:

- `it_expects`: the identity it wants from the SeGW. It must be `SEGW_NAME`, with the right type (address or name).
- `it_trusts`: the CAs it has loaded, as SHA-1 hashes of their public keys. Your `segw-ca.crt` has to be among them; its hash is `openssl x509 -in segw-ca.crt -noout -pubkey | openssl pkey -pubin -outform DER | sha1sum`.
- If both are right, its clock is probably wrong: the certificates are valid only from the day you made them.

**The log shows nothing at all.** The packets don't arrive: check the firewall in front, ports 500 and 4500, and
`sudo tcpdump -ni <OUTER_IF> udp port 500 or udp port 4500`. If the first messages arrive but not the later ones,
something on the way drops large packets.

**It is connected, but the MME doesn't answer.** Usually the core has no route for `POOL` to the SeGW. Compare
`sudo tcpdump -ni any net <POOL>` with what the MME sees. `/proc/net/xfrm_stat` counts what the kernel dropped, and why.

## 7. A machine that isn't only a SeGW

TS 33.320 wants the SeGW at the edge of the core network. For a test network, these settings in `segw.conf` allow less:

| Setting | When | What changes |
|---|---|---|
| `ONE_INTERFACE="yes"` | MME and S-GW are reached through `OUTER_IF` too | decrypted traffic leaves on the interface where the encrypted traffic came in |
| `OTHER_SERVICES="yes"` | other programs on the machine use the network: web servers, Docker, OpenVPN, ... | the packet filter looks only at the HeNBs' addresses (`POOL`), so `SSH_OUTSIDE` has no effect; others may still reach the core through this machine |
| `ANSWER_ARP="yes"` | you can't add the route for `POOL` to the MME or S-GW, and they look for the HeNBs in their own network (`tcpdump` shows `who-has 10.200.0.1` from them) | the SeGW answers for all addresses of `POOL` (proxy ARP) and passes the packets on |

- **Without `ANSWER_ARP`, the MME and the S-GW need the route for `POOL`**, also if they are in the same network: `ip route add 10.200.0.0/24 via <OUTER_IP>`.
- **If the machine uses iptables,** `segw-net` puts two rules for each entry of `CORE_NETS`, and one for X2, at the top of the chain `FORWARD` (comment `segw`). They let only the tunnels' traffic pass. `segw-net-watch.timer` checks every minute that they are still the first ones, because other programs put theirs on top when they start.
- **A filter made with `nft` that drops forwarded packets** isn't changed: allow `POOL` there yourself.
- **Another IPsec program can't run beside it.** `segwd` needs UDP ports 500 and 4500 and removes all other IPsec tunnels of the machine when it starts. Stop the other program and keep it from starting with the machine, for example `sudo systemctl disable --now strongswan`.

## 8. Limits

- IPv4 only. One tunnel per HeNB. Certificates only, no EAP-AKA.
- One SeGW: no second one takes over, and a restart disconnects every HeNB. They reconnect by themselves.
- The private key of the SeGW is a file that only root and segwd can read.
