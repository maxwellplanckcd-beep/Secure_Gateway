# Understanding IKEv2

This explains how two machines that share no secret set up an encrypted tunnel, using the lab
capture `testdata/ref/nat-rsa.pcapng`. Every value below comes from that capture or from its log,
so you can look each one up:

```bash
lab/show.sh nat-rsa list     # all packets, one line each
lab/show.sh nat-rsa 1        # one packet in full
lab/show.sh nat-rsa gui      # Wireshark, already decrypted
```

The keys shown here belong to a throw-away lab session. Real keys must never be written down.

**Contents:** [1 The job](#1-the-job) · [2 The whole conversation](#2-the-whole-conversation) ·
[3 The message format](#3-the-message-format)
([every message](#31-every-ike-message-declared), [in Go](#32-the-same-messages-in-go)) · [4 IKE_SA_INIT](#4-ike_sa_init-agree-on-keys) ·
[5 The keys](#5-from-one-secret-to-all-the-keys) · [6 IKE_AUTH](#6-ike_auth-prove-who-you-are) ·
[7 The tunnel](#7-the-tunnel-starts) · [8 Afterwards](#8-after-the-tunnel-is-up) ·
[9 Lost packets](#9-lost-packets-and-message-ids) · [10 Errors](#10-when-something-is-wrong) ·
[11 Attacks](#11-attacks-and-what-stops-them) · [12 Your code](#12-where-this-lives-in-your-code) ·
[13 Test yourself](#13-test-yourself) · [14 Word list](#14-word-list)

---

## 1. The job

The HeNB is in someone's home. The SeGW is at the operator. Between them is the internet, where
anyone may read, change, drop or invent packets.

ESP can protect the traffic, but only if both sides already have the same secret keys. **IKE's job is
to get them there.** It answers four questions:

| Question | Answered in |
|---|---|
| Which algorithms do we use? | IKE_SA_INIT |
| What are our secret keys? | IKE_SA_INIT |
| Are you really who you say you are? | IKE_AUTH |
| Which traffic goes into the tunnel, and with which addresses? | IKE_AUTH |

The side that starts is the **initiator**: here always the HeNB. The side that answers is the
**responder**: here always the SeGW, which is the program you are writing.

---

## 2. The whole conversation

IKE messages always come in pairs, a request and a response. A pair is called an **exchange**. Two
exchanges are enough to build a tunnel:

```
HeNB (initiator)                                             SeGW (responder)

  packet 1   IKE_SA_INIT request   ───────────────────────────►
             "I can do these algorithms. Here is my half of a
              secret, and a random number."

             ◄───────────────────────────   IKE_SA_INIT response   packet 2
             "I choose this one. Here are my half and my random number."

  ═══ both sides now have the same keys; everything below is encrypted ═══

  packets    IKE_AUTH request      ───────────────────────────►
  3 + 4      "I am henb-0001. Here are my certificate and a signature.
              Please give me an address and a tunnel."

             ◄───────────────────────────   IKE_AUTH response      packets 5 + 6
             "I am segw. Here are my certificate and a signature.
              Your address is 10.200.0.1. The tunnel is ready."

  packet 7   ESP: the first ping   ───────────────────────────►
```

In your capture this took about 14 milliseconds. Each IKE_AUTH message used two packets because it
was too big for one ([section 6.2](#62-why-there-are-two-packets)).

After this, two agreements exist. Each is called a **Security Association (SA)**:

| | IKE SA | Child SA |
|---|---|---|
| Protects | IKE's own messages | your real traffic, using ESP |
| Set up by | IKE_SA_INIT, then confirmed by IKE_AUTH | IKE_AUTH |
| Its number (SPI) | 8 bytes, one from each side | 4 bytes, one for each direction |
| In your capture | `e6c0c6a239396b7a` and `ec7df426b8346e39` | `cbe9b464` (to the SeGW) and `cbe8d635` (to the HeNB) |
| Used by | your Go code | the kernel, later your DPDK code |

A Child SA is really a pair of ESP SAs, one per direction.

---

## 3. The message format

This is the part you are building in phase A2. Every IKE message is a 28-byte header followed by a
chain of **payloads**. A payload is one piece of information: a certificate, a random number, and so on.

```
┌──────────────┬───────────┬───────────┬───────────┐
│ header, 28 B │ payload 1 │ payload 2 │ payload 3 │ ...
└──────────────┴───────────┴───────────┴───────────┘
```

**The header of packet 1:**

| Field | Bytes | Value | Meaning |
|---|---|---|---|
| Initiator SPI | 8 | `e6c0c6a239396b7a` | the HeNB's number for this IKE SA |
| Responder SPI | 8 | all zero | the SeGW hasn't chosen one yet |
| Next Payload | 1 | 33 | the first payload is an SA payload |
| Version | 1 | `0x20` | 2.0 |
| Exchange type | 1 | 34 | IKE_SA_INIT |
| Flags | 1 | `0x08` | sent by the initiator; `0x20` would mean "this is a response" |
| Message ID | 4 | 0 | see [section 9](#9-lost-packets-and-message-ids) |
| Length | 4 | 264 | the whole message |

**Every payload starts with the same 4 bytes:** the type of the *next* payload (1 byte), the critical
bit (1 byte), and this payload's own length (2 bytes, these 4 included). So the types form a chain:

```
header: next=33 ─► SA: next=34 ─► KE: next=40 ─► Nonce: next=41 ─► Notify … ─► next=0, end
```

The payloads you will meet:

| Type | Name | Says |
|---|---|---|
| 33 | SA | "these are the algorithms" |
| 34 | KE | "my half of the secret" |
| 40 | Nonce | "a random number, used once" |
| 35, 36 | IDi, IDr | "my name" (initiator, responder) |
| 37 | CERT | "my certificate" |
| 38 | CERTREQ | "I trust these certificate authorities" |
| 39 | AUTH | "my signature" |
| 44, 45 | TSi, TSr | "traffic between these addresses" |
| 47 | CP | "please give me an address" / "here it is" |
| 41 | Notify | an error, or a small piece of extra information |
| 42 | Delete | "this SA is finished" |
| 46, 53 | SK, SKF | an encrypted box with other payloads inside |

### 3.1 Every IKE message, declared

IKEv2 has only four exchanges, so there are only four kinds of request and four kinds of response.
This is exactly what each one contains.

**How to read it** (this is the RFC's own notation):

| Written | Means |
|---|---|
| `HDR` | the 28-byte header |
| `SK { … }` | the encrypted box, with these payloads inside |
| `[ X ]` | optional |
| `X+` | one or more |
| `N(X)` | a Notify payload of type X |
| `D(X)` | a Delete payload for protocol X |
| ending `i` or `r` | from the **i**nitiator or the **r**esponder: `KEi`, `KEr` |
| `SA…1`, `SA…2` | 1 = algorithms for the IKE SA, 2 = algorithms for the ESP tunnel |

#### IKE_SA_INIT: exchange type 34, not encrypted

```
request     HDR, SAi1, KEi, Ni, [N+]
response    HDR, SAr1, KEr, Nr, [CERTREQ], [N+]
```

The `[N+]` are extras such as the two NAT detection hashes. Instead of the normal response, the SeGW can
send one of these. It then remembers nothing about the request:

```
HDR, N(COOKIE)                 "I'm busy. Send it again with this cookie in front."
HDR, N(INVALID_KE_PAYLOAD)     "Wrong group. Send it again with this one."
HDR, N(NO_PROPOSAL_CHOSEN)     "I can't accept any of your algorithms."
```

#### IKE_AUTH: exchange type 35

```
request     HDR, SK { IDi, CERT+, [N(INITIAL_CONTACT)], [CERTREQ], [IDr], AUTH,
                      CP(CFG_REQUEST), SAi2, TSi, TSr, [N+] }
response    HDR, SK { IDr, CERT+, AUTH, CP(CFG_REPLY), SAr2, TSi, TSr, [N+] }
```

If something is wrong:

```
HDR, SK { N(AUTHENTICATION_FAILED) }         "I don't believe you are who you say."
HDR, SK { IDr, CERT+, AUTH, N(error) }       "I believe you, but I can't make the tunnel."
```

In the RFC, `CERT` and `CP` are optional. **Our SeGW requires both:** a HeNB must prove itself with a
certificate, and it must ask for an inner address.

A message that is too big is sent as fragments, each in its own packet with its own `HDR`:

```
HDR, SKF(1 of 2) { first part }
HDR, SKF(2 of 2) { second part }
```

#### CREATE_CHILD_SA: exchange type 36

One exchange with three uses. The contents show which one it is:

```
new keys for the tunnel     request     HDR, SK { N(REKEY_SA), SA, Ni, [KEi], TSi, TSr }
                            response    HDR, SK { SA, Nr, [KEr], TSi, TSr }

new keys for IKE itself     request     HDR, SK { SA, Ni, KEi }
                            response    HDR, SK { SA, Nr, KEr }

a second tunnel             request     HDR, SK { SA, Ni, [KEi], TSi, TSr }
                            response    HDR, SK { N(NO_ADDITIONAL_SAS) }     our SeGW allows only one
```

#### INFORMATIONAL: exchange type 37

```
are you still there?        request     HDR, SK { }
                            response    HDR, SK { }

close everything            request     HDR, SK { D(IKE) }
                            response    HDR, SK { }

close one tunnel            request     HDR, SK { D(ESP, my SPI) }
                            response    HDR, SK { D(ESP, my SPI) }
```

For a tunnel, each side names the SPI that it *receives* with, so the two SPIs are different.

#### The header of each message

The Initiator flag shows who started the **IKE SA**, not who sent this request. So the HeNB always sets it
and the SeGW never does:

| Message | Flags | Message ID |
|---|---|---|
| request from the HeNB | `0x08` | 0 for IKE_SA_INIT, 1 for IKE_AUTH, then 2, 3, … |
| our response to it | `0x20` | the same as in the request |
| request from the SeGW | `0x00` | our own count: 0, 1, 2, … |
| the HeNB's response to it | `0x28` | the same as in the request |

The Responder SPI is zero in the first request and in the three "instead" responses of IKE_SA_INIT.
Everywhere else, both SPIs are filled in.

### 3.2 The same messages in Go

The package `internal/ike/message` has one type for a whole message and one for each payload:

```go
type Message struct {
	Header   Header
	Payloads []Payload // in the order in which they are sent
}
```

| Payload | Go type | Step |
|---|---|---|
| SA | `SA`, with `Proposal`, `Transform`, `Attribute` inside | A2-5 |
| KE | `KE` | example |
| Nonce | `Nonce` | example |
| IDi, IDr | `ID`; `Initiator` says which one | A2-6 |
| CERT | `Cert` | A2-6 |
| CERTREQ | `CertReq` | A2-4 |
| AUTH | `Auth` | A2-6 |
| Notify | `Notify` | A2-4 |
| Delete | `Delete` | A2-8 |
| TSi, TSr | `TS`; `Initiator` says which one | A2-7 |
| CP | `CP` | A2-7 |
| SK | `Encrypted` | example |
| SKF | `EncryptedFragment` | A2-3 |

This is packet 1 of your capture, `HDR, SAi1, KEi, Ni, [N+]`, declared in Go:

```go
packet1 := &message.Message{
	Header: message.Header{
		SPIi:      spii, // e6c0c6a239396b7a; SPIr stays zero
		Version:   0x20,
		Exchange:  message.ExchangeIKESAInit,
		Flags:     message.FlagInitiator,
		MessageID: 0,
	},
	Payloads: []message.Payload{
		&message.SA{Proposals: []message.Proposal{{
			Number:   1,
			Protocol: message.ProtocolIKE,
			Transforms: []message.Transform{
				{Type: message.TransformENCR, ID: message.EncrAESGCM16, Attributes: []message.Attribute{
					{Type: message.AttrKeyLength, TV: true, Value: []byte{0, 128}},
				}},
				{Type: message.TransformPRF, ID: message.PRFHMACSHA2_256},
				{Type: message.TransformKE, ID: message.KEECP256},
			},
		}}},
		&message.KE{Group: message.KEECP256, Data: kei}, // 64 bytes: 604921139f0bd5c0…
		&message.Nonce{Data: ni},                        // 32 bytes: 56262b5e…
		&message.Notify{NotifyType: message.NotifyNATDetectionSourceIP, Data: natSrc},
		&message.Notify{NotifyType: message.NotifyNATDetectionDestinationIP, Data: natDst},
		&message.Notify{NotifyType: message.NotifyIKEv2FragmentationSupported},
		&message.Notify{NotifyType: message.NotifySignatureHashAlgorithms, Data: []byte{0, 2, 0, 3, 0, 4, 0, 5}},
		&message.Notify{NotifyType: message.NotifyRedirectSupported},
	},
}
```

`NextPayload` and `Length` are missing on purpose: `Encode` calculates them. When A2 is finished,
`packet1.Encode()` gives exactly the 264 bytes of packet 1, and `Decode` turns those bytes back into this
value.

---

## 4. IKE_SA_INIT: agree on keys

Nothing is encrypted yet, because there are no keys. An eavesdropper can read all of packets 1 and 2,
and that has to be fine.

### 4.1 Choosing algorithms (SA payload)

The HeNB sends a list of what it accepts, and the SeGW picks. In your capture there was one offer:

| Purpose | Offer | Used for |
|---|---|---|
| Encryption | AES-GCM, 128-bit key | encrypting IKE messages and detecting changes |
| PRF | HMAC-SHA256 | turning secrets into keys ([section 5](#5-from-one-secret-to-all-the-keys)) |
| Key exchange | group 19 (the curve P-256) | the next step |

The SeGW may only choose from the list. If nothing suits it, it answers `NO_PROPOSAL_CHOSEN`.

### 4.2 Making a shared secret in public (KE payload)

This is the clever part, called **Diffie-Hellman**. It lets two sides reach the same secret even though
someone hears everything they say. With tiny numbers:

1. Everyone knows two numbers: **p = 23** and **g = 5**.
2. The HeNB picks a secret, **a = 6**, and sends 5⁶ mod 23 = **8**.
3. The SeGW picks a secret, **b = 15**, and sends 5¹⁵ mod 23 = **19**.
4. The HeNB calculates 19⁶ mod 23 = **2**. The SeGW calculates 8¹⁵ mod 23 = **2**.

Both now have **2**, and 2 was never sent. It works because (5ᵃ)ᵇ and (5ᵇ)ᵃ are the same number.

The eavesdropper saw 23, 5, 8 and 19. To get further they must find which power of 5 gives 8. With
numbers this small you can try them all. With the sizes used in real life, no known method on today's
computers can do it.

Your capture does the same with points on a curve instead of powers (P-256):

| | Value | Who knows it |
|---|---|---|
| HeNB's half (`KEi`, packet 1) | `604921139f0bd5c0…`, 64 bytes | everyone |
| SeGW's half (`KEr`, packet 2) | `c0c999adbd88c3c7…`, 64 bytes | everyone |
| The shared secret | `96b845f07390316f…`, 32 bytes | only the HeNB and the SeGW |

You can only see the third value because the lab's strongSwan writes it to its log.

Both sides throw their secret numbers away afterwards. So if someone records the traffic today and
steals a private key next year, they still can't decrypt the recording. This is **forward secrecy**.

### 4.3 Random numbers (Nonce payload)

Each side sends 32 random bytes: `Ni = 56262b5e…` and `Nr = 5941d18f…`. They are not secret. They make
every session's keys different, and they make sure that a recorded old message can't be used again.

### 4.4 Is there a NAT in between? (two Notify payloads)

A home router changes the source address and port. Each side finds out by sending a hash of what it
*thinks* the addresses are, so the other can compare it with what really arrived:

```
SHA-1( both SPIs | IP address | port )
```

| In packet 1 | Hash sent by the HeNB | The SeGW's own calculation | Result |
|---|---|---|---|
| Source | `a384f7b2…` = 192.168.100.2, port 500 | `18a9023e…` = 198.51.100.2, port 127 | **different: the HeNB is behind a NAT** |
| Destination | `70045ffa…` = 198.51.100.1, port 500 | `70045ffa…` | the same: the SeGW isn't |

Because of this, both sides move to **UDP port 4500** from packet 3 on, and ESP travels inside UDP so
that the NAT can handle it. On port 4500, IKE messages start with four zero bytes (the *non-ESP
marker*), so the receiver can tell them from ESP packets.

### 4.5 What we have now

- The same secret on both sides, and an eavesdropper who can't find it.
- **No idea who is on the other side.** It might be an attacker. That is why IKE_AUTH exists.

---

## 5. From one secret to all the keys

One shared secret isn't used directly. It is stretched into separate keys for separate jobs, using the
PRF. Here the PRF is HMAC-SHA256: put in a key and some data, get out 32 bytes that look random.

**Step 1: mix the secret with both nonces.**

```
SKEYSEED = prf( Ni | Nr , shared secret )          = f9dc015e397e62f1…
```

**Step 2: stretch it to the length needed.** One PRF call gives only 32 bytes, so `prf+` calls it again
and again, each time including the previous result:

```
T1 = prf(SKEYSEED,      Ni | Nr | SPIi | SPIr | 0x01)
T2 = prf(SKEYSEED, T1 | Ni | Nr | SPIi | SPIr | 0x02)
T3 = …                                                      the keys are cut from T1 | T2 | T3 | …
```

**Step 3: cut it into pieces, in this order:**

| Key | Bytes | In your capture | Job |
|---|---|---|---|
| `SK_d` | 32 | `86ada500…` | the parent of the ESP keys |
| `SK_ai`, `SK_ar` | 0 | – | integrity; not needed, AES-GCM does it itself |
| `SK_ei` | 20 | `836151cb…` | encrypts messages from the **i**nitiator |
| `SK_er` | 20 | `e14c41d9…` | encrypts messages from the **r**esponder |
| `SK_pi`, `SK_pr` | 32 each | `b8846c3a…`, `d86b4fdb…` | used in the signatures |

`SK_ei` and `SK_er` have 20 bytes because AES-GCM wants a 16-byte key plus 4 more bytes, the *salt*.

Both sides calculate all of this alone. No key is ever sent.

---

## 6. IKE_AUTH: prove who you are

### 6.1 The encrypted box (SK payload)

From now on a message has one visible payload, the box. All the others are inside it:

```
visible:    header │ SK header │ IV (8) │ ████████ encrypted ████████ │ ICV (16)
inside:                                   IDi → CERT → CERT → … → Notify → padding
```

- **IV:** a number that must never repeat with the same key. It is not secret.
- **ICV:** a checksum that only someone with the key can make. If a single bit was changed, it is wrong,
  and the message is dropped without an answer. It also covers the visible header.

### 6.2 Why there are two packets

The request holds 2,108 bytes of payloads, mostly certificates. As one message that would be 2,165
bytes, but a normal network carries at most 1,500 per packet. So IKE cuts it into **fragments** (SKF
payloads). Each one is encrypted and checked on its own, and the receiver joins the contents:

| Packet | Fragment | Content |
|---|---|---|
| 3 | 1 of 2 | 1,187 bytes |
| 4 | 2 of 2 | 921 bytes |

Wireshark shows the joined message in packet 4, and the joined response in packet 6.

### 6.3 What is in the request (packet 4)

| Payload | Value | In plain words |
|---|---|---|
| IDi | `henb-0001.vendor.test` | "this is my name" |
| CERT | `henb-0001`, signed by `vendor-int` | "my certificate" |
| CERT | `vendor-int`, signed by `vendor-root` | "the certificate that signed mine" |
| CERTREQ | the hash of `operator-root` | "I trust this authority, so show me a certificate from it" |
| IDr | `segw.operator.test` | "this is who I want to talk to" |
| AUTH | 256-byte RSA signature | "proof that the certificate is mine" |
| CP | request, address empty | "please give me an inner address" |
| SA | ESP, AES-GCM, SPI `cbe8d635` | "the tunnel I want; send to me with this number" |
| TSi, TSr | any address ↔ 172.16.0.0/24 | "the traffic I want to send through it" |

### 6.4 Is it really henb-0001?

A certificate alone proves nothing. It is public, and anyone can copy it. So the SeGW asks three
questions, and all three must be answered yes:

1. **Is the certificate real?** Follow the signatures up: `henb-0001` ← `vendor-int` ← `vendor-root`. The
   SeGW has `vendor-root` in its trusted list. It also checks the dates, and later whether the
   certificate was revoked.
2. **Does it belong to this name?** The name inside the certificate must equal IDi.
3. **Does the sender have its private key?** Only the owner can make the signature in AUTH. The SeGW
   checks it with the public key from the certificate.

### 6.5 What exactly is signed

This is the heart of IKE's security. The HeNB signs:

```
packet 1, exactly as sent  |  the SeGW's nonce  |  prf(SK_pi, IDi)
        264 bytes                 32 bytes              32 bytes        = 328 bytes
```

The SeGW signs the mirror image: packet 2, the HeNB's nonce, and `prf(SK_pr, IDr)`. Each part stops one
kind of attack:

| Part | What it stops |
|---|---|
| Your own first message | someone changed it on the way, for example to force weaker algorithms |
| The **other side's** nonce | someone replays an old signature: this number is new every time |
| `prf(SK_pi, IDi)` | someone uses the signature with another name or with other keys |

**Why an attacker in the middle fails.** Suppose Mallory answers the HeNB while pretending to be the SeGW,
and talks to the real SeGW while pretending to be the HeNB. Mallory needs their own Diffie-Hellman value
on each side, so the packet 1 that the SeGW receives is not the one the HeNB signed. The signature
doesn't match. Mallory can't make a new one without the HeNB's private key.

For your code this means: **keep the exact bytes of packets 1 and 2.** Decoding and encoding again isn't
good enough, because a single different byte breaks the signature.

### 6.6 What is in the response (packet 6)

| Payload | Value | In plain words |
|---|---|---|
| IDr, CERT, AUTH | `segw.operator.test`, signed by `operator-root` | "this is me, and here is my proof" |
| CP | `10.200.0.1` | "your address inside the tunnel" |
| SA | ESP, AES-GCM, SPI `cbe9b464` | "agreed; send to me with this number" |
| TSi | 10.200.0.1 only | "you may send only from your own address" |
| TSr | 172.16.0.0/24 | "you may reach only this network" |

The HeNB asked for *any* source address and got just one. This is called **narrowing**. It stops a HeNB
from sending packets in another HeNB's name.

Note who chooses each SPI: **the side that receives with it.** That way it can find the right key at once.

---

## 7. The tunnel starts

The ESP keys come from `SK_d`, using the same stretching:

```
KEYMAT = prf+( SK_d , Ni | Nr )

first 20 bytes   16304f1736db95fe…   HeNB → SeGW   used with SPI cbe9b464   packets 7, 10
next 20 bytes    6d4241cb75fc1fc7…   SeGW → HeNB   used with SPI cbe8d635   packets 9, 12
```

`segwd` gives these keys, the SPIs and the traffic selectors to the kernel. From here on, the kernel
handles every data packet without asking your Go program:

```
outside:   198.51.100.2 → 198.51.100.1 │ UDP 4500 │ ESP, SPI cbe9b464 │ ██████████ │ ICV
inside:                                                                 10.200.0.1 → 172.16.0.2 │ ping
```

---

## 8. After the tunnel is up

The IKE SA stays open for small jobs. This traffic isn't in your captures yet; you'll build it in A7.
The exact contents of these messages are in [section 3.1](#31-every-ike-message-declared).

**INFORMATIONAL (type 37)**
- **Empty message:** "are you still there?" An empty response means yes. This is Dead Peer Detection
  (DPD). If several tries get no answer, the SeGW removes the tunnel.
- **Delete payload:** "this SA is finished."

**CREATE_CHILD_SA (type 36)** replaces keys while the tunnel keeps working. This is **rekeying**. A key
shouldn't encrypt too much data, and ESP's packet counter must never start again with the same key.
1. Both sides agree on a new SA next to the old one.
2. Traffic moves to the new one.
3. The old one is deleted.

The IKE SA itself is rekeyed the same way.

---

## 9. Lost packets and Message IDs

UDP doesn't promise delivery, so IKE has its own simple rules:

- **The side that sends a request is responsible for it.** If there is no response, it sends the same
  request again.
- **The side that answers never resends by itself.** It keeps its last response. If the same request
  arrives again, it sends the *same bytes* again and does no work twice.
- **The Message ID** connects a response to its request, and shows which requests are repeats.

| | Message ID |
|---|---|
| IKE_SA_INIT | 0 |
| IKE_AUTH | 1 |
| next request from the HeNB | 2, 3, 4, … |
| first request from the SeGW | 0: each side counts its own requests |

---

## 10. When something is wrong

| Problem | What the SeGW does |
|---|---|
| No acceptable algorithms | `NO_PROPOSAL_CHOSEN` (14) |
| KE uses another group than the one we chose | `INVALID_KE_PAYLOAD` (17) with the right group; the HeNB tries again |
| Unknown payload with the critical bit set | `UNSUPPORTED_CRITICAL_PAYLOAD` (1) |
| Bad certificate, name or signature | `AUTHENTICATION_FAILED` (24), without saying which |
| No common traffic selectors | `TS_UNACCEPTABLE` (38) |
| No free inner address | `INTERNAL_ADDRESS_FAILURE` (36) |
| Wrong ICV | nothing: drop it silently, anyone could have sent it |

Error numbers are below 16384. From 16384 up, a Notify is only information, such as
`NAT_DETECTION_SOURCE_IP` (16388). A receiver ignores information it doesn't know.

---

## 11. Attacks and what stops them

| Attack | What stops it |
|---|---|
| Listening | Diffie-Hellman, then encryption |
| Pretending to be the SeGW or a HeNB | certificate + signature |
| Standing in the middle | the signature covers the sender's first message |
| Forcing weaker algorithms | the same: the offer is part of the signed message |
| Replaying old messages | fresh nonces, Message IDs, ESP's packet counter |
| Changing one bit | the ICV |
| Flooding with fake first messages | cookies, see below |
| Recording now, stealing the key later | forward secrecy |

**Cookies:** every IKE_SA_INIT makes the SeGW do expensive calculations. An attacker could send thousands
with false source addresses. So when the SeGW is busy, it first answers with only a small value, the
cookie, and remembers nothing. A real HeNB repeats its request with the cookie in it. An attacker using
a false address never receives the cookie.

---

## 12. Where this lives in your code

| Phase | You build | Section |
|---|---|---|
| **A2** (now) | reading and writing messages: `internal/ike/message` | [3](#3-the-message-format) |
| A3 | the UDP server, Diffie-Hellman, keys, NAT detection | [4](#4-ike_sa_init-agree-on-keys), [5](#5-from-one-secret-to-all-the-keys), [9](#9-lost-packets-and-message-ids) |
| A4 | the encrypted box, certificates, signatures | [6.1–6.5](#6-ike_auth-prove-who-you-are) |
| A5 | addresses, traffic selectors, ESP keys | [6.6](#66-what-is-in-the-response-packet-6), [7](#7-the-tunnel-starts) |
| A6 | giving the keys to the kernel | [7](#7-the-tunnel-starts) |
| A7 | DPD, Delete, rekeying | [8](#8-after-the-tunnel-is-up) |
| A8 | revoked certificates, who is allowed | [6.4](#64-is-it-really-henb-0001) |
| A9 | cookies, fragments, attack tests | [6.2](#62-why-there-are-two-packets), [11](#11-attacks-and-what-stops-them) |

The values in this document are your test data. In A3, for example, your key code gets the nonces, the
SPIs and the shared secret as input, and must produce exactly `f9dc015e…` for SKEYSEED.

---

## 13. Test yourself

Try to answer before you open each one.

<details><summary>1. An eavesdropper has packets 1 and 2 complete. Why can't they calculate SK_ei?</summary>

They have both nonces, both SPIs and both KE values, but not the shared secret. To get it they would need
one side's secret Diffie-Hellman number, which was never sent.
</details>

<details><summary>2. I copy henb-0001's certificate from the capture. Can I now connect as henb-0001?</summary>

No. The certificate is only the public half. You also need a signature over this session's data, and
only the private key can make that.
</details>

<details><summary>3. Why does the HeNB sign the SeGW's nonce and not its own?</summary>

So that the SeGW knows the signature is fresh. The SeGW has just invented that number, so nobody can have
recorded a signature containing it earlier.
</details>

<details><summary>4. After IKE_SA_INIT the messages are encrypted. Why isn't that enough?</summary>

You know that nobody else can read them, but not who has the other key. It might be an attacker who did
the Diffie-Hellman exchange with you.
</details>

<details><summary>5. Which SPI is in an ESP packet from the SeGW to the HeNB, and who chose it?</summary>

`cbe8d635`. The HeNB chose it, because the HeNB receives with it.
</details>

<details><summary>6. The SeGW's IKE_AUTH response gets lost. What happens?</summary>

The HeNB gets no answer, so it sends the same request again. The SeGW sees Message ID 1 for the second
time and sends its stored response again. It doesn't give out a second address.
</details>

<details><summary>7. The HeNB asked for TSi = any address. Why does the SeGW answer with only 10.200.0.1?</summary>

So that this HeNB can only send from its own inner address and can't pretend to be another HeNB.
</details>

---

## 14. Word list

| Word | Meaning |
|---|---|
| **AEAD** | encryption that also detects changes, for example AES-GCM |
| **AUTH** | the payload with the signature |
| **Child SA** | the pair of ESP SAs that carries your traffic |
| **CP** | Configuration Payload: how the HeNB gets its inner address |
| **DPD** | Dead Peer Detection: "are you still there?" |
| **ESP** | the protocol that encrypts the traffic |
| **Exchange** | one request and its response |
| **ICV** | Integrity Check Value: shows whether something was changed |
| **IV** | a number used once per encrypted message |
| **KE** | Key Exchange: one side's Diffie-Hellman value |
| **NAT-T** | NAT traversal: IKE and ESP inside UDP port 4500 |
| **Nonce** | a random number used once |
| **PRF, prf+** | makes random-looking bytes from a key; `prf+` makes as many as you need |
| **SA** | Security Association: algorithms + keys that both sides agreed on |
| **SK, SKF** | the encrypted box; SKF is one fragment of it |
| **SPI** | the number of an SA |
| **TS** | Traffic Selector: which addresses and ports may use the tunnel |

---

## 15. Going deeper

The rules are in [RFC 7296](../third_party/specs/rfc/rfc7296.txt). Read a section when you reach the
phase that needs it, not all at once:

| Topic | RFC 7296 | When |
|---|---|---|
| The first two exchanges | [§1.2](../third_party/specs/rfc/rfc7296.txt#L496) | now |
| Payload layouts | [§3](../third_party/specs/rfc/rfc7296.txt#L3999) | A2 |
| Retransmission, Message IDs | [§2.1–2.2](../third_party/specs/rfc/rfc7296.txt#L1326) | A3 |
| Algorithm negotiation | [§2.7](../third_party/specs/rfc/rfc7296.txt#L1943) | A3 |
| Keys | [§2.13–2.14](../third_party/specs/rfc/rfc7296.txt#L2643) | A3 |
| NAT traversal | [§2.23](../third_party/specs/rfc/rfc7296.txt#L3460) | A3 |
| What is signed | [§2.15](../third_party/specs/rfc/rfc7296.txt#L2765) | A4 |
| Traffic selectors | [§2.9](../third_party/specs/rfc/rfc7296.txt#L2334) | A5 |
| ESP keys | [§2.17](../third_party/specs/rfc/rfc7296.txt#L3002) | A5 |
| Rekeying | [§2.8](../third_party/specs/rfc/rfc7296.txt#L1995) | A7 |
| Cookies | [§2.6](../third_party/specs/rfc/rfc7296.txt#L1743) | A9 |

Fragments are in [RFC 7383](../third_party/specs/rfc/rfc7383.txt), and the signature format in RFC 7427.
How `segwd` applies all of this is in [ARCHITECTURE.md](../ARCHITECTURE.md), sections 6.5 to 6.8.
