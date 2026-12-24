package sa

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/netip"
	"time"

	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/crypto"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/message"
)

const nonceLen = 32

// payloads gives typed access to a payload list. Where a payload may appear once, the first
// one counts.
type payloads []message.Payload

func first[T message.Payload](ps payloads) (T, bool) {
	for _, p := range ps {
		if q, ok := p.(T); ok {
			return q, true
		}
	}
	var none T
	return none, false
}

func (ps payloads) notify(t message.NotifyType) *message.Notify {
	for _, p := range ps {
		if n, ok := p.(*message.Notify); ok && n.NotifyType == t {
			return n
		}
	}
	return nil
}

func (ps payloads) ts(initiator bool) []message.TrafficSelector {
	for _, p := range ps {
		if t, ok := p.(*message.TS); ok && t.Initiator == initiator {
			return t.Selectors
		}
	}
	return nil
}

// newNonce returns a fresh nonce. crypto/rand.Read never fails.
func newNonce() []byte {
	b := make([]byte, nonceLen)
	rand.Read(b)
	return b
}

func validNonce(n *message.Nonce) bool { return len(n.Data) >= 16 && len(n.Data) <= 256 }

// handleInit answers IKE_SA_INIT. It returns false if no SA was made. A refusal leaves no
// state behind, because anyone can send this message (RFC 7296 §2.6).
func (s *Session) handleInit(p Packet) bool {
	result := func(r string) bool {
		s.cfg.Metrics.Init.Inc(r)
		return r == "ok"
	}
	m, err := message.Decode(p.Data)
	if err != nil {
		var critical *message.UnsupportedCriticalPayloadError
		if h, herr := message.ParseHeader(p.Data); herr == nil && errors.As(err, &critical) {
			s.refuse(h, p, errorNotify(err))
		}
		return result("dropped")
	}
	ps := payloads(m.Payloads)
	offer, okSA := first[*message.SA](ps)
	ke, okKE := first[*message.KE](ps)
	ni, okNi := first[*message.Nonce](ps)
	if !okSA || !okKE || !okNi || !validNonce(ni) {
		s.refuse(m.Header, p, notify(message.NotifyInvalidSyntax, nil))
		return result("dropped")
	}

	suite, chosen, ok := crypto.SelectIKE(offer.Proposals, s.cfg.IKE, ke.Group)
	if !ok {
		s.log.Info("no acceptable IKE proposal")
		s.refuse(m.Header, p, notify(message.NotifyNoProposalChosen, nil))
		return result("no_proposal")
	}
	if suite.KE != ke.Group {
		s.refuse(m.Header, p, notify(message.NotifyInvalidKEPayload, binary.BigEndian.AppendUint16(nil, suite.KE)))
		return result("invalid_ke")
	}
	kex, err := crypto.NewKeyExchange(suite.KE)
	if err != nil {
		s.log.Error("key exchange", "err", err)
		return result("dropped")
	}
	shared, err := kex.Shared(ke.Data)
	if err != nil {
		s.refuse(m.Header, p, notify(message.NotifyInvalidSyntax, nil))
		return result("dropped")
	}

	spii := m.Header.SPIi
	spir, err := s.tr.NewSPI(s)
	if err != nil {
		s.log.Error("no SPI", "err", err)
		return result("dropped")
	}
	s.log = s.log.With("ike_spi_i", hex8(spii), "ike_spi_r", hex8(spir))
	s.initReq, s.ni, s.nr = bytes.Clone(p.Data), ni.Data, newNonce()
	i, err := newIKESA(suite, crypto.SKEYSEED(suite.PRF, s.ni, s.nr, shared), s.ni, s.nr, spii, spir, time.Now().Add(s.cfg.IKEHard))
	if err != nil {
		s.log.Error("IKE keys", "err", err)
		return result("dropped")
	}
	i.expect = 1 // message ID 0 was IKE_SA_INIT
	s.ikes = []*ikeSA{i}
	s.cfg.KeyLog.IKE(suite, i.keys, spii, spir)

	local := netip.AddrPortFrom(s.cfg.Local, s.cfg.IKEPort)
	if p.NATT {
		local = netip.AddrPortFrom(s.cfg.Local, s.cfg.NATTPort)
	}
	s.nat = natted(ps, m.Header, message.NotifyNATDetectionSourceIP, p.From) ||
		natted(ps, m.Header, message.NotifyNATDetectionDestinationIP, local)
	s.fragmentation = ps.notify(message.NotifyIKEv2FragmentationSupported) != nil
	if n := ps.notify(message.NotifySignatureHashAlgorithms); n != nil {
		want := crypto.SigHashSHA256
		if k, ok := s.cfg.Key.Public().(*ecdsa.PublicKey); ok && k.Curve == elliptic.P384() {
			want = crypto.SigHashSHA384
		}
		for b := n.Data; len(b) >= 2; b = b[2:] {
			s.digitalSignature = s.digitalSignature || binary.BigEndian.Uint16(b) == want
		}
	}

	resp := &message.Message{
		Header: i.header(message.ExchangeIKESAInit, 0, true),
		Payloads: []message.Payload{
			&message.SA{Proposals: []message.Proposal{{Number: chosen.Number, Protocol: message.ProtocolIKE, Transforms: suite.Transforms()}}},
			&message.KE{Group: suite.KE, Data: kex.Public()},
			&message.Nonce{Data: s.nr},
			notify(message.NotifyNATDetectionSourceIP, crypto.NATDetection(spii, spir, local)),
			notify(message.NotifyNATDetectionDestinationIP, crypto.NATDetection(spii, spir, p.From)),
			&message.CertReq{Encoding: message.CertX509Signature, Data: s.cfg.PeerCAs},
			notify(message.NotifySignatureHashAlgorithms, crypto.SignatureHashes()),
		},
	}
	if s.fragmentation {
		resp.Payloads = append(resp.Payloads, notify(message.NotifyIKEv2FragmentationSupported, nil))
	}
	if s.initResp, err = resp.Encode(); err != nil {
		s.log.Error("cannot build the IKE_SA_INIT response", "err", err)
		return result("dropped")
	}
	s.halfOpenBy = time.Now().Add(s.cfg.HalfOpenTimeout)
	s.tr.Send(s.initResp, p.From, p.NATT)
	return result("ok")
}

// refuse answers IKE_SA_INIT with a single notification. The responder SPI is zero, because
// there is no SA. The server must forget the session before the answer leaves: the HeNB may
// try again at once with the same SPI, and that is a new request, not a retransmission.
func (s *Session) refuse(h message.Header, p Packet, n *message.Notify) {
	s.tr.Remove(s)
	b, err := (&message.Message{
		Header: message.Header{SPIi: h.SPIi, Version: 0x20, Exchange: message.ExchangeIKESAInit,
			Flags: message.FlagResponse, MessageID: 0},
		Payloads: []message.Payload{n},
	}).Encode()
	if err == nil {
		s.tr.Send(b, p.From, p.NATT)
	}
}

// natted says whether the address the HeNB put into a NAT detection notify differs from the
// one seen here. A HeNB may send several source hashes, one per interface. Without any
// notify it doesn't support NAT traversal.
func natted(ps payloads, h message.Header, t message.NotifyType, seen netip.AddrPort) bool {
	want, sent := crypto.NATDetection(h.SPIi, h.SPIr, seen), false
	for _, p := range ps {
		if n, ok := p.(*message.Notify); ok && n.NotifyType == t {
			if bytes.Equal(n.Data, want) {
				return false
			}
			sent = true
		}
	}
	return sent
}

func hex8(b [8]byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 16)
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&15])
	}
	return string(out)
}
