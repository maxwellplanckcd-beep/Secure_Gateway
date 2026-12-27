package sa

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/dataplane"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/crypto"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/message"
)

const replayWindow = 64

// child is one Child SA: a pair of ESP SAs.
type child struct {
	in, out  uint32    // SPIs: in was chosen by us, out by the HeNB
	hard     time.Time // must have been rekeyed by then
	switchAt time.Time // set while traffic still goes through the previous Child SA
	remove   time.Time // set once a newer Child SA has replaced this one
}

// installChild puts both directions into the data plane. Traffic to the HeNB doesn't use the
// new SA before route or switchTo is called.
func (s *Session) installChild(esp crypto.ESPSuite, out uint32, i2r, r2i []byte) (*child, error) {
	ctx, cancel := dp()
	defer cancel()
	defer clear(i2r) // best effort: don't leave keys in memory
	defer clear(r2i)

	port := s.cfg.IKEPort
	if s.natt {
		port = s.cfg.NATTPort
	}
	in := dataplane.SA{
		Dir: dataplane.In, Local: netip.AddrPortFrom(s.cfg.Local, port), Remote: s.peer, Encap: s.nat, Inner: s.inner,
		KeyBits: esp.KeyBits, Keymat: i2r, ReplayWindow: replayWindow,
		HardBytes: s.cfg.ChildHardBytes, HardPackets: s.cfg.ChildHardPackets,
		HardTime: s.cfg.ChildHard + s.cfg.Overlap, // only a safety net: our own timer is earlier
	}
	if esp.Encr != message.EncrAESGCM16 {
		in.Alg = dataplane.AESCBCSHA256
	}
	for try := 0; ; try++ {
		in.SPI = newSPI()
		if s.tr.AddChild(in.SPI, dataplane.In, s) {
			err := s.cfg.Dataplane.AddSA(ctx, in)
			if err == nil {
				break
			}
			s.tr.DropChild(in.SPI, dataplane.In)
			if !errors.Is(err, dataplane.ErrExists) {
				return nil, fmt.Errorf("inbound SA: %w", err)
			}
		}
		if try == 8 {
			return nil, errors.New("no free inbound SPI")
		}
	}
	s.cfg.KeyLog.ESP(in)

	o := in
	o.SPI, o.Dir, o.Keymat, o.ReplayWindow, o.X2 = out, dataplane.Out, r2i, 0, s.x2
	err := dataplane.ErrExists // the HeNB chose an SPI that another HeNB already uses
	added := s.tr.AddChild(out, dataplane.Out, s)
	if added {
		err = s.cfg.Dataplane.AddSA(ctx, o)
	}
	if err != nil {
		if added {
			s.tr.DropChild(out, dataplane.Out)
		}
		s.tr.DropChild(in.SPI, dataplane.In)
		return nil, errors.Join(fmt.Errorf("outbound SA: %w", err), s.cfg.Dataplane.DelSA(ctx, in.SPI, dataplane.In))
	}
	s.cfg.KeyLog.ESP(o)
	return &child{in: in.SPI, out: out, hard: time.Now().Add(s.cfg.ChildHard)}, nil
}

// newSPI returns a random SPI. Values up to 255 are reserved (RFC 4303 §2.1).
func newSPI() uint32 {
	for {
		var b [4]byte
		rand.Read(b[:])
		if spi := binary.BigEndian.Uint32(b[:]); spi > 255 {
			return spi
		}
	}
}

// route sends the traffic for the inner address through c.
func (s *Session) route(c *child) error {
	ctx, cancel := dp()
	defer cancel()
	c.switchAt = time.Time{}
	return s.cfg.Dataplane.SetRoute(ctx, s.inner, c.out)
}

// switchTo completes a rekey: from now on traffic to the HeNB uses c.
func (s *Session) switchTo(c *child) {
	if err := s.route(c); err != nil {
		s.log.Error("cannot switch to the new Child SA", "err", err)
		s.terminate("dataplane")
	}
}

// removeChildSAs takes both directions of c out of the data plane.
func (s *Session) removeChildSAs(c *child) {
	ctx, cancel := dp()
	defer cancel()
	for _, sa := range []struct {
		spi uint32
		dir dataplane.Dir
	}{{c.out, dataplane.Out}, {c.in, dataplane.In}} {
		// An SA that hit a hard limit is already gone.
		if err := s.cfg.Dataplane.DelSA(ctx, sa.spi, sa.dir); err != nil && !errors.Is(err, dataplane.ErrNotFound) {
			s.log.Error("cannot remove an SA", "dir", sa.dir.String(), "err", err)
		}
		s.tr.DropChild(sa.spi, sa.dir)
	}
}

// removeChild removes one Child SA. If a newer one is waiting, traffic moves to it first.
func (s *Session) removeChild(c *child) {
	at := slices.Index(s.children, c)
	if at < 0 {
		return
	}
	s.children = slices.Delete(s.children, at, at+1)
	for _, n := range s.children {
		if !n.switchAt.IsZero() {
			s.switchTo(n)
		}
	}
	if len(s.children) == 0 && s.state == established {
		ctx, cancel := dp()
		defer cancel()
		if err := s.cfg.Dataplane.DelRoute(ctx, s.inner); err != nil {
			s.log.Error("cannot remove the route", "err", err)
		}
	}
	s.removeChildSAs(c)
}

// espAnswer accepts the proposal chosen. The answer has one transform of each type that was
// offered and no others (RFC 7296 §2.7). Only ESN can be missing in an offer: strongSwan 5.9.1
// without esp_proposals leaves it out for AES-GCM, and then refuses an answer with "no ESN".
func espAnswer(chosen message.Proposal, spi uint32, esp crypto.ESPSuite, ke uint16) *message.SA {
	isESN := func(t message.Transform) bool { return t.Type == message.TransformESN }
	ts := esp.Transforms(ke)
	if !slices.ContainsFunc(chosen.Transforms, isESN) {
		ts = slices.DeleteFunc(ts, isESN)
	}
	return &message.SA{Proposals: []message.Proposal{{Number: chosen.Number, Protocol: message.ProtocolESP,
		SPI: binary.BigEndian.AppendUint32(nil, spi), Transforms: ts}}}
}

// ---------------------------------------------------------------------------------------------
// CREATE_CHILD_SA

func (s *Session) handleCreateChild(i *ikeSA, ps payloads) []message.Payload {
	refuse := func(t message.NotifyType, data []byte, why string) []message.Payload {
		s.log.Warn("CREATE_CHILD_SA refused", "answer", t.String(), "reason", why)
		return []message.Payload{notify(t, data)}
	}
	if s.state != established || i != s.current() {
		return refuse(message.NotifyTemporaryFailure, nil, "this IKE SA is being replaced")
	}
	offer, okSA := first[*message.SA](ps)
	ni, okNi := first[*message.Nonce](ps)
	if !okSA || !okNi || !validNonce(ni) || len(offer.Proposals) == 0 {
		return refuse(message.NotifyInvalidSyntax, nil, "SA or nonce missing")
	}
	if offer.Proposals[0].Protocol == message.ProtocolIKE {
		return s.rekeyIKE(i, offer, ni.Data, ps, refuse)
	}
	return s.rekeyChild(i, offer, ni.Data, ps, refuse)
}

type refuser func(t message.NotifyType, data []byte, why string) []message.Payload

// rekeyChild replaces the Child SA (RFC 7296 §1.3.3).
func (s *Session) rekeyChild(i *ikeSA, offer *message.SA, ni []byte, ps payloads, refuse refuser) []message.Payload {
	var old *child
	if n := ps.notify(message.NotifyRekeySA); n != nil {
		// The SPI is the one the HeNB receives on, which is our outbound SPI.
		at := slices.IndexFunc(s.children, func(c *child) bool {
			return len(n.SPI) == 4 && c.out == binary.BigEndian.Uint32(n.SPI) && c.remove.IsZero()
		})
		if at < 0 {
			return []message.Payload{&message.Notify{Protocol: message.ProtocolESP, SPI: n.SPI, NotifyType: message.NotifyChildSANotFound}}
		}
		old = s.children[at]
	} else if slices.ContainsFunc(s.children, func(c *child) bool { return c.remove.IsZero() }) {
		return refuse(message.NotifyNoAdditionalSAs, nil, "one Child SA per HeNB")
	}

	ke, okKE := first[*message.KE](ps)
	var group uint16
	if okKE {
		group = ke.Group
	}
	esp, chosen, want, ok := crypto.SelectESP(offer.Proposals, s.cfg.ESP, s.cfg.PFSGroups, group)
	if !ok || (want == 0 && s.cfg.RequirePFS) {
		return refuse(message.NotifyNoProposalChosen, nil, "no acceptable ESP proposal")
	}
	tsi, tsr := narrow(ps.ts(true), ps.ts(false), s.inner, s.reach())
	if tsi == nil {
		return refuse(message.NotifyTSUnacceptable, nil, "traffic selectors don't cover the tunnel")
	}
	nr := newNonce()
	var shared []byte
	var answerKE []message.Payload
	if want != 0 { // perfect forward secrecy: a fresh key exchange
		if group != want {
			return refuse(message.NotifyInvalidKEPayload, binary.BigEndian.AppendUint16(nil, want), "KE payload for another group")
		}
		kex, err := crypto.NewKeyExchange(want)
		if err == nil {
			shared, err = kex.Shared(ke.Data)
		}
		if err != nil {
			return refuse(message.NotifyInvalidSyntax, nil, err.Error())
		}
		answerKE = []message.Payload{&message.KE{Group: want, Data: kex.Public()}}
	}
	i2r, r2i := crypto.ChildKeymat(i.suite.PRF, i.keys.D, shared, ni, nr, esp)
	c, err := s.installChild(esp, binary.BigEndian.Uint32(chosen.SPI), i2r, r2i)
	if err != nil {
		return refuse(message.NotifyTemporaryFailure, nil, err.Error())
	}
	now := time.Now()
	s.children = append(s.children, c)
	if old != nil {
		// The HeNB can't receive on the new SA before it has our answer. Traffic moves over
		// when it deletes the old SA, when it uses the new one, or at the latest at switchAt.
		if !old.switchAt.IsZero() { // two rekeys in a row: the HeNB certainly has the first
			s.switchTo(old)
		}
		c.switchAt = now.Add(s.cfg.SwitchDelay)
		old.remove = now.Add(s.cfg.Overlap)
	} else {
		s.switchTo(c)
	}
	s.lastRekey = now
	s.cfg.Metrics.Rekey.Inc("child")
	s.log.Info("Child SA rekeyed", "spi_in", fmt.Sprintf("%08x", c.in), "spi_out", fmt.Sprintf("%08x", c.out), "pfs", want != 0)
	return slices.Concat([]message.Payload{espAnswer(chosen, c.in, esp, want), &message.Nonce{Data: nr}}, answerKE,
		[]message.Payload{&message.TS{Initiator: true, Selectors: tsi}, &message.TS{Selectors: tsr}})
}

// rekeyIKE replaces the IKE SA (RFC 7296 §1.3.2, §2.18). The Child SAs stay as they are and
// belong to the new IKE SA.
func (s *Session) rekeyIKE(i *ikeSA, offer *message.SA, ni []byte, ps payloads, refuse refuser) []message.Payload {
	ke, ok := first[*message.KE](ps)
	if !ok {
		return refuse(message.NotifyInvalidSyntax, nil, "no KE payload")
	}
	suite, chosen, ok := crypto.SelectIKE(offer.Proposals, s.cfg.IKE, ke.Group)
	if !ok || len(chosen.SPI) != 8 {
		return refuse(message.NotifyNoProposalChosen, nil, "no acceptable IKE proposal")
	}
	if suite.KE != ke.Group {
		return refuse(message.NotifyInvalidKEPayload, binary.BigEndian.AppendUint16(nil, suite.KE), "KE payload for another group")
	}
	kex, err := crypto.NewKeyExchange(suite.KE)
	if err != nil {
		return refuse(message.NotifyTemporaryFailure, nil, err.Error())
	}
	shared, err := kex.Shared(ke.Data)
	if err != nil {
		return refuse(message.NotifyInvalidSyntax, nil, err.Error())
	}
	spir, err := s.tr.NewSPI(s)
	if err != nil {
		return refuse(message.NotifyTemporaryFailure, nil, err.Error())
	}
	now, nr, spii := time.Now(), newNonce(), [8]byte(chosen.SPI)
	next, err := newIKESA(suite, crypto.RekeySKEYSEED(i.suite.PRF, i.keys.D, shared, ni, nr), ni, nr, spii, spir, now.Add(s.cfg.IKEHard))
	if err != nil {
		s.tr.DropSPI(spir)
		return refuse(message.NotifyTemporaryFailure, nil, err.Error())
	}
	s.cfg.KeyLog.IKE(suite, next.keys, spii, spir)
	i.remove = now.Add(s.cfg.Overlap) // unless the HeNB deletes it first
	i.pending, i.queue = nil, nil     // a DPD probe on the old SA no longer matters
	s.ikes = append(s.ikes, next)
	s.lastRekey = now
	s.cfg.Metrics.Rekey.Inc("ike")
	s.log.Info("IKE SA rekeyed", "new_spi_i", hex8(spii), "new_spi_r", hex8(spir))
	return []message.Payload{
		&message.SA{Proposals: []message.Proposal{{Number: chosen.Number, Protocol: message.ProtocolIKE, SPI: spir[:], Transforms: suite.Transforms()}}},
		&message.Nonce{Data: nr},
		&message.KE{Group: suite.KE, Data: kex.Public()},
	}
}

// dropIKE forgets a rekeyed IKE SA.
func (s *Session) dropIKE(i *ikeSA) {
	if at := slices.Index(s.ikes, i); at >= 0 && len(s.ikes) > 1 {
		s.ikes = slices.Delete(s.ikes, at, at+1)
		s.tr.DropSPI(i.spir)
	}
}

// ---------------------------------------------------------------------------------------------
// INFORMATIONAL

// handleInformational answers DPD probes and Deletes. If the HeNB has ended the session, end
// is the reason.
func (s *Session) handleInformational(i *ikeSA, ps payloads) (resp []message.Payload, end string) {
	// An initiator that doesn't accept our certificate or signature says so here, because the
	// IKE_AUTH exchange is already over (RFC 7296 §2.21.2). It has no tunnel then.
	if ps.notify(message.NotifyAuthenticationFailed) != nil {
		s.log.Warn("the HeNB doesn't accept the SeGW: check its trusted CAs, its clock, and the SeGW identity set there",
			"it_expects", s.wantsID, "it_trusts", s.trusts)
		return nil, "segw_rejected"
	}
	var spis [][]byte
	for _, p := range ps {
		d, ok := p.(*message.Delete)
		if !ok {
			continue
		}
		if d.Protocol == message.ProtocolIKE {
			if i != s.current() {
				// The normal end of an IKE SA rekey. Stay a little longer, in case the
				// answer gets lost and the HeNB asks again.
				i.remove = time.Now().Add(min(s.cfg.Overlap, 10*time.Second))
				return nil, ""
			}
			return nil, "delete"
		}
		if d.Protocol != message.ProtocolESP || d.SPISize != 4 {
			continue
		}
		for _, spi := range d.SPIs {
			// The HeNB names the SPIs it receives on; the answer names ours.
			at := slices.IndexFunc(s.children, func(c *child) bool { return c.out == binary.BigEndian.Uint32(spi) })
			if at < 0 {
				continue
			}
			c := s.children[at]
			spis = append(spis, binary.BigEndian.AppendUint32(nil, c.in))
			s.removeChild(c)
		}
	}
	if len(spis) > 0 {
		resp = append(resp, &message.Delete{Protocol: message.ProtocolESP, SPISize: 4, SPIs: spis})
	}
	return resp, ""
}
