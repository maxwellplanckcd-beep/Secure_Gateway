package sa

import (
	"context"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/auth"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/crypto"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/message"
)

// integrityInfo is the private-use notify of TS 33.320 Annex A.1. The specification gives it
// no number, so vendors choose one; 40960 is the start of the private status range.
const integrityInfo message.NotifyType = 40960

// replaceTimeout is how long an old session of the same HeNB may take to clean up.
const replaceTimeout = 5 * time.Second

// handleAuth processes IKE_AUTH and returns the payloads of the answer. If ok is false the
// answer is an error and the session must end: a HeNB without a tunnel is useless.
func (s *Session) handleAuth(ctx context.Context, i *ikeSA, ps payloads) (resp []message.Payload, ok bool) {
	fail := func(result string, t message.NotifyType, err error) ([]message.Payload, bool) {
		s.cfg.Metrics.Auth.Inc(result)
		s.log.Warn("IKE_AUTH refused", "result", result, "err", err)
		return []message.Payload{notify(t, nil)}, false
	}

	id, _ := first[*message.ID](ps)
	if id != nil && !id.Initiator {
		id = nil // an IDr before any IDi
	}
	s.wantsID, s.trusts = expectations(ps)
	authPayload, okAuth := first[*message.Auth](ps)
	offer, okSA := first[*message.SA](ps)
	if id == nil {
		return fail(string(auth.BadID), message.NotifyInvalidSyntax, errors.New("no IDi payload"))
	}
	if !okAuth {
		// Without AUTH the HeNB asks for EAP, which TS 33.320 doesn't allow for the device.
		return fail("no_auth", message.NotifyAuthenticationFailed, errors.New("no AUTH payload"))
	}
	s.log = s.log.With("identity", printable(id.Data))
	if n := ps.notify(integrityInfo); n != nil {
		s.log.Info("the HeNB sent integrity information", "bytes", len(n.Data))
	}

	var certs []*message.Cert
	for _, p := range ps {
		if c, ok := p.(*message.Cert); ok {
			certs = append(certs, c)
		}
	}
	peer, err := s.cfg.Auth.Authenticate(ctx, auth.Request{ID: id, Certs: certs, Auth: authPayload,
		Octets: crypto.SignedOctets(i.suite.PRF, s.initReq, s.nr, i.keys.Pi, id)})
	if err != nil {
		reason := "internal"
		var f *auth.Failure
		if errors.As(err, &f) {
			reason = string(f.Reason)
		}
		return fail(reason, message.NotifyAuthenticationFailed, err)
	}
	s.chain = peer.Chain

	// The HeNB is authentic. Check what doesn't need any resources first.
	cp, okCP := first[*message.CP](ps)
	wantsIP := okCP && cp.CFGType == message.CFGRequest && hasAttribute(cp, message.CPInternalIP4Address)
	if s.cfg.RequireCP && !wantsIP {
		return fail("no_cp", message.NotifyFailedCPRequired, errors.New("no request for an inner address"))
	}
	if !okSA {
		return fail("no_proposal", message.NotifyNoProposalChosen, errors.New("no SA payload"))
	}
	esp, chosen, _, ok := crypto.SelectESP(offer.Proposals, s.cfg.ESP, s.cfg.PFSGroups, 0)
	if !ok {
		return fail("no_proposal", message.NotifyNoProposalChosen, errors.New("no acceptable ESP proposal"))
	}

	// One session per HeNB: an older one goes first (TS 33.320 Annex A.1 step 9).
	claim, cancel := context.WithTimeout(ctx, replaceTimeout)
	defer cancel()
	s.identity, s.x2 = peer.Identity, peer.X2
	replaced, err := s.cfg.Registry.Claim(claim, peer.Identity, s)
	if err != nil {
		return fail("replace_timeout", message.NotifyTemporaryFailure, err)
	}
	if replaced {
		s.log.Info("replaced the previous session of this HeNB")
	}
	// From here on Registry.Kick finds this session. Before, only this check can.
	if err := s.cfg.Auth.CheckDenied(peer.Identity); err != nil {
		return fail(string(auth.Denied), message.NotifyAuthenticationFailed, err)
	}
	if s.inner, err = s.cfg.Pool.Allocate(peer.Identity); err != nil {
		return fail("pool_exhausted", message.NotifyInternalAddressFailure, err)
	}
	s.hasAddress = true

	tsi, tsr := narrow(ps.ts(true), ps.ts(false), s.inner, s.reach())
	if tsi == nil {
		return fail("ts_unacceptable", message.NotifyTSUnacceptable, errors.New("traffic selectors don't cover the tunnel"))
	}
	i2r, r2i := crypto.ChildKeymat(i.suite.PRF, i.keys.D, nil, s.ni, s.nr, esp)
	c, err := s.installChild(esp, binary.BigEndian.Uint32(chosen.SPI), i2r, r2i)
	if err != nil {
		return fail("dataplane", message.NotifyTemporaryFailure, err)
	}
	s.children = append(s.children, c)
	if err := s.route(c); err != nil {
		return fail("dataplane", message.NotifyTemporaryFailure, err)
	}

	sig, err := crypto.Sign(s.cfg.Key, crypto.SignedOctets(i.suite.PRF, s.initResp, s.ni, i.keys.Pr, s.cfg.ID),
		s.digitalSignature, s.cfg.AllowSHA1)
	if err != nil {
		return fail("cannot_sign", message.NotifyAuthenticationFailed, err)
	}
	resp = []message.Payload{s.cfg.ID}
	for _, der := range s.cfg.Certs {
		resp = append(resp, &message.Cert{Encoding: message.CertX509Signature, Data: der})
	}
	resp = append(resp, sig)
	if wantsIP {
		resp = append(resp, s.configReply())
	}
	resp = append(resp, espAnswer(chosen.Number, c.in, esp, 0),
		&message.TS{Initiator: true, Selectors: tsi}, &message.TS{Selectors: tsr})

	now := time.Now()
	if s.cfg.AuthLifetime > 0 {
		s.authUntil = now.Add(s.cfg.AuthLifetime)
		// Tell the HeNB when it has to authenticate again (RFC 4478).
		resp = append(resp, notify(message.NotifyAuthLifetime,
			binary.BigEndian.AppendUint32(nil, uint32(s.cfg.AuthLifetime/time.Second))))
	}
	s.state, s.establishAt, s.lastHeard = established, now, now
	s.initReq, s.initResp = nil, nil // not needed any more
	s.cfg.Metrics.Auth.Inc("ok")
	s.tr.Established(s)
	s.log.Info("session established", "inner_ip", s.inner, "nat", s.nat, "remote", s.peer, "x2", s.x2)
	return resp, true
}

// expectations returns what the HeNB says about the SeGW it wants to talk to: the identity
// (IDr) and the trusted CAs (CERTREQ, a list of SHA-1 hashes, RFC 7296 §3.7).
func expectations(ps payloads) (id string, trusts []string) {
	for _, p := range ps {
		switch p := p.(type) {
		case *message.ID:
			if p.Initiator {
				continue
			}
			switch a, ok := netip.AddrFromSlice(p.Data); {
			case p.IDType == message.IDIPv4Addr && ok:
				id = "address " + a.String()
			case p.IDType == message.IDFQDN:
				id = "name " + printable(p.Data)
			default:
				id = fmt.Sprintf("type %d %s", p.IDType, printable(p.Data))
			}
		case *message.CertReq:
			const most = 20 // enough for a HeNB, and a limit for the log
			for h := range slices.Chunk(p.Data, sha1.Size) {
				if p.Encoding == message.CertX509Signature && len(h) == sha1.Size && len(trusts) < most {
					trusts = append(trusts, hex.EncodeToString(h))
				}
			}
		}
	}
	return id, trusts
}

func hasAttribute(cp *message.CP, t message.CPAttrType) bool {
	for _, a := range cp.Attributes {
		if a.Type == t {
			return true
		}
	}
	return false
}

func (s *Session) configReply() *message.CP {
	cp := &message.CP{CFGType: message.CFGReply, Attributes: []message.CPAttribute{
		{Type: message.CPInternalIP4Address, Value: s.inner.AsSlice()},
	}}
	for _, d := range s.cfg.DNS {
		cp.Attributes = append(cp.Attributes, message.CPAttribute{Type: message.CPInternalIP4DNS, Value: d.AsSlice()})
	}
	return cp
}

// printable makes an unauthenticated identity safe for the log.
func printable(b []byte) string {
	const limit = 100
	out := make([]byte, 0, min(len(b), limit))
	for _, c := range b[:min(len(b), limit)] {
		if c < 0x20 || c > 0x7e {
			c = '?'
		}
		out = append(out, c)
	}
	return string(out)
}
