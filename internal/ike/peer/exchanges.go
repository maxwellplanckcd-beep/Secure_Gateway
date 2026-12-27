package peer

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/crypto"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/message"
)

type initState struct{ req, resp, ni, nr []byte }

func newSPI() []byte { b := make([]byte, 4); rand.Read(b); b[0] |= 0x80; return b }

// AnyTS selects all IPv4 traffic.
func AnyTS() []message.TrafficSelector {
	return []message.TrafficSelector{{TSType: message.TSIPv4AddrRange, EndPort: 0xffff,
		StartAddr: netip.MustParseAddr("0.0.0.0"), EndAddr: netip.MustParseAddr("255.255.255.255")}}
}

func (c *Client) espOffer(spi []byte, group uint16) *message.SA {
	ts := c.espS.Transforms(group)
	if c.cfg.NoESN {
		ts = slices.DeleteFunc(ts, func(t message.Transform) bool { return t.Type == message.TransformESN })
	}
	return &message.SA{Proposals: []message.Proposal{{Number: 1, Protocol: message.ProtocolESP, SPI: spi, Transforms: ts}}}
}

// accepts tells whether answer accepts offer, which has one transform of each type: the answer
// must then have the same ones (RFC 7296 §2.7).
func accepts(answer, offer message.Proposal) bool {
	return answer.Number == offer.Number && len(answer.Transforms) == len(offer.Transforms) &&
		!slices.ContainsFunc(answer.Transforms, func(a message.Transform) bool {
			return !slices.ContainsFunc(offer.Transforms, func(o message.Transform) bool { return a.Type == o.Type && a.ID == o.ID })
		})
}

// Auth runs IKE_AUTH after Init and fills Inner and Child.
func (c *Client) Auth(ctx context.Context) error {
	sa := c.sas[0]
	id := &message.ID{Initiator: true, IDType: message.IDFQDN, Data: []byte(c.cfg.Identity)}
	sig, err := crypto.Sign(c.cfg.Key, crypto.SignedOctets(sa.suite.PRF, c.init.req, c.init.nr, sa.keys.Pi, id), !c.cfg.SHA1, true)
	if err != nil {
		return err
	}
	spi := newSPI()
	offer := c.espOffer(spi, 0)
	ps := []message.Payload{id}
	for _, der := range c.cfg.Certs {
		ps = append(ps, &message.Cert{Encoding: message.CertX509Signature, Data: der})
	}
	ps = append(ps, sig,
		&message.CP{CFGType: message.CFGRequest, Attributes: []message.CPAttribute{{Type: message.CPInternalIP4Address}, {Type: message.CPInternalIP4DNS}}},
		offer, &message.TS{Initiator: true, Selectors: AnyTS()}, &message.TS{Selectors: AnyTS()})
	if c.cfg.EditAuth != nil {
		ps = c.cfg.EditAuth(ps)
	}
	ps, err = c.request(ctx, sa, message.ExchangeIKEAuth, ps)
	if err != nil {
		return err
	}
	if c.cfg.Roots != nil {
		if err := c.checkServer(sa, ps); err != nil {
			return err
		}
	}
	if cp := find[*message.CP](ps); cp != nil {
		for _, a := range cp.Attributes {
			if a.Type == message.CPInternalIP4Address {
				c.Inner, _ = netip.AddrFromSlice(a.Value)
			}
		}
	}
	for _, p := range ps {
		if n, ok := p.(*message.Notify); ok && n.NotifyType == message.NotifyAuthLifetime && len(n.Data) == 4 {
			c.AuthLifetime = time.Duration(binary.BigEndian.Uint32(n.Data)) * time.Second
		}
	}
	return c.setChild(sa, offer, nil, c.init.ni, c.init.nr, ps)
}

func (c *Client) setChild(sa *ike, offer *message.SA, shared, ni, nr []byte, ps []message.Payload) error {
	ans := find[*message.SA](ps)
	if ans == nil || len(ans.Proposals) != 1 || len(ans.Proposals[0].SPI) != 4 {
		return errors.New("peer: no usable SA payload in the answer")
	}
	if !accepts(ans.Proposals[0], offer.Proposals[0]) {
		return fmt.Errorf("peer: the answer has other transforms than the offer: %+v", ans.Proposals[0].Transforms)
	}
	ch := Child{In: binary.BigEndian.Uint32(offer.Proposals[0].SPI), Out: binary.BigEndian.Uint32(ans.Proposals[0].SPI)}
	ch.KeymatOut, ch.KeymatIn = crypto.ChildKeymat(sa.suite.PRF, sa.keys.D, shared, ni, nr, c.espS)
	for _, p := range ps {
		if t, ok := p.(*message.TS); ok && t.Initiator {
			ch.TSi = t.Selectors
		} else if ok {
			ch.TSr = t.Selectors
		}
	}
	c.Child = ch
	return nil
}

func (c *Client) checkServer(sa *ike, ps []message.Payload) error {
	id, sig, leaf := find[*message.ID](ps), find[*message.Auth](ps), (*x509.Certificate)(nil)
	inter, roots := x509.NewCertPool(), x509.NewCertPool()
	for _, p := range ps {
		if ct, ok := p.(*message.Cert); ok {
			x, err := x509.ParseCertificate(ct.Data)
			if err != nil {
				return err
			}
			if leaf == nil {
				leaf = x
			}
			inter.AddCert(x)
		}
	}
	if id == nil || sig == nil || leaf == nil {
		return errors.New("peer: the SeGW did not authenticate itself")
	}
	for _, r := range c.cfg.Roots {
		roots.AddCert(r)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, DNSName: string(id.Data),
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return fmt.Errorf("peer: SeGW certificate: %w", err)
	}
	return crypto.VerifyAuth(leaf.PublicKey, sig, crypto.SignedOctets(sa.suite.PRF, c.init.resp, c.init.ni, sa.keys.Pr, id), true)
}

// Connect runs Init and Auth.
func (c *Client) Connect(ctx context.Context) error {
	if err := c.Init(ctx); err != nil {
		return err
	}
	return c.Auth(ctx)
}

// RekeyChild replaces the Child SA, with a new key exchange if group is not 0. The old one
// is not deleted.
func (c *Client) RekeyChild(ctx context.Context, group uint16) error {
	return c.createChild(ctx, group, &message.Notify{Protocol: message.ProtocolESP,
		SPI: binary.BigEndian.AppendUint32(nil, c.Child.In), NotifyType: message.NotifyRekeySA})
}

// NewChild asks for one more Child SA.
func (c *Client) NewChild(ctx context.Context) error { return c.createChild(ctx, 0, nil) }

func (c *Client) createChild(ctx context.Context, group uint16, rekey *message.Notify) error {
	offer, ni := c.espOffer(newSPI(), group), nonce()
	var ps []message.Payload
	if rekey != nil {
		ps = append(ps, rekey)
	}
	ps = append(ps, offer, &message.Nonce{Data: ni})
	var kex *crypto.KeyExchange
	if group != 0 {
		var err error
		if kex, err = crypto.NewKeyExchange(group); err != nil {
			return err
		}
		ps = append(ps, &message.KE{Group: group, Data: kex.Public()})
	}
	ps = append(ps, &message.TS{Initiator: true, Selectors: AnyTS()}, &message.TS{Selectors: AnyTS()})
	sa := c.sas[len(c.sas)-1]
	ps, err := c.request(ctx, sa, message.ExchangeCreateChildSA, ps)
	if err != nil {
		return err
	}
	var shared []byte
	if kex != nil {
		ke := find[*message.KE](ps)
		if ke == nil {
			return errors.New("peer: no KE payload in the answer")
		}
		if shared, err = kex.Shared(ke.Data); err != nil {
			return err
		}
	}
	nr := find[*message.Nonce](ps)
	if nr == nil {
		return errors.New("peer: no nonce in the answer")
	}
	return c.setChild(sa, offer, shared, ni, nr.Data, ps)
}

// DeleteChild deletes the Child SA on which this side receives with SPI in, and returns the
// SPIs the SeGW deleted.
func (c *Client) DeleteChild(ctx context.Context, in uint32) ([]uint32, error) {
	ps, err := c.Request(ctx, message.ExchangeInformational, []message.Payload{&message.Delete{
		Protocol: message.ProtocolESP, SPISize: 4, SPIs: [][]byte{binary.BigEndian.AppendUint32(nil, in)}}})
	var out []uint32
	if d := find[*message.Delete](ps); d != nil {
		for _, spi := range d.SPIs {
			out = append(out, binary.BigEndian.Uint32(spi))
		}
	}
	return out, err
}

// RekeyIKE replaces the IKE SA and, if del is set, deletes the old one.
func (c *Client) RekeyIKE(ctx context.Context, del bool) error {
	old := c.sas[len(c.sas)-1]
	var spii [8]byte
	rand.Read(spii[:])
	kex, err := crypto.NewKeyExchange(c.ikeS.KE)
	if err != nil {
		return err
	}
	ni := nonce()
	ps, err := c.request(ctx, old, message.ExchangeCreateChildSA, []message.Payload{
		&message.SA{Proposals: []message.Proposal{{Number: 1, Protocol: message.ProtocolIKE, SPI: spii[:], Transforms: c.ikeS.Transforms()}}},
		&message.Nonce{Data: ni}, &message.KE{Group: c.ikeS.KE, Data: kex.Public()}})
	if err != nil {
		return err
	}
	ans, nr, ke := find[*message.SA](ps), find[*message.Nonce](ps), find[*message.KE](ps)
	if ans == nil || nr == nil || ke == nil || len(ans.Proposals) != 1 || len(ans.Proposals[0].SPI) != 8 {
		return errors.New("peer: incomplete answer to the IKE SA rekey")
	}
	shared, err := kex.Shared(ke.Data)
	if err != nil {
		return err
	}
	seed := crypto.RekeySKEYSEED(old.suite.PRF, old.keys.D, shared, ni, nr.Data)
	sa, err := newIKE(c.ikeS, seed, ni, nr.Data, spii, [8]byte(ans.Proposals[0].SPI))
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.sas = append(c.sas, sa)
	c.mu.Unlock()
	if del {
		_, err = c.request(ctx, old, message.ExchangeInformational, []message.Payload{&message.Delete{Protocol: message.ProtocolIKE}})
	}
	return err
}

// Ping sends an empty INFORMATIONAL request.
func (c *Client) Ping(ctx context.Context) error {
	_, err := c.Request(ctx, message.ExchangeInformational, nil)
	return err
}

// Delete ends the session.
func (c *Client) Delete(ctx context.Context) error {
	_, err := c.Request(ctx, message.ExchangeInformational, []message.Payload{&message.Delete{Protocol: message.ProtocolIKE}})
	return err
}
