package sa

import (
	"net/netip"
	"slices"

	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/message"
)

func tsRange(from, to netip.Addr) message.TrafficSelector {
	return message.TrafficSelector{TSType: message.TSIPv4AddrRange, EndPort: 0xffff, StartAddr: from, EndAddr: to}
}

// anyTraffic says whether s covers all protocols and ports, which is what a HeNB tunnel needs.
func anyTraffic(s message.TrafficSelector) bool {
	return s.TSType == message.TSIPv4AddrRange && s.IPProtocol == 0 && s.StartPort == 0 && s.EndPort == 0xffff
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	for i := p.Bits(); i < 32; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	return netip.AddrFrom4(b)
}

// narrow chooses the traffic selectors of the Child SA from what the HeNB offered (RFC 7296
// §2.9): exactly the inner address on its side, the core prefixes on ours. It returns nil
// selectors if nothing is left.
func narrow(offerI, offerR []message.TrafficSelector, inner netip.Addr, core []netip.Prefix) (tsi, tsr []message.TrafficSelector) {
	for _, s := range offerI {
		if anyTraffic(s) && s.StartAddr.Compare(inner) <= 0 && s.EndAddr.Compare(inner) >= 0 {
			tsi = []message.TrafficSelector{tsRange(inner, inner)}
			break
		}
	}
	for _, p := range core {
		for _, s := range offerR {
			if !anyTraffic(s) {
				continue
			}
			from, to := p.Masked().Addr(), lastAddr(p)
			if s.StartAddr.Compare(from) > 0 {
				from = s.StartAddr
			}
			if s.EndAddr.Compare(to) < 0 {
				to = s.EndAddr
			}
			if from.Compare(to) <= 0 && !slices.Contains(tsr, tsRange(from, to)) {
				tsr = append(tsr, tsRange(from, to))
			}
		}
	}
	if len(tsi) == 0 || len(tsr) == 0 || len(tsr) > 0xff {
		return nil, nil
	}
	return tsi, tsr
}
