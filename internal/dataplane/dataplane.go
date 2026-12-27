// Package dataplane is the boundary between the IKE daemon and whatever encrypts the traffic.
// The IKE side installs, switches and removes ESP SAs through this interface and never needs
// to know which backend is behind it (ARCHITECTURE.md §7).
//
// Rules for every backend, checked by package dptest:
//
//  1. Set-up order is inbound AddSA, outbound AddSA, SetRoute. Tear-down is DelRoute, DelSA(Out),
//     DelSA(In).
//  2. An outbound SA carries traffic only once SetRoute points an inner address at it.
//  3. AddSA of an existing SPI and direction returns ErrExists; an unknown SPI ErrNotFound.
//  4. A hard Expire event means the backend has already stopped using the SA.
//  5. Mapping is reported only for packets that passed the ESP integrity check.
//  6. FirstUse is reported once per inbound SA, after its first decrypted packet.
//  7. The caller may overwrite Keymat after AddSA returns.
//  8. Traffic from one inner address to another passes only if the routed SAs of both have X2
//     set, and only on the ports of X2Services.
package dataplane

import (
	"context"
	"errors"
	"net/netip"
	"time"
)

// Dir is the direction of an SA, seen from the SeGW.
type Dir uint8

const (
	In  Dir = iota // from the HeNB
	Out            // to the HeNB
)

func (d Dir) String() string {
	if d == In {
		return "in"
	}
	return "out"
}

// Alg is an ESP algorithm. Keymat holds the encryption key followed by the 4-byte salt
// (AES-GCM) or the 32-byte integrity key (AES-CBC with HMAC-SHA2-256-128).
type Alg uint8

const (
	AESGCM16 Alg = iota
	AESCBCSHA256
)

// SA describes one ESP SA.
type SA struct {
	SPI    uint32
	Dir    Dir
	Local  netip.AddrPort // SeGW outer address; the port matters only with Encap
	Remote netip.AddrPort // HeNB outer address as seen here, after any NAT
	Encap  bool           // ESP inside UDP, because there is a NAT
	Inner  netip.Addr     // In: the only allowed inner source. Out: the inner destination

	Alg          Alg
	KeyBits      int
	Keymat       []byte
	ReplayWindow uint32 // In only

	// X2: this HeNB may exchange X2 traffic with other HeNBs, through their tunnels. Out only.
	X2 bool

	HardBytes, HardPackets uint64        // 0 = unlimited
	HardTime               time.Duration // 0 = unlimited; a safety net under the IKE side's own timer
}

// Service is an IP protocol and the port its server listens on.
type Service struct {
	Proto uint8
	Port  uint16
}

// X2Services are what X2 consists of (TS 36.420): X2AP over SCTP (TS 36.422) for the signalling,
// GTP-U over UDP (TS 29.281) for the data that is forwarded during a handover.
var X2Services = []Service{{132, 36422}, {17, 2152}}

// Stats are the counters of one SA.
type Stats struct {
	Bytes, Packets  uint64
	LastUsed        time.Time // zero if never used
	ReplayDrops     uint64
	IntegrityErrors uint64
}

// EventType says what happened to an SA.
type EventType uint8

const (
	Expire   EventType = iota // a hard limit was reached
	Mapping                   // the HeNB's address or port changed (NAT rebinding)
	FirstUse                  // the first packet arrived on an inbound SA
)

// Event is a message from the data plane.
type Event struct {
	Type   EventType
	SPI    uint32
	Dir    Dir
	Remote netip.AddrPort // Mapping: the new outer address
}

// Errors every backend uses.
var (
	ErrExists   = errors.New("dataplane: SA already exists")
	ErrNotFound = errors.New("dataplane: no such SA or route")
	ErrNoSpace  = errors.New("dataplane: table full")
)

// Dataplane is what a backend implements. All methods are safe for concurrent use.
type Dataplane interface {
	AddSA(ctx context.Context, sa SA) error
	// UpdateSA moves an SA to a new peer address or port, keeping its sequence numbers.
	UpdateSA(ctx context.Context, spi uint32, dir Dir, remote netip.AddrPort) error
	DelSA(ctx context.Context, spi uint32, dir Dir) error
	// SetRoute sends traffic for inner through the outbound SA, replacing any earlier route.
	SetRoute(ctx context.Context, inner netip.Addr, outSPI uint32) error
	DelRoute(ctx context.Context, inner netip.Addr) error
	QuerySA(ctx context.Context, spi uint32, dir Dir) (Stats, error)
	// Flush removes every SA and route.
	Flush(ctx context.Context) error
	Events() <-chan Event
	Ready() bool
	Close() error
}
