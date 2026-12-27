// Package sa runs the IKE SAs. A Session is one connected HeNB: one goroutine (an "actor")
// that owns the IKE SA, the Child SAs and all their timers. Nothing else touches that state,
// so it needs no locks (ARCHITECTURE.md §6.2, §6.4, §6.5).
//
// The SeGW is always the responder: the HeNB starts, and rekeys. The only requests from this
// side are DPD probes and Deletes.
package sa

import (
	gocrypto "crypto"
	"log/slog"
	"net/netip"
	"time"

	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/auth"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/dataplane"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/crypto"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/message"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/keylog"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/metrics"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/pool"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/registry"
)

// Config is shared by all sessions and must not change while they run.
type Config struct {
	Local             netip.Addr
	IKEPort, NATTPort uint16

	ID         *message.ID // our IDr
	Certs      [][]byte    // our certificate, then its intermediates, DER
	Key        gocrypto.Signer
	PeerCAs    []byte // SHA-1 hashes for the CERTREQ payload
	AllowSHA1  bool
	Auth       *auth.Authenticator
	RequireCP  bool
	IKE        []crypto.Suite
	ESP        []crypto.ESPSuite
	PFSGroups  []uint16
	RequirePFS bool
	Core       []netip.Prefix
	X2         netip.Prefix // the inner addresses, which HeNBs with X2 may reach on its ports
	DNS        []netip.Addr

	Pool      *pool.Pool
	Registry  *registry.Registry
	Dataplane dataplane.Dataplane

	FragmentSize     int // largest IP datagram for IKE messages that we fragment
	HalfOpenTimeout  time.Duration
	DPDDelay         time.Duration
	RetransmitWait   time.Duration // before the first retransmission
	RetransmitBase   float64       // each further wait is this much longer
	RetransmitTries  int
	ChildHard        time.Duration
	ChildHardPackets uint64
	ChildHardBytes   uint64
	IKEHard          time.Duration
	AuthLifetime     time.Duration // 0 = no limit; else the HeNB must authenticate again
	Overlap          time.Duration // how long an old SA is kept after a rekey
	SwitchDelay      time.Duration // latest switch to the new outbound SA after a rekey

	Metrics *Metrics
	KeyLog  *keylog.Logger
	Log     *slog.Logger
}

// Metrics are the counters of ARCHITECTURE.md §14 that sessions update.
type Metrics struct {
	Init, Auth, Rekey, DPDTimeouts, Deletes, Panics *metrics.Counter
}

// NewMetrics registers the counters.
func NewMetrics(r *metrics.Registry) *Metrics {
	return &Metrics{
		Init:        r.Counter("segw_ike_sa_init_total", "IKE_SA_INIT requests by result.", "result"),
		Auth:        r.Counter("segw_ike_auth_total", "IKE_AUTH exchanges by result.", "result"),
		Rekey:       r.Counter("segw_rekey_total", "Completed rekeys.", "type"),
		DPDTimeouts: r.Counter("segw_dpd_timeouts_total", "HeNBs that stopped answering."),
		Deletes:     r.Counter("segw_deletes_total", "Ended sessions by side and reason.", "by", "reason"),
		Panics:      r.Counter("segw_session_panics_total", "Sessions ended by a bug in segwd."),
	}
}

// Transport is the part of the server that a session uses. All methods are safe for
// concurrent use.
type Transport interface {
	// Send sends one IKE message; natt selects the local port (and the non-ESP marker).
	Send(b []byte, to netip.AddrPort, natt bool)
	// NewSPI returns a new unique responder SPI whose messages go to s.
	NewSPI(s *Session) ([8]byte, error)
	DropSPI(spi [8]byte)
	// AddChild sends data-plane events for spi to s. It returns false if spi is in use.
	AddChild(spi uint32, dir dataplane.Dir, s *Session) bool
	DropChild(spi uint32, dir dataplane.Dir)
	// Established says that s is no longer half-open.
	Established(s *Session)
	// Remove forgets s completely.
	Remove(s *Session)
}

// Packet is a received IKE message, without the non-ESP marker.
type Packet struct {
	Data []byte
	From netip.AddrPort
	NATT bool // it arrived on the NAT traversal port (4500)
}
