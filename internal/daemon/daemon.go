// Package daemon puts the parts of segwd together and runs them.
package daemon

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/api"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/auth"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/auth/revoke"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/config"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/dataplane"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/crypto"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/message"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/sa"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/server"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/keylog"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/metrics"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/pool"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/registry"
)

// Options are the things that differ between segwd and a test.
type Options struct {
	Dataplane     dataplane.Dataplane
	SocketControl func(natt bool) func(network, address string, c syscall.RawConn) error
	Version       string
	Log           *slog.Logger
	Ready         func()          // called once everything listens; may be nil
	Reload        <-chan struct{} // read the deny list again
}

// Daemon is one running SeGW.
type Daemon struct {
	cfg     *config.Config
	opt     Options
	log     *slog.Logger
	leaf    *x509.Certificate
	reg     *registry.Registry
	pool    *pool.Pool
	deny    *auth.DenyList
	metrics *metrics.Registry
	revoke  *revoke.Checker
	sa      *sa.Config
}

// New builds a daemon from its configuration. It opens no sockets yet.
func New(cfg *config.Config, opt Options) (*Daemon, error) {
	d := &Daemon{cfg: cfg, opt: opt, log: opt.Log, reg: registry.New(), metrics: &metrics.Registry{}}
	cred, err := cfg.LoadCredentials(time.Now())
	if err != nil {
		return nil, err
	}
	d.leaf = cred.Certs[0]
	if d.pool, err = pool.New(cfg.Pool.CIDR, cfg.Pool.Static, cfg.Pool.HoldTime.D()); err != nil {
		return nil, err
	}
	if d.deny, err = auth.LoadDenyList(cfg.Policy.DenyFile); err != nil {
		return nil, err
	}
	checks := d.metrics.Counter("segw_revocation_checks_total", "Revocation checks.", "method", "result")
	d.revoke = revoke.New(revoke.Options{
		Mode: cfg.Revocation.Mode, Strict: cfg.Revocation.Strict, UseCertURLs: cfg.Revocation.UseCertURLs,
		CRLURLs: cfg.Revocation.CRLURLs, OCSPURL: cfg.Revocation.OCSPURL,
		// Half the interval of watch, so that every re-check sees fresh data.
		Timeout: cfg.Revocation.HTTPTimeout.D(), Refresh: cfg.Revocation.Refresh.D() / 2,
		Observe: func(method, result string) { checks.Inc(method, result) },
		Warn:    func(msg string, err error) { d.log.Warn(msg, "err", err) },
	})
	authn := &auth.Authenticator{
		Roots: cred.Roots, MaxCerts: cfg.Trust.MaxPeerCerts, Allow: cfg.Policy.Allow, Deny: d.deny,
		AllowSHA1: cfg.Policy.AllowSHA1, Revocation: d.revoke,
	}
	if cfg.Policy.AllowlistFile != "" {
		authn.Authorizer = auth.AllowlistFile(cfg.Policy.AllowlistFile)
	}

	id := &message.ID{IDType: message.IDFQDN, Data: []byte(cfg.Identity.FQDN)}
	if cfg.Identity.IDType == "ipv4" {
		id = &message.ID{IDType: message.IDIPv4Addr, Data: cfg.Listen.Address.AsSlice()}
	}
	d.sa = &sa.Config{
		Local: cfg.Listen.Address, IKEPort: cfg.Listen.IKEPort, NATTPort: cfg.Listen.NATTPort,
		ID: id, Key: cred.Key, AllowSHA1: cfg.Policy.AllowSHA1, Auth: authn,
		RequireCP: cfg.Policy.RequireCP, RequirePFS: cfg.Policy.RequirePFS,
		Core: cfg.CorePrefixes, DNS: cfg.Pool.DNS,
		Pool: d.pool, Registry: d.reg, Dataplane: opt.Dataplane,
		FragmentSize: cfg.Timers.FragmentSize, HalfOpenTimeout: cfg.DoS.HalfOpenTimeout.D(),
		DPDDelay: cfg.Timers.DPDDelay.D(), RetransmitWait: cfg.Timers.RetransmitWait.D(),
		RetransmitBase: cfg.Timers.RetransmitBase, RetransmitTries: cfg.Timers.RetransmitTries,
		ChildHard: cfg.Lifetimes.ChildHard.D(), ChildHardPackets: cfg.Lifetimes.ChildHardPackets,
		ChildHardBytes: cfg.Lifetimes.ChildHardBytes, IKEHard: cfg.Lifetimes.IKEHard.D(),
		AuthLifetime: cfg.Lifetimes.Reauth.D(), Overlap: cfg.Timers.RekeyOverlap.D(), SwitchDelay: cfg.Timers.SwitchDelay.D(),
		Metrics: sa.NewMetrics(d.metrics), Log: d.log,
	}
	for _, c := range cred.Certs {
		d.sa.Certs = append(d.sa.Certs, c.Raw)
	}
	for _, c := range cred.Roots {
		d.sa.PeerCAs = append(d.sa.PeerCAs, crypto.CertAuthorityHash(c)...)
	}
	if d.sa.IKE, d.sa.ESP, d.sa.PFSGroups, err = cfg.Suites(); err != nil {
		return nil, err
	}
	if dir := cfg.Log.KeylogFile; dir != "" {
		if d.sa.KeyLog, err = keylog.Open(dir); err != nil {
			return nil, err
		}
		d.log.Warn("SESSION KEYS ARE WRITTEN TO DISK. Never do this outside of the lab.", "dir", dir)
	}
	return d, nil
}

// Run serves until ctx is cancelled.
func (d *Daemon) Run(ctx context.Context) error {
	// State of an earlier process has no owner any more: its IKE keys are lost.
	if err := d.opt.Dataplane.Flush(ctx); err != nil {
		return fmt.Errorf("flush the data plane: %w", err)
	}
	srv, err := server.Listen(ctx, server.Config{
		CookieThreshold: d.cfg.DoS.CookieThreshold, CookieThresholdIP: d.cfg.DoS.CookieThresholdIP,
		MaxHalfOpen: d.cfg.DoS.MaxHalfOpen, MaxSessions: d.cfg.DoS.MaxSessions, InitRate: d.cfg.DoS.InitRate,
		Control: d.opt.SocketControl,
	}, d.sa)
	if err != nil {
		return err
	}
	d.gauges(srv)

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	var wg sync.WaitGroup
	if d.cfg.API.Listen != "" {
		l, err := listenAPI(d.cfg.API.Listen)
		if err != nil {
			cancel(nil)
			return errors.Join(fmt.Errorf("API: %w", err), srv.Serve(ctx)) // Serve closes the sockets
		}
		h := &http.Server{
			Handler:           (&api.API{Registry: d.reg, Deny: d.deny, Metrics: d.metrics, Health: d.health}).Handler(),
			ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: time.Minute,
		}
		wg.Go(func() {
			if err := h.Serve(l); !errors.Is(err, http.ErrServerClosed) {
				cancel(fmt.Errorf("API: %w", err))
			}
		})
		defer h.Close()
	}
	wg.Go(func() { d.watch(ctx) })

	d.log.Info("segwd is running", "version", d.opt.Version, "address", d.cfg.Listen.Address,
		"api", d.cfg.API.Listen, "pool", d.cfg.Pool.CIDR, "core", d.cfg.CorePrefixes)
	if d.opt.Ready != nil {
		d.opt.Ready()
	}
	err = srv.Serve(ctx)
	if cause := context.Cause(ctx); cause != nil && !errors.Is(cause, context.Canceled) {
		err = errors.Join(cause, err)
	}
	d.log.Info("segwd has stopped")
	return err
}

// listenAPI opens "127.0.0.1:9180" or "unix:/run/segw/api.sock".
func listenAPI(where string) (net.Listener, error) {
	file, ok := strings.CutPrefix(where, "unix:")
	if !ok {
		return net.Listen("tcp", where)
	}
	if fi, err := os.Lstat(file); err == nil && fi.Mode().Type() == os.ModeSocket {
		os.Remove(file) // left behind by an earlier process
	}
	old := unix.Umask(0o117) // only the owner and the group may connect
	defer unix.Umask(old)
	return net.Listen("unix", file)
}

// watch re-checks the connected HeNBs against the revocation sources and the deny list.
func (d *Daemon) watch(ctx context.Context) {
	tick := time.NewTicker(d.cfg.Revocation.Refresh.D())
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-d.opt.Reload:
			if err := d.deny.Reload(); err != nil {
				d.log.Error("the old deny list stays in force", "err", err)
				continue
			}
			d.log.Info("deny list loaded", "entries", len(d.deny.List()))
			for _, i := range d.reg.List() {
				if _, s, ok := d.reg.Get(i.Identity); ok && d.deny.Has(i.Identity) {
					s.Terminate("denied")
				}
			}
		case <-tick.C:
			d.recheck(ctx)
		}
	}
}

// recheck ends the sessions of HeNBs that have been revoked since they connected. An unknown
// status doesn't end a session: a CRL server that is down for an hour must not cut off every
// HeNB.
func (d *Daemon) recheck(ctx context.Context) {
	for _, i := range d.reg.List() {
		_, s, ok := d.reg.Get(i.Identity)
		if !ok {
			continue
		}
		switch err := d.revoke.Check(ctx, s.Chain()); {
		case errors.Is(err, revoke.ErrRevoked):
			d.log.Warn("the certificate of a connected HeNB was revoked", "identity", i.Identity, "err", err)
			s.Terminate("revoked")
		case err != nil && ctx.Err() == nil:
			d.log.Warn("cannot re-check a connected HeNB", "identity", i.Identity, "err", err)
		}
	}
}

func (d *Daemon) gauges(srv *server.Server) {
	number := func(name, help string, f func() int) {
		d.metrics.Gauge(name, help, func() float64 { return float64(f()) })
	}
	flag := func(name, help string, f func() bool) {
		d.metrics.Gauge(name, help, func() float64 {
			if f() {
				return 1
			}
			return 0
		})
	}
	sessions := func() int { return len(d.reg.List()) }
	number("segw_ike_sa_active", "Connected HeNBs.", sessions)
	number("segw_ike_sa_half_open", "IKE SAs before IKE_AUTH.", srv.HalfOpen)
	number("segw_child_sa_active", "Active tunnels.", func() int {
		n := 0
		for _, i := range d.reg.List() {
			if i.ChildIn != "" {
				n++
			}
		}
		return n
	})
	number("segw_pool_used", "Inner addresses in use.", d.pool.Used)
	number("segw_pool_size", "Inner addresses in the pool.", d.pool.Size)
	number("go_goroutines", "Goroutines; one per session plus a few.", runtime.NumGoroutine)
	flag("segw_dataplane_ready", "1 if the data plane works.", d.opt.Dataplane.Ready)
	flag("segw_clock_synced", "1 if the system clock is synchronised.", clockSynced)
	flag("segw_keylog_enabled", "1 if session keys are written to disk. Must be 0 in production.",
		func() bool { return d.sa.KeyLog != nil })
	d.metrics.Gauge("segw_cert_expiry_seconds", "Time until the SeGW certificate expires.",
		func() float64 { return time.Until(d.leaf.NotAfter).Seconds() })
}

func (d *Daemon) health() api.Health {
	h := api.Health{Status: "ok", DataplaneReady: d.opt.Dataplane.Ready(), ClockSynced: clockSynced(),
		Sessions: len(d.reg.List()), Version: d.opt.Version}
	if !h.DataplaneReady || !h.ClockSynced {
		h.Status = "degraded"
	}
	return h
}

// clockSynced asks the kernel whether NTP keeps the clock right.
func clockSynced() bool {
	var t unix.Timex
	state, err := unix.Adjtimex(&t)
	return err == nil && state != unix.TIME_ERROR && t.Status&unix.STA_UNSYNC == 0
}
