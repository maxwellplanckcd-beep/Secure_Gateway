// Command segwd is the Security Gateway for Home eNodeBs (3GPP TS 33.320): it terminates
// their IKEv2/IPsec tunnels and gives them access to the operator's core network. This build
// leaves ESP to the Linux kernel (XFRM).
//
//	segwd -config /etc/segw/segwd.json          run
//	segwd -config /etc/segw/segwd.json -check   only check the configuration
//	segwd -version                              print the version
//
// SIGTERM ends every session and exits. SIGHUP reads the deny list again.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/config"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/daemon"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/dataplane/fake"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/dataplane/xfrm"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "segwd:", err)
		os.Exit(1)
	}
}

func run() error {
	file := flag.String("config", "/etc/segw/segwd.json", "configuration file")
	check := flag.Bool("check", false, "check the configuration and exit")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("segwd", version())
		return nil
	}

	// The memory holds private keys: no core dumps, no debugger of the same user.
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("prctl: %w", err)
	}
	cfg, err := config.Load(*file)
	if err != nil {
		return err
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: cfg.Log.Level}))
	slog.SetDefault(log)
	opt := daemon.Options{Version: version(), Log: log}
	if *check {
		opt.Dataplane = fake.New()
		if _, err := daemon.New(cfg, opt); err != nil {
			return err
		}
		fmt.Println("the configuration is good")
		return nil
	}

	dp, err := xfrm.New(cfg.CorePrefixes, cfg.Pool.CIDR, cfg.Dataplane.SharedHost)
	if err != nil {
		return fmt.Errorf("kernel IPsec: %w (segwd needs CAP_NET_ADMIN)", err)
	}
	defer dp.Close()
	opt.Dataplane, opt.SocketControl, opt.Ready = dp, xfrm.SocketControl, func() { notify("READY=1") }

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	context.AfterFunc(ctx, func() { notify("STOPPING=1") })
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	reload := make(chan struct{})
	go func() {
		for range hup {
			reload <- struct{}{}
		}
	}()
	opt.Reload = reload

	d, err := daemon.New(cfg, opt)
	if err != nil {
		return err
	}
	return d.Run(ctx)
}

// notify tells systemd about our state (Type=notify). Without systemd it does nothing.
func notify(state string) {
	path := os.Getenv("NOTIFY_SOCKET")
	if path == "" {
		return
	}
	c, err := net.DialTimeout("unixgram", path, time.Second)
	if err != nil {
		slog.Warn("cannot notify systemd", "err", err)
		return
	}
	defer c.Close()
	c.Write([]byte(state))
}

// release is the version number; scripts/release.sh sets it.
var release = "development"

// version is the version number and the git revision that Go puts into the binary.
func version() string {
	v, dirty := "unknown", ""
	if i, ok := debug.ReadBuildInfo(); ok {
		for _, s := range i.Settings {
			switch {
			case s.Key == "vcs.revision" && len(s.Value) >= 12:
				v = s.Value[:12]
			case s.Key == "vcs.modified" && s.Value == "true":
				dirty = "-modified"
			}
		}
	}
	return release + " (" + v + dirty + ")"
}
