// Command ikepeer plays a badly behaved HeNB against a SeGW: it sends what strongSwan refuses
// to send, and checks that the SeGW refuses it (PLAN.md §12.3). Test equipment for the lab.
//
//	ikepeer -pki lab/pki list           names of the cases
//	ikepeer -pki lab/pki all            run every case; exit code 1 if one fails
//	ikepeer -pki lab/pki N7 N10         run some of them
//	ikepeer -pki lab/pki flood          IKE_SA_INIT flood (see -rate, -time)
//	ikepeer -pki lab/pki many           connect many HeNBs at once (see -n)
package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/message"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/peer"
)

type lab struct {
	pki    string
	server netip.Addr
}

func (l lab) pem(name string) []byte {
	b, err := os.ReadFile(filepath.Join(l.pki, name))
	if err != nil {
		fatal(err)
	}
	p, _ := pem.Decode(b)
	if p == nil {
		fatal(fmt.Errorf("%s is not a PEM file", name))
	}
	return p.Bytes
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "ikepeer:", err)
	os.Exit(1)
}

func (l lab) key(name string) crypto.Signer {
	k, err := x509.ParsePKCS8PrivateKey(l.pem(name + ".key"))
	if err != nil {
		fatal(err)
	}
	return k.(crypto.Signer)
}

// config is a correct HeNB with the certificate name and the given intermediates.
func (l lab) config(name string, chain ...string) peer.Config {
	c := peer.Config{Server: l.server, IKEPort: 500, NATTPort: 4500, NAT: true, Identity: name + ".vendor.test",
		Key: l.key(name), Certs: [][]byte{l.pem(name + ".crt")}, Fragment: 1200, Timeout: 8 * time.Second}
	for _, i := range chain {
		c.Certs = append(c.Certs, l.pem(i+".crt"))
	}
	root, err := x509.ParseCertificate(l.pem("operator-root.crt"))
	if err != nil {
		fatal(err)
	}
	c.Roots = []*x509.Certificate{root}
	return c
}

type testCase struct {
	id, what string
	want     message.NotifyType // 0 = must succeed
	make     func(l lab) peer.Config
}

// each calls f for every payload of type T in the IKE_AUTH request.
func each[T message.Payload](c *peer.Config, f func(T)) {
	c.EditAuth = func(ps []message.Payload) []message.Payload {
		for _, p := range ps {
			if q, ok := p.(T); ok {
				f(q)
			}
		}
		return ps
	}
}

func good(l lab) peer.Config { return l.config("henb-0001", "vendor-int") }

var cases = []testCase{
	{"ok", "a correct HeNB", 0, good},
	{"N1", "pre-shared key", message.NotifyAuthenticationFailed, func(l lab) peer.Config {
		c := good(l)
		each(&c, func(a *message.Auth) { a.Method, a.Data = message.AuthSharedKeyMIC, make([]byte, 32) })
		return c
	}},
	{"N2", "certificate from an unknown CA", message.NotifyAuthenticationFailed, func(l lab) peer.Config { return l.config("henb-unknownca") }},
	{"N3a", "expired certificate", message.NotifyAuthenticationFailed, func(l lab) peer.Config { return l.config("henb-expired", "vendor-int") }},
	{"N3b", "certificate not valid yet", message.NotifyAuthenticationFailed, func(l lab) peer.Config { return l.config("henb-notyet", "vendor-int") }},
	{"N4", "IDi is not the SAN of the certificate", message.NotifyAuthenticationFailed, func(l lab) peer.Config { return l.config("henb-wrongsan", "vendor-int") }},
	{"N5", "IDi is not an FQDN", message.NotifyAuthenticationFailed, func(l lab) peer.Config {
		c := good(l)
		each(&c, func(i *message.ID) { i.IDType = message.IDRFC822Addr })
		return c
	}},
	{"N6", "more than 4 certificates", message.NotifyAuthenticationFailed, func(l lab) peer.Config {
		return l.config("henb-longchain", "long-int-4", "long-int-3", "long-int-2", "long-int-1")
	}},
	{"N6b", "issuer is not a CA", message.NotifyAuthenticationFailed, func(l lab) peer.Config { return l.config("henb-badca", "not-a-ca", "vendor-int") }},
	{"N7", "AUTH signed with another key", message.NotifyAuthenticationFailed, func(l lab) peer.Config {
		c := good(l)
		c.Key = l.key("henb-wrongsan")
		return c
	}},
	{"N10", "no request for an inner address", message.NotifyFailedCPRequired, func(l lab) peer.Config {
		c := good(l)
		c.EditAuth = func(ps []message.Payload) (out []message.Payload) {
			for _, p := range ps {
				if p.Type() != message.PayloadCP {
					out = append(out, p)
				}
			}
			return out
		}
		return c
	}},
	{"N11a", "unacceptable IKE proposal", message.NotifyNoProposalChosen, func(l lab) peer.Config {
		c := good(l)
		c.IKE = "aes256-sha256-prfsha512-modp2048"
		return c
	}},
	{"N11b", "unacceptable ESP proposal", message.NotifyNoProposalChosen, func(l lab) peer.Config {
		c := good(l)
		c.ESP = "aes256-sha256-noesn"
		return c
	}},
	{"N12", "KE payload for another group, then the right one", 0, func(l lab) peer.Config {
		c := good(l)
		c.KEGroup = message.KEModp2048
		return c
	}},
	{"N13", "traffic selectors outside of the core", message.NotifyTSUnacceptable, func(l lab) peer.Config {
		c := good(l)
		each(&c, func(t *message.TS) {
			if !t.Initiator {
				t.Selectors[0].StartAddr, t.Selectors[0].EndAddr = netip.MustParseAddr("8.8.8.0"), netip.MustParseAddr("8.8.8.255")
			}
		})
		return c
	}},
}

func (l lab) run(t testCase) error {
	c, err := peer.New(t.make(l))
	if err != nil {
		return err
	}
	defer c.Close()
	ctx := context.Background()
	err = c.Connect(ctx)
	if t.want == 0 {
		if err != nil {
			return err
		}
		return c.Delete(ctx)
	}
	var n *peer.NotifyError
	if errors.As(err, &n) && n.Type == t.want {
		return nil
	}
	if err == nil {
		c.Delete(ctx)
		return errors.New("the SeGW accepted it")
	}
	return fmt.Errorf("got %w, want %v", err, t.want)
}

// flood sends IKE_SA_INIT requests from a new "HeNB" each time and never continues.
func (l lab) flood(rate int, d time.Duration) error {
	c, err := peer.New(good(l))
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.Init(context.Background()); err != nil {
		return err
	}
	req, sent := c.FirstRequest, 0
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for end := time.Now().Add(d); time.Now().Before(end); <-tick.C {
		for range max(rate/100, 1) {
			rand.Read(req[:8]) // another initiator SPI
			if c.SendRaw(req, false) == nil {
				sent++
			}
		}
	}
	fmt.Printf("sent %d requests in %v\n", sent, d)
	return nil
}

// many connects n HeNBs, each with its own certificate, checks that all inner addresses
// differ, rekeys every Child SA, and disconnects.
func (l lab) many(n int) error {
	ca, err := x509.ParseCertificate(l.pem("vendor-int.crt"))
	if err != nil {
		return err
	}
	caKey, clients := l.key("vendor-int"), make([]*peer.Client, n)
	for i := range clients {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return err
		}
		name := fmt.Sprintf("many-%04d.vendor.test", i)
		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber: big.NewInt(int64(1_000_000 + i)), DNSNames: []string{name}, KeyUsage: x509.KeyUsageDigitalSignature,
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		}, ca, key.Public(), caKey)
		if err != nil {
			return err
		}
		c := good(l)
		c.Identity, c.Key, c.Certs, c.Timeout = name, key, [][]byte{der, ca.Raw}, 20*time.Second
		if clients[i], err = peer.New(c); err != nil {
			return err
		}
		defer clients[i].Close()
	}
	all := func(what string, f func(*peer.Client) error) error {
		begin, slots, errs := time.Now(), make(chan struct{}, 32), make(chan error, n)
		for _, c := range clients {
			go func() {
				slots <- struct{}{}
				err := f(c)
				<-slots
				errs <- err
			}()
		}
		failed := 0
		for range n {
			if err := <-errs; err != nil {
				failed++
				if failed <= 3 {
					fmt.Printf("%s: %v\n", what, err)
				}
			}
		}
		d := time.Since(begin)
		fmt.Printf("%s: %d of %d in %v, %.0f per second\n", what, n-failed, n, d.Round(time.Millisecond), float64(n)/d.Seconds())
		if failed > 0 {
			return fmt.Errorf("%s: %d failed", what, failed)
		}
		return nil
	}
	ctx := context.Background()
	if err := all("connect", func(c *peer.Client) error { return c.Connect(ctx) }); err != nil {
		return err
	}
	seen := map[netip.Addr]bool{}
	for _, c := range clients {
		seen[c.Inner] = true
	}
	if len(seen) != n {
		return fmt.Errorf("only %d different inner addresses", len(seen))
	}
	return errors.Join(
		all("rekey", func(c *peer.Client) error {
			old := c.Child.In
			if err := c.RekeyChild(ctx, message.KEECP256); err != nil {
				return err
			}
			_, err := c.DeleteChild(ctx, old)
			return err
		}),
		all("disconnect", func(c *peer.Client) error { return c.Delete(ctx) }))
}

func main() {
	var l lab
	flag.StringVar(&l.pki, "pki", "lab/pki", "folder made by cmd/mkpki")
	server := flag.String("server", "198.51.100.1", "address of the SeGW")
	rate := flag.Int("rate", 5000, "flood: requests per second")
	n := flag.Int("n", 200, "many: number of HeNBs")
	d := flag.Duration("time", 5*time.Second, "flood: duration")
	flag.Parse()
	var err error
	if l.server, err = netip.ParseAddr(*server); err != nil {
		fatal(err)
	}
	args := flag.Args()
	if len(args) == 0 {
		flag.Usage()
		os.Exit(2)
	}
	if args[0] == "flood" {
		if err := l.flood(*rate, *d); err != nil {
			fatal(err)
		}
		return
	}
	if args[0] == "many" {
		if err := l.many(*n); err != nil {
			fatal(err)
		}
		return
	}
	failed, ran := 0, 0
	for _, t := range cases {
		if args[0] == "list" {
			fmt.Printf("%-5s %s\n", t.id, t.what)
			ran++
			continue
		}
		match := args[0] == "all"
		for _, a := range args {
			match = match || strings.EqualFold(a, t.id)
		}
		if !match {
			continue
		}
		ran++
		if err := l.run(t); err != nil {
			failed++
			fmt.Printf("FAIL  %-5s %s: %v\n", t.id, t.what, err)
			continue
		}
		result := "accepted"
		if t.want != 0 {
			result = "refused with " + t.want.String()
		}
		fmt.Printf("ok    %-5s %s: %s\n", t.id, t.what, result)
	}
	if ran == 0 {
		fatal(fmt.Errorf("no such case: %v", args))
	}
	if failed > 0 {
		os.Exit(1)
	}
}
