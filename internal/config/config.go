// Package config reads the JSON configuration of segwd (ARCHITECTURE.md §6.12). It is strict:
// an unknown field, a bad value or a missing file stops the start, because a gateway that
// runs with half of its policy is worse than one that doesn't run.
package config

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/auth/revoke"
	ikecrypto "github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/crypto"
)

// Duration is a time.Duration written as a string such as "30s" or "2h".
type Duration time.Duration

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("a duration must be a string such as \"30s\", not %s", b)
	}
	v, err := time.ParseDuration(s)
	*d = Duration(v)
	return err
}

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(d).String()) }

// D converts to a time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

// Config is the file. Fields that are missing keep the value from Default.
type Config struct {
	Identity struct {
		IDType string   `json:"id_type"` // "fqdn" or "ipv4"
		FQDN   string   `json:"fqdn"`
		Cert   string   `json:"cert"`
		Chain  []string `json:"chain"` // intermediates, nearest first
		Key    string   `json:"key"`
	} `json:"identity"`
	Listen struct {
		Address  netip.Addr `json:"address"`
		IKEPort  uint16     `json:"ike_port"`
		NATTPort uint16     `json:"natt_port"`
	} `json:"listen"`
	Trust struct {
		HeNBCAs      []string `json:"henb_cas"`
		MaxPeerCerts int      `json:"max_peer_certs"`
	} `json:"trust"`
	Policy struct {
		Allow         []string `json:"allow"`
		AllowlistFile string   `json:"allowlist_file"` // "" = every authenticated HeNB may connect
		DenyFile      string   `json:"deny_file"`
		// X2HeNBs may exchange X2 traffic with each other through the SeGW, for handovers
		// (identity patterns like in Allow). Empty: every HeNB reaches only the core.
		X2HeNBs    []string           `json:"x2_henbs"`
		RequireCP  bool               `json:"require_cp"`
		RequirePFS bool               `json:"require_pfs"`
		AllowSHA1  bool               `json:"allow_rsa_sha1_auth"`
		Profiles   map[string]Profile `json:"profiles"`
	} `json:"policy"`
	Proposals struct {
		IKE       []string `json:"ike"`
		ESP       []string `json:"esp"`
		PFSGroups []string `json:"pfs_groups"`
	} `json:"proposals"`
	Lifetimes struct {
		ChildHard        Duration `json:"child_hard"`
		ChildHardPackets uint64   `json:"child_hard_packets"`
		ChildHardBytes   uint64   `json:"child_hard_bytes"`
		IKEHard          Duration `json:"ike_hard"`
		Reauth           Duration `json:"reauth"` // "0s" = never
	} `json:"lifetimes"`
	Pool struct {
		CIDR     netip.Prefix          `json:"cidr"`
		HoldTime Duration              `json:"hold_time"`
		Static   map[string]netip.Addr `json:"static"`
		DNS      []netip.Addr          `json:"dns"`
	} `json:"pool"`
	CorePrefixes []netip.Prefix `json:"core_prefixes"`
	Revocation   struct {
		Mode        revoke.Mode `json:"mode"`
		Strict      bool        `json:"strict"`
		UseCertURLs bool        `json:"use_cert_urls"`
		CRLURLs     []string    `json:"crl_urls"`
		OCSPURL     string      `json:"ocsp_url"`
		HTTPTimeout Duration    `json:"http_timeout"`
		Refresh     Duration    `json:"refresh"`
	} `json:"revocation"`
	Dataplane struct {
		Type       string   `json:"type"`
		DPDKSocket string   `json:"dpdk_socket"`
		Heartbeat  Duration `json:"heartbeat"`
		// SharedHost: other programs on this machine forward packets to the core too, such as
		// OpenVPN. Without it, only HeNBs reach core_prefixes through this machine.
		SharedHost bool `json:"shared_host"`
	} `json:"dataplane"`
	DoS struct {
		CookieThreshold   int      `json:"cookie_threshold"`
		CookieThresholdIP int      `json:"cookie_threshold_ip"`
		HalfOpenTimeout   Duration `json:"half_open_timeout"`
		MaxHalfOpen       int      `json:"max_half_open"`
		MaxSessions       int      `json:"max_sessions"`
		InitRate          int      `json:"init_rate"`
	} `json:"dos"`
	Timers struct {
		DPDDelay        Duration `json:"dpd_delay"`
		RetransmitWait  Duration `json:"retransmit_timeout"`
		RetransmitBase  float64  `json:"retransmit_base"`
		RetransmitTries int      `json:"retransmit_tries"`
		RekeyOverlap    Duration `json:"rekey_overlap"`
		SwitchDelay     Duration `json:"switch_delay"`
		FragmentSize    int      `json:"fragment_size"`
	} `json:"timers"`
	API struct {
		Listen string `json:"listen"` // "127.0.0.1:9180", "unix:/run/segw/api.sock", or "" for none
	} `json:"api"`
	Log struct {
		Level      slog.Level `json:"level"`
		KeylogFile string     `json:"keylog_file"` // a directory; works only in builds with -tags keylog
	} `json:"log"`
}

// Profile is the authentication a group of HeNBs uses. Only "device" exists in v1.
type Profile struct {
	Auth string `json:"auth"`
}

// Default returns the values of ARCHITECTURE.md §6.10 to §6.12.
func Default() *Config {
	c := &Config{}
	c.Identity.IDType = "fqdn"
	c.Listen.IKEPort, c.Listen.NATTPort = 500, 4500
	c.Trust.MaxPeerCerts = 4
	c.Policy.RequireCP = true
	c.Proposals.IKE = []string{"aes128gcm16-prfsha256-ecp256", "aes128gcm16-prfsha256-x25519"}
	c.Proposals.ESP = []string{"aes128gcm16-noesn"}
	c.Proposals.PFSGroups = []string{"ecp256", "x25519"}
	c.Lifetimes.ChildHard, c.Lifetimes.IKEHard = Duration(2*time.Hour), Duration(8*time.Hour)
	c.Lifetimes.Reauth = Duration(24 * time.Hour)
	c.Lifetimes.ChildHardPackets = 0xFFFF0000
	c.Pool.HoldTime = Duration(10 * time.Minute)
	c.Revocation.Mode, c.Revocation.Strict, c.Revocation.UseCertURLs = revoke.Both, true, true
	c.Revocation.HTTPTimeout, c.Revocation.Refresh = Duration(5*time.Second), Duration(time.Hour)
	c.Dataplane.Type, c.Dataplane.Heartbeat = "xfrm", Duration(time.Second)
	c.DoS.CookieThreshold, c.DoS.CookieThresholdIP, c.DoS.HalfOpenTimeout = 30, 3, Duration(30*time.Second)
	c.DoS.MaxHalfOpen, c.DoS.MaxSessions, c.DoS.InitRate = 5000, 10000, 10
	c.Timers.DPDDelay, c.Timers.RetransmitWait = Duration(30*time.Second), Duration(4*time.Second)
	c.Timers.RetransmitBase, c.Timers.RetransmitTries = 1.8, 5
	c.Timers.RekeyOverlap, c.Timers.SwitchDelay = Duration(time.Minute), Duration(5*time.Second)
	c.Timers.FragmentSize = 1280
	c.API.Listen = "127.0.0.1:9180"
	return c
}

// Load reads and checks a configuration file.
func Load(file string) (*Config, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	c, err := Parse(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return c, nil
}

// Parse reads and checks a configuration.
func Parse(b []byte) (*Config, error) {
	c := Default()
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(c); err != nil {
		return nil, err
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("data after the configuration object")
	}
	return c, c.check()
}

// check reports every problem at once, not only the first.
func (c *Config) check() error {
	var errs []error
	bad := func(cond bool, format string, args ...any) {
		if cond {
			errs = append(errs, fmt.Errorf(format, args...))
		}
	}
	bad(c.Identity.IDType != "fqdn" && c.Identity.IDType != "ipv4", "identity.id_type: %q is neither fqdn nor ipv4", c.Identity.IDType)
	bad(c.Identity.IDType == "fqdn" && c.Identity.FQDN == "", "identity.fqdn is missing")
	bad(c.Identity.Cert == "" || c.Identity.Key == "", "identity.cert and identity.key are required")
	bad(!c.Listen.Address.Is4() || c.Listen.Address.IsUnspecified(), "listen.address must be one IPv4 address of this machine")
	bad(c.Listen.IKEPort == 0 || c.Listen.NATTPort == 0 || c.Listen.IKEPort == c.Listen.NATTPort, "listen: two different ports are required")
	bad(len(c.Trust.HeNBCAs) == 0, "trust.henb_cas is empty: no HeNB could connect")
	bad(c.Trust.MaxPeerCerts < 1, "trust.max_peer_certs must be at least 1")
	bad(len(c.Policy.Allow) == 0, "policy.allow is empty: no HeNB could connect")
	for _, p := range c.Policy.Allow {
		_, err := path.Match(p, "x")
		bad(err != nil, "policy.allow: bad pattern %q", p)
	}
	for _, p := range c.Policy.X2HeNBs {
		_, err := path.Match(p, "x")
		bad(err != nil || p == "", "policy.x2_henbs: bad pattern %q", p)
	}
	for name, p := range c.Policy.Profiles {
		bad(name != "*" || p.Auth != "device", "policy.profiles: only {\"*\": {\"auth\": \"device\"}} is supported")
	}
	bad(len(c.Proposals.IKE) == 0 || len(c.Proposals.ESP) == 0, "proposals.ike and proposals.esp must not be empty")
	_, _, _, err := c.Suites()
	bad(err != nil, "%w", err)
	bad(c.Policy.RequirePFS && len(c.Proposals.PFSGroups) == 0, "policy.require_pfs needs proposals.pfs_groups")

	bad(c.Lifetimes.ChildHardPackets == 0 || c.Lifetimes.ChildHardPackets >= 1<<32,
		"lifetimes.child_hard_packets must be between 1 and 2^32-1, because the sequence number must not wrap")
	bad(c.Lifetimes.Reauth != 0 && c.Lifetimes.Reauth.D() < time.Second, "lifetimes.reauth is too short")
	for name, d := range map[string]Duration{
		"lifetimes.child_hard": c.Lifetimes.ChildHard, "lifetimes.ike_hard": c.Lifetimes.IKEHard,
		"dos.half_open_timeout": c.DoS.HalfOpenTimeout, "timers.dpd_delay": c.Timers.DPDDelay,
		"timers.retransmit_timeout": c.Timers.RetransmitWait, "timers.rekey_overlap": c.Timers.RekeyOverlap,
		"timers.switch_delay": c.Timers.SwitchDelay, "revocation.http_timeout": c.Revocation.HTTPTimeout,
		"revocation.refresh": c.Revocation.Refresh,
	} {
		bad(d <= 0, "%s must be positive", name)
	}
	bad(c.Pool.HoldTime < 0, "pool.hold_time must not be negative")
	bad(c.Timers.RetransmitBase < 1 || c.Timers.RetransmitTries < 0, "timers: retransmit_base must be at least 1, retransmit_tries not negative")
	bad(c.Timers.FragmentSize < 576 || c.Timers.FragmentSize > 1500, "timers.fragment_size must be between 576 and 1500")
	bad(c.DoS.MaxHalfOpen < 1 || c.DoS.MaxSessions < 1 || c.DoS.InitRate < 1 || c.DoS.CookieThreshold < 0 || c.DoS.CookieThresholdIP < 0,
		"dos: the limits must be positive")

	poolOK := c.Pool.CIDR.IsValid() && c.Pool.CIDR.Addr().Is4() && c.Pool.CIDR.Bits() <= 30
	bad(!poolOK, "pool.cidr must be an IPv4 prefix of at most /30")
	bad(len(c.CorePrefixes) == 0, "core_prefixes is empty")
	for i, p := range c.CorePrefixes {
		bad(!p.IsValid() || !p.Addr().Is4(), "core_prefixes: %v is not IPv4", p)
		bad(p != p.Masked(), "core_prefixes: %v has host bits set", p)
		bad(poolOK && p.Overlaps(c.Pool.CIDR), "core_prefixes: %v overlaps with pool.cidr", p)
		bad(p.Contains(c.Listen.Address), "core_prefixes: %v contains listen.address", p)
		for _, q := range c.CorePrefixes[:i] {
			bad(p.Overlaps(q), "core_prefixes: %v overlaps with %v", p, q)
		}
	}
	bad(poolOK && c.Pool.CIDR.Contains(c.Listen.Address), "pool.cidr contains listen.address")
	for id, a := range c.Pool.Static {
		bad(poolOK && !c.Pool.CIDR.Contains(a), "pool.static: %v of %s is outside of pool.cidr", a, id)
		bad(id != strings.ToLower(id), "pool.static: write %s in lower case", id)
	}
	for _, a := range c.Pool.DNS {
		bad(!a.Is4(), "pool.dns: %v is not IPv4", a)
	}

	bad(!slices.Contains([]revoke.Mode{revoke.None, revoke.CRL, revoke.OCSP, revoke.Both}, c.Revocation.Mode),
		"revocation.mode: %q is not one of none, crl, ocsp, both", c.Revocation.Mode)
	bad(c.Revocation.Mode != revoke.None && c.Revocation.Strict && !c.Revocation.UseCertURLs &&
		len(c.Revocation.CRLURLs) == 0 && c.Revocation.OCSPURL == "", "revocation: strict, but there is no source to ask")
	for _, u := range append(slices.Clone(c.Revocation.CRLURLs), c.Revocation.OCSPURL) {
		bad(u != "" && !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://"), "revocation: %q is not an HTTP URL", u)
	}
	bad(c.Dataplane.Type != "xfrm", "dataplane.type: only \"xfrm\" is supported, not %q", c.Dataplane.Type)

	if l := c.API.Listen; l != "" && !strings.HasPrefix(l, "unix:/") {
		host, _, err := net.SplitHostPort(l)
		ip, ipErr := netip.ParseAddr(host)
		// The API has no login, so it must not be reachable from other machines.
		bad(err != nil || ipErr != nil || !ip.IsLoopback(), "api.listen: %q is neither a loopback address with a port nor unix:/path", l)
	}
	return errors.Join(errs...)
}

// Suites parses the proposal strings.
func (c *Config) Suites() (ike []ikecrypto.Suite, esp []ikecrypto.ESPSuite, groups []uint16, err error) {
	var errs []error
	for _, s := range c.Proposals.IKE {
		v, err := ikecrypto.ParseSuite(s)
		ike, errs = append(ike, v), append(errs, err)
	}
	for _, s := range c.Proposals.ESP {
		v, err := ikecrypto.ParseESPSuite(s)
		esp, errs = append(esp, v), append(errs, err)
	}
	for _, s := range c.Proposals.PFSGroups {
		v, err := ikecrypto.ParseGroup(s)
		groups, errs = append(groups, v), append(errs, err)
	}
	return ike, esp, groups, errors.Join(errs...)
}

// Credentials are the certificates and the key the configuration names.
type Credentials struct {
	Certs []*x509.Certificate // our own, then its intermediates
	Key   crypto.Signer
	Roots []*x509.Certificate // the HeNB CAs
}

// LoadCredentials reads the files and checks that they fit together.
func (c *Config) LoadCredentials(now time.Time) (*Credentials, error) {
	out := &Credentials{}
	for _, f := range append([]string{c.Identity.Cert}, c.Identity.Chain...) {
		certs, err := readCerts(f)
		if err != nil {
			return nil, err
		}
		out.Certs = append(out.Certs, certs...)
	}
	for _, f := range c.Trust.HeNBCAs {
		certs, err := readCerts(f)
		if err != nil {
			return nil, err
		}
		for _, x := range certs {
			if !x.IsCA {
				return nil, fmt.Errorf("%s: %s is not a CA certificate", f, x.Subject)
			}
		}
		out.Roots = append(out.Roots, certs...)
	}

	b, err := os.ReadFile(c.Identity.Key)
	if err != nil {
		return nil, err
	}
	if out.Key, err = parseKey(b); err != nil {
		return nil, fmt.Errorf("%s: %w", c.Identity.Key, err)
	}
	leaf := out.Certs[0]
	pub, ok := out.Key.Public().(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !pub.Equal(leaf.PublicKey) {
		return nil, fmt.Errorf("%s doesn't belong to %s", c.Identity.Key, c.Identity.Cert)
	}
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return nil, fmt.Errorf("%s is valid from %v to %v only", c.Identity.Cert, leaf.NotBefore, leaf.NotAfter)
	}
	name := c.Identity.FQDN
	if c.Identity.IDType == "ipv4" {
		name = c.Listen.Address.String()
	}
	if err := leaf.VerifyHostname(name); err != nil { // the HeNB will check the same
		return nil, fmt.Errorf("%s: %w", c.Identity.Cert, err)
	}
	for i := 1; i < len(out.Certs); i++ {
		if err := out.Certs[i-1].CheckSignatureFrom(out.Certs[i]); err != nil {
			return nil, fmt.Errorf("identity.chain: %s did not issue %s: %w", out.Certs[i].Subject, out.Certs[i-1].Subject, err)
		}
	}
	return out, nil
}

func readCerts(file string) ([]*x509.Certificate, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var out []*x509.Certificate
	for {
		var block *pem.Block
		if block, b = pem.Decode(b); block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		x, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		out = append(out, x)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no certificate in it", file)
	}
	return out, nil
}

func parseKey(b []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, errors.New("not a PEM file")
	}
	var key any
	var err error
	switch block.Type {
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(block.Bytes)
	default:
		return nil, fmt.Errorf("unsupported PEM block %q", block.Type)
	}
	if err != nil {
		return nil, err
	}
	s, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("a %T can't sign", key)
	}
	return s, nil
}
