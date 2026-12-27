package config

import (
	"crypto/x509"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/testpki"
)

const minimal = `{
  "identity": {"fqdn": "segw.operator.test", "cert": "segw.crt", "key": "segw.key"},
  "listen": {"address": "198.51.100.1"},
  "trust": {"henb_cas": ["ca.crt"]},
  "policy": {"allow": ["*.vendor.test"]},
  "pool": {"cidr": "10.200.0.0/24"},
  "core_prefixes": ["172.16.0.0/24"]
}`

func TestParse(t *testing.T) {
	c, err := Parse([]byte(minimal))
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen.IKEPort != 500 || !c.Policy.RequireCP || c.Lifetimes.IKEHard.D() != 8*time.Hour || c.Timers.RetransmitTries != 5 {
		t.Errorf("defaults missing: %+v", c)
	}
	// Every change must be refused, with a message that names the field.
	for _, tt := range []struct{ old, new, want string }{
		{`"listen": {`, `"lisen": {`, "lisen"},
		{`"listen": {`, `"timers": {"dpd_delay": 30}, "listen": {`, "duration"},
		{`"listen": {`, `"timers": {"dpd_delay": "-1s"}, "listen": {`, "dpd_delay"},
		{`"198.51.100.1"`, `"0.0.0.0"`, "listen.address"},
		{`"198.51.100.1"`, `"10.200.0.1"`, "pool.cidr contains"},
		{`["ca.crt"]`, `[]`, "henb_cas"},
		{`["*.vendor.test"]`, `[]`, "policy.allow"},
		{`["*.vendor.test"]`, `["[a"]`, "pattern"},
		{`"policy": {`, `"policy": {"x2_henbs": ["[a"], `, "x2_henbs"},
		{`"policy": {`, `"policy": {"x2_henbs": [""], `, "x2_henbs"},
		{`"policy": {`, `"policy": {"profiles": {"*": {"auth": "eap"}}, `, "profiles"},
		{`"172.16.0.0/24"`, `"10.200.0.128/25"`, "overlaps"},
		{`"172.16.0.0/24"`, `"172.16.0.1/24"`, "host bits"},
		{`"172.16.0.0/24"`, `"172.16.0.0/24", "172.16.0.0/16"`, "overlaps"},
		{`"10.200.0.0/24"}`, `"10.200.0.0/24", "static": {"a.vendor.test": "10.9.0.1"}}`, "outside"},
		{`"pool": {`, `"proposals": {"ike": ["3des-sha1-modp1024"]}, "pool": {`, "3des"},
		{`"pool": {`, `"proposals": {"esp": ["aes128gcm16-esn"]}, "pool": {`, "esn"},
		{`"pool": {`, `"proposals": {"pfs_groups": ["modp768"]}, "pool": {`, "modp768"},
		{`"pool": {`, `"lifetimes": {"child_hard_packets": 4294967296}, "pool": {`, "wrap"},
		{`"pool": {`, `"revocation": {"mode": "maybe"}, "pool": {`, "revocation.mode"},
		{`"pool": {`, `"revocation": {"use_cert_urls": false}, "pool": {`, "no source"},
		{`"pool": {`, `"revocation": {"crl_urls": ["ldap://x"]}, "pool": {`, "HTTP URL"},
		{`"pool": {`, `"dataplane": {"type": "dpdk"}, "pool": {`, "dataplane.type"},
		{`"pool": {`, `"api": {"listen": "0.0.0.0:9180"}, "pool": {`, "api.listen"},
		{`"pool": {`, `"log": {"level": "loud"}, "pool": {`, "loud"},
	} {
		if !strings.Contains(minimal, tt.old) {
			t.Fatalf("test is broken: %q", tt.old)
		}
		_, err := Parse([]byte(strings.Replace(minimal, tt.old, tt.new, 1)))
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: got %v, want an error with %q", tt.new, err, tt.want)
		}
	}
	if _, err := Parse([]byte(minimal + "{}")); err == nil {
		t.Error("accepted trailing data")
	}
}

func TestLoadCredentials(t *testing.T) {
	dir := t.TempDir()
	root := testpki.Issue(t, "operator-root", nil, true, nil)
	inter := testpki.Issue(t, "operator-int", root, true, nil)
	segw := testpki.Issue(t, "segw.operator.test", inter, false, nil)
	other := testpki.IssueRSA(t, "other.operator.test", 2048, root)
	crt, key := segw.WriteFiles(t, dir, "segw")
	interCrt, _ := inter.WriteFiles(t, dir, "inter")
	rootCrt, _ := root.WriteFiles(t, dir, "root")
	otherCrt, otherKey := other.WriteFiles(t, dir, "other")
	junk := filepath.Join(dir, "junk")
	os.WriteFile(junk, []byte("junk"), 0o600)

	for _, tt := range []struct {
		name string
		edit func(*Config)
		ok   bool
	}{
		{"good", func(*Config) {}, true},
		{"key of another certificate", func(c *Config) { c.Identity.Key = otherKey }, false},
		{"another name", func(c *Config) { c.Identity.FQDN = "x.operator.test" }, false},
		{"wrong intermediate", func(c *Config) { c.Identity.Chain = []string{otherCrt} }, false},
		{"CA file is no CA", func(c *Config) { c.Trust.HeNBCAs = []string{otherCrt} }, false},
		{"missing CA file", func(c *Config) { c.Trust.HeNBCAs = []string{dir + "/none"} }, false},
		{"junk certificate", func(c *Config) { c.Identity.Cert = junk }, false},
		{"junk key", func(c *Config) { c.Identity.Key = junk }, false},
	} {
		c, err := Parse([]byte(minimal))
		if err != nil {
			t.Fatal(err)
		}
		c.Identity.Cert, c.Identity.Key, c.Identity.Chain, c.Trust.HeNBCAs = crt, key, []string{interCrt}, []string{rootCrt}
		tt.edit(c)
		if cr, err := c.LoadCredentials(time.Now()); (err == nil) != tt.ok || (tt.ok && (len(cr.Certs) != 2 || len(cr.Roots) != 1)) {
			t.Errorf("%s: %v", tt.name, err)
		}
	}

	// Without DNS the SeGW is known by its address, which the certificate must then contain.
	for _, addr := range []string{"198.51.100.1", "198.51.100.2"} {
		c, err := Parse([]byte(minimal))
		if err != nil {
			t.Fatal(err)
		}
		byAddr := testpki.Issue(t, "198.51.100.1", root, false, func(x *x509.Certificate) {
			x.DNSNames, x.IPAddresses = nil, []net.IP{net.ParseIP("198.51.100.1")}
		})
		c.Identity.Cert, c.Identity.Key = byAddr.WriteFiles(t, dir, "byaddr")
		c.Identity.IDType, c.Identity.FQDN, c.Listen.Address = "ipv4", "", netip.MustParseAddr(addr)
		c.Trust.HeNBCAs = []string{rootCrt}
		if err := c.check(); err != nil {
			t.Error(err)
		}
		if _, err := c.LoadCredentials(time.Now()); (err == nil) != (addr == "198.51.100.1") {
			t.Errorf("identity %s: %v", addr, err)
		}
	}

	c, _ := Parse([]byte(minimal))
	c.Identity.Cert, c.Identity.Key, c.Trust.HeNBCAs = crt, key, []string{rootCrt}
	if _, err := c.LoadCredentials(time.Now().Add(100 * 24 * time.Hour)); err == nil {
		t.Error("accepted an expired certificate")
	}
}

// TestExample keeps deploy/segwd.json in step with the code, defaults included.
func TestExample(t *testing.T) {
	c, err := Load("../../deploy/segwd.json")
	if err != nil {
		t.Fatal(err)
	}
	d := Default()
	if !reflect.DeepEqual(c.Timers, d.Timers) || !reflect.DeepEqual(c.DoS, d.DoS) || !reflect.DeepEqual(c.Lifetimes, d.Lifetimes) ||
		!reflect.DeepEqual(c.Proposals, d.Proposals) {
		t.Error("the example shows other values than the defaults")
	}
}
