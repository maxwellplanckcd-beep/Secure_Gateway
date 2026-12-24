package daemon

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/config"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/dataplane"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/dataplane/fake"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/message"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/peer"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/testpki"
)

func freePort(t *testing.T) int {
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port
}

// TestDaemon runs a complete segwd, except for the kernel: configuration file, IKE, CRL and
// OCSP, API, metrics, deny list.
func TestDaemon(t *testing.T) {
	dir := t.TempDir()
	operator := testpki.Issue(t, "operator-root", nil, true, nil)
	vendor := testpki.Issue(t, "vendor-root", nil, true, nil)
	segw := testpki.Issue(t, "segw.operator.test", operator, false, nil)
	crt, key := segw.WriteFiles(t, dir, "segw")
	ca, _ := vendor.WriteFiles(t, dir, "vendor")
	srv := testpki.NewServer(t, vendor)
	srv.SetCRL(testpki.CRL(t, vendor, time.Now().Add(time.Hour)))
	ike, natt := freePort(t), freePort(t)

	b, _ := json.Marshal(map[string]any{
		"identity":      map[string]any{"fqdn": "segw.operator.test", "cert": crt, "key": key},
		"listen":        map[string]any{"address": "127.0.0.1", "ike_port": ike, "natt_port": natt},
		"trust":         map[string]any{"henb_cas": []string{ca}},
		"policy":        map[string]any{"allow": []string{"*.vendor.test"}, "deny_file": dir + "/deny.txt"},
		"pool":          map[string]any{"cidr": "10.200.0.0/24", "static": map[string]string{"a.vendor.test": "10.200.0.10"}},
		"core_prefixes": []string{"172.16.0.0/24"},
		"revocation":    map[string]any{"crl_urls": []string{srv.URL + "/crl"}, "ocsp_url": srv.URL + "/ocsp", "refresh": "200ms"},
		"api":           map[string]any{"listen": "unix:" + dir + "/api.sock"},
	})
	file := filepath.Join(dir, "segwd.json")
	os.WriteFile(file, b, 0o600)
	cfg, err := config.Load(file)
	if err != nil {
		t.Fatal(err)
	}

	dp, ready, reload := fake.New(), make(chan struct{}), make(chan struct{})
	d, err := New(cfg, Options{Dataplane: dp, Version: "test", Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Ready: func() { close(ready) }, Reload: reload})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ended := make(chan error, 1)
	go func() { ended <- d.Run(ctx) }()
	select {
	case <-ready:
	case err := <-ended:
		t.Fatal(err)
	}

	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", dir+"/api.sock")
	}}}
	call := func(method, path string, code int) string {
		t.Helper()
		req, _ := http.NewRequest(method, "http://segwd"+path, nil)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != code {
			t.Errorf("%s %s: %d %s", method, path, resp.StatusCode, body)
		}
		return string(body)
	}
	if fi, err := os.Stat(dir + "/api.sock"); err != nil || fi.Mode().Perm()&0o007 != 0 {
		t.Errorf("API socket: %v, %v", fi.Mode(), err)
	}
	henb := func(id *testpki.ID) *peer.Client {
		t.Helper()
		c, err := peer.New(peer.Config{Server: netip.MustParseAddr("127.0.0.1"), IKEPort: uint16(ike), NATTPort: uint16(natt),
			Local: "127.0.0.1", Identity: id.Cert.DNSNames[0], Key: id.Key, Certs: [][]byte{id.Cert.Raw},
			Roots: []*x509.Certificate{operator.Cert}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Close)
		return c
	}
	refused := func(what string, err error) {
		t.Helper()
		var n *peer.NotifyError
		if !errors.As(err, &n) || n.Type != message.NotifyAuthenticationFailed {
			t.Errorf("%s: %v", what, err)
		}
	}
	gone := func(what string, c *peer.Client) {
		t.Helper()
		select {
		case <-c.Closed():
		case <-time.After(3 * time.Second):
			t.Fatalf("%s: the session was not ended", what)
		}
	}

	a := testpki.Issue(t, "a.vendor.test", vendor, false, nil)
	b2 := testpki.Issue(t, "b.vendor.test", vendor, false, nil)
	srv.SetOCSP(a, ocsp.Response{Status: ocsp.Good})
	srv.SetOCSP(b2, ocsp.Response{Status: ocsp.Good})
	c := henb(a)
	if err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	if c.Inner.String() != "10.200.0.10" || c.AuthLifetime != 24*time.Hour {
		t.Errorf("inner %v, lifetime %v", c.Inner, c.AuthLifetime)
	}
	if s := call("GET", "/v1/bindings/10.200.0.10", 200); !strings.Contains(s, "a.vendor.test") {
		t.Error(s)
	}
	m := call("GET", "/metrics", 200)
	for _, want := range []string{"segw_ike_sa_active 1", `segw_ike_auth_total{result="ok"} 1`, "segw_pool_used 1",
		`segw_revocation_checks_total{method="crl",result="good"}`, `segw_revocation_checks_total{method="ocsp",result="good"}`,
		"segw_keylog_enabled 0", "segw_dataplane_ready 1", "segw_cert_expiry_seconds"} {
		if !strings.Contains(m, want) {
			t.Errorf("no %q in the metrics", want)
		}
	}

	call("DELETE", "/v1/sessions/a.vendor.test", 204)
	gone("admin kick", c)

	call("PUT", "/v1/deny/a.vendor.test", 204)
	refused("denied", henb(a).Connect(ctx))
	call("DELETE", "/v1/deny/a.vendor.test", 204)
	c = henb(a)
	if err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(dir+"/deny.txt", []byte("a.vendor.test\n"), 0o600)
	reload <- struct{}{}
	gone("deny file", c)

	// N8 while connected: the next re-check sees the new CRL.
	c = henb(b2)
	if err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	srv.SetCRL(testpki.CRL(t, vendor, time.Now().Add(time.Hour), b2))
	gone("revoked", c)
	refused("revoked", henb(b2).Connect(ctx))

	cancel()
	select {
	case err := <-ended:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("doesn't stop")
	}
	if n := len(dp.SAs(dataplane.In)); n != 0 {
		t.Errorf("%d SAs left", n)
	}
}

func TestPortInUse(t *testing.T) {
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	dir := t.TempDir()
	ca := testpki.Issue(t, "root", nil, true, nil)
	crt, key := testpki.Issue(t, "segw.test", ca, false, nil).WriteFiles(t, dir, "segw")
	root, _ := ca.WriteFiles(t, dir, "root")
	cfg, err := config.Parse(fmt.Appendf(nil, `{"identity": {"fqdn": "segw.test", "cert": %q, "key": %q},
		"listen": {"address": "127.0.0.1", "ike_port": %d}, "trust": {"henb_cas": [%q]}, "policy": {"allow": ["*"]},
		"pool": {"cidr": "10.200.0.0/24"}, "core_prefixes": ["172.16.0.0/24"], "api": {"listen": ""}}`,
		crt, key, c.LocalAddr().(*net.UDPAddr).Port, root))
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(cfg, Options{Dataplane: fake.New(), Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Run(t.Context()); err == nil {
		t.Error("no error although the port is taken")
	}
}
