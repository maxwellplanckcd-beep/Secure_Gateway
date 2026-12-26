package api

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/auth"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/metrics"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/registry"
)

type session struct{ killed []string }

func (s *session) Terminate(r string)         { s.killed = append(s.killed, r) }
func (s *session) Done() <-chan struct{}      { return nil }
func (s *session) Chain() []*x509.Certificate { return nil }

func TestAPI(t *testing.T) {
	reg, m, s := registry.New(), &metrics.Registry{}, &session{}
	m.Counter("segw_x_total", "X.").Inc()
	if _, err := reg.Claim(context.Background(), "henb-1.vendor.test", s); err != nil {
		t.Fatal(err)
	}
	reg.Update(registry.Info{Identity: "henb-1.vendor.test", InnerIP: netip.MustParseAddr("10.200.0.1")}, s)
	deny, _ := auth.LoadDenyList("")
	healthy := true
	h := (&API{Registry: reg, Deny: deny, Metrics: m, Health: func() Health {
		if healthy {
			return Health{Status: "ok"}
		}
		return Health{Status: "degraded"}
	}}).Handler()

	do := func(method, path string, code int, want string, header ...string) {
		t.Helper()
		r := httptest.NewRequest(method, path, nil)
		for i := 0; i+1 < len(header); i += 2 {
			r.Header.Set(header[i], header[i+1])
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != code || !strings.Contains(w.Body.String(), want) {
			t.Errorf("%s %s: %d %s, want %d with %q", method, path, w.Code, w.Body, code, want)
		}
	}
	do("GET", "/v1/sessions", 200, `"inner_ip":"10.200.0.1"`)
	do("GET", "/v1/sessions/HENB-1.vendor.test", 200, `"identity":"henb-1.vendor.test"`)
	do("GET", "/v1/sessions/x", 404, "no such")
	do("GET", "/v1/bindings/10.200.0.1", 200, "henb-1")
	do("GET", "/v1/bindings/10.200.0.2", 404, "")
	do("GET", "/v1/bindings/x", 400, "")
	do("GET", "/v1/deny", 200, "[]")
	do("PUT", "/v1/deny/henb-1.vendor.test", 403, "", "Origin", "http://evil.test", "Sec-Fetch-Site", "cross-site")
	do("DELETE", "/v1/sessions/henb-1.vendor.test", 204, "")
	do("DELETE", "/v1/sessions/x", 404, "")
	do("PUT", "/v1/deny/henb-1.vendor.test", 204, "")
	do("PUT", "/v1/deny/a%0Ab", 400, "")
	do("GET", "/v1/deny", 200, `["henb-1.vendor.test"]`)
	do("DELETE", "/v1/deny/henb-1.vendor.test", 204, "")
	do("GET", "/v1/deny", 200, "[]")
	do("GET", "/metrics", 200, "segw_x_total 1")
	do("GET", "/v1/health", 200, "ok")
	healthy = false
	do("GET", "/v1/health", http.StatusServiceUnavailable, "degraded")
	do("POST", "/v1/sessions", 405, "")
	if strings.Join(s.killed, ",") != "admin,denied" {
		t.Errorf("terminated: %v", s.killed)
	}

	// A HeNB that is logging in isn't listed yet, but must not escape.
	s2 := &session{}
	if _, err := reg.Claim(context.Background(), "henb-2.vendor.test", s2); err != nil {
		t.Fatal(err)
	}
	do("GET", "/v1/sessions/henb-2.vendor.test", 404, "")
	do("PUT", "/v1/deny/HENB-2.vendor.test", 204, "")
	if len(s2.killed) != 1 {
		t.Error("the session that was logging in was not terminated")
	}
}
