// Package api is the management interface (ARCHITECTURE.md §6.13). It has no login: it
// listens on the loopback interface or a Unix socket only.
package api

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"strings"

	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/auth"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/metrics"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/registry"
)

// Health is the answer of GET /v1/health.
type Health struct {
	Status         string `json:"status"` // "ok" or "degraded"
	DataplaneReady bool   `json:"dataplane_ready"`
	ClockSynced    bool   `json:"clock_synced"` // certificates can't be checked with a wrong clock
	Sessions       int    `json:"sessions"`
	Version        string `json:"version"`
}

// API holds what the handlers need.
type API struct {
	Registry *registry.Registry
	Deny     *auth.DenyList
	Metrics  *metrics.Registry
	Health   func() Health
}

// Handler returns the HTTP handler.
func (a *API) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /v1/sessions", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, http.StatusOK, a.Registry.List())
	})
	m.HandleFunc("GET /v1/sessions/{identity}", func(w http.ResponseWriter, r *http.Request) {
		if i, _, ok := a.Registry.Get(r.PathValue("identity")); ok {
			reply(w, http.StatusOK, i)
			return
		}
		fail(w, http.StatusNotFound, "no such session")
	})
	m.HandleFunc("DELETE /v1/sessions/{identity}", func(w http.ResponseWriter, r *http.Request) {
		if !a.kick(r.PathValue("identity"), "admin") {
			fail(w, http.StatusNotFound, "no such session")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	m.HandleFunc("GET /v1/bindings/{innerIP}", func(w http.ResponseWriter, r *http.Request) {
		ip, err := netip.ParseAddr(r.PathValue("innerIP"))
		if err != nil {
			fail(w, http.StatusBadRequest, "not an IP address")
			return
		}
		if i, ok := a.Registry.ByInner(ip); ok {
			reply(w, http.StatusOK, i)
			return
		}
		fail(w, http.StatusNotFound, "no HeNB has this inner address")
	})
	m.HandleFunc("GET /v1/deny", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, http.StatusOK, append([]string{}, a.Deny.List()...))
	})
	m.HandleFunc("PUT /v1/deny/{identity}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("identity")
		if strings.ContainsAny(id, "\r\n \t#") {
			fail(w, http.StatusBadRequest, "not an identity")
			return
		}
		if err := a.Deny.Set(id, true); err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		a.kick(id, "denied")
		w.WriteHeader(http.StatusNoContent)
	})
	m.HandleFunc("DELETE /v1/deny/{identity}", func(w http.ResponseWriter, r *http.Request) {
		if err := a.Deny.Set(r.PathValue("identity"), false); err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	m.HandleFunc("GET /v1/health", func(w http.ResponseWriter, _ *http.Request) {
		h := a.Health()
		code := http.StatusOK
		if h.Status != "ok" {
			code = http.StatusServiceUnavailable
		}
		reply(w, code, h)
	})
	m.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		a.Metrics.Write(w)
	})
	// A web page opened on this machine must not be able to change anything here.
	return http.NewCrossOriginProtection().Handler(m)
}

func (a *API) kick(identity, reason string) bool {
	_, s, ok := a.Registry.Get(identity)
	if ok {
		s.Terminate(reason)
	}
	return ok
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	reply(w, code, map[string]string{"error": msg})
}
