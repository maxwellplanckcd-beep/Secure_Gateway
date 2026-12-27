package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/auth/revoke"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/crypto"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/message"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/testpki"
)

type revocation struct{ err error }

func (r revocation) Check(context.Context, []*x509.Certificate) error { return r.err }

type denyAll struct{}

func (denyAll) Authorize(context.Context, string, *x509.Certificate) error {
	return errors.New("no")
}

func TestAuthenticate(t *testing.T) {
	root := testpki.Issue(t, "vendor-root", nil, true, nil)
	inter := testpki.Issue(t, "vendor-int", root, true, nil)
	henb := testpki.Issue(t, "henb-1.vendor.test", inter, false, nil)
	octets := []byte("octets")

	request := func(id *testpki.ID, name string) Request {
		a, err := crypto.Sign(id.Key, octets, true, false)
		if err != nil {
			t.Fatal(err)
		}
		r := Request{ID: &message.ID{Initiator: true, IDType: message.IDFQDN, Data: []byte(name)}, Auth: a, Octets: octets}
		for _, c := range append([]*x509.Certificate{id.Cert}, id.Chain...) {
			r.Certs = append(r.Certs, &message.Cert{Encoding: message.CertX509Signature, Data: c.Raw})
		}
		return r
	}
	const name = "henb-1.vendor.test"
	good := func() Request { return request(henb, name) }
	leaf := func(parent *testpki.ID, edit func(*x509.Certificate)) Request {
		return request(testpki.Issue(t, name, parent, false, edit), name)
	}
	long := root
	for range 4 {
		long = testpki.Issue(t, "long", long, true, nil)
	}
	p224, _ := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)

	for _, tt := range []struct {
		name  string
		want  Reason // "" means accepted
		req   Request
		setup func(*Authenticator)
	}{
		{name: "good", req: good()},
		{name: "upper case and trailing dot", req: request(henb, "HENB-1.Vendor.Test.")},
		{name: "no ID", want: BadID, req: func() Request { r := good(); r.ID = nil; return r }()},
		{name: "wrong ID type", want: BadID, req: func() Request { r := good(); r.ID.IDType = message.IDRFC822Addr; return r }()},
		{name: "strange ID", want: BadID, req: request(henb, "henb/../x")},
		{name: "empty ID", want: BadID, req: request(henb, ".")},
		{name: "denied", want: Denied, req: good(), setup: func(a *Authenticator) { a.Deny.Set("HENB-1.vendor.test", true) }},
		{name: "not in the allow patterns", want: NotAllowed, req: request(henb, "henb-1.other.test")},
		{name: "PSK", want: PSKRejected, req: func() Request {
			r := good()
			r.Certs, r.Auth = nil, &message.Auth{Method: message.AuthSharedKeyMIC, Data: make([]byte, 32)}
			return r
		}()},
		{name: "no certificate", want: NoCertificate, req: func() Request { r := good(); r.Certs = nil; return r }()},
		{name: "garbage certificate", want: BadCertificate, req: func() Request { r := good(); r.Certs[1].Data = []byte("x"); return r }()},
		{name: "hash and URL certificate", want: BadCertificate, req: func() Request { r := good(); r.Certs[0].Encoding = 12; return r }()},
		{name: "missing intermediate", want: UnknownCA, req: func() Request { r := good(); r.Certs = r.Certs[:1]; return r }()},
		{name: "unknown CA", want: UnknownCA, req: leaf(testpki.Issue(t, "rogue", nil, true, nil), nil)},
		{name: "CA with the same name", want: UnknownCA, req: leaf(testpki.Issue(t, "vendor-root", nil, true, nil), nil)},
		{name: "self-signed", want: UnknownCA, req: leaf(nil, nil)},
		{name: "expired", want: Expired, req: leaf(inter, func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) })},
		{name: "not yet valid", want: Expired, req: leaf(inter, func(c *x509.Certificate) { c.NotBefore = time.Now().Add(time.Hour) })},
		{name: "expired intermediate", want: Expired, req: leaf(testpki.Issue(t, "old", root, true, func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) }), nil)},
		{name: "signed by a non-CA", want: UnknownCA, req: leaf(henb, nil)},
		{name: "path too long", want: TooManyCerts, req: leaf(long, nil)},
		{name: "SAN mismatch", want: IDMismatch, req: leaf(inter, func(c *x509.Certificate) { c.DNSNames = []string{"other.vendor.test"} })},
		{name: "name only in the CN", want: IDMismatch, req: leaf(inter, func(c *x509.Certificate) { c.DNSNames = nil; c.Subject.CommonName = name })},
		{name: "wildcard SAN", want: IDMismatch, req: leaf(inter, func(c *x509.Certificate) { c.DNSNames = []string{"*.vendor.test"} })},
		{name: "small RSA key", want: BadCertificate, req: request(testpki.IssueRSA(t, name, 1024, inter), name)},
		{name: "small curve", want: BadCertificate, req: func() Request {
			r := good()
			r.Certs[0].Data = testpki.IssueKey(t, name, p224, inter, false, nil).Cert.Raw
			return r
		}()},
		{name: "not for signatures", want: BadCertificate, req: leaf(inter, func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyEncipherment })},
		{name: "signature by another key", want: BadSignature, req: func() Request { r := good(); r.Auth = leaf(inter, nil).Auth; return r }()},
		{name: "signature over other octets", want: BadSignature, req: func() Request { r := good(); r.Octets = []byte("x"); return r }()},
		{name: "revoked", want: Revoked, req: good(), setup: func(a *Authenticator) { a.Revocation = revocation{revoke.ErrRevoked} }},
		{name: "status unknown", want: RevocationUnknown, req: good(), setup: func(a *Authenticator) { a.Revocation = revocation{revoke.ErrUnknown} }},
		{name: "not authorized", want: NotAuthorized, req: good(), setup: func(a *Authenticator) { a.Authorizer = denyAll{} }},
		{name: "no roots configured", want: UnknownCA, req: good(), setup: func(a *Authenticator) { a.Roots = nil }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			deny, _ := LoadDenyList("")
			a := &Authenticator{Roots: []*x509.Certificate{root.Cert}, MaxCerts: 4, Allow: []string{"*.Vendor.test"}, Deny: deny}
			if tt.setup != nil {
				tt.setup(a)
			}
			p, err := a.Authenticate(context.Background(), tt.req)
			var f *Failure
			switch {
			case tt.want == "" && (err != nil || p.Identity != name || len(p.Chain) != 3):
				t.Errorf("got %+v, %v", p, err)
			case tt.want != "" && (!errors.As(err, &f) || f.Reason != tt.want):
				t.Errorf("got %v, want reason %s", err, tt.want)
			}
		})
	}
}

// TestX2 checks who gets X2: nobody by default, else those on the list.
func TestX2(t *testing.T) {
	root := testpki.Issue(t, "vendor-root", nil, true, nil)
	deny, _ := LoadDenyList("")
	for _, tt := range []struct {
		list []string
		want bool
	}{
		{nil, false},
		{[]string{"henb-2.vendor.test"}, false},
		{[]string{"henb-2.vendor.test", "HeNB-1.vendor.test"}, true},
		{[]string{"*.vendor.test"}, true},
	} {
		henb := testpki.Issue(t, "henb-1.vendor.test", root, false, nil)
		sig, err := crypto.Sign(henb.Key, []byte("octets"), true, false)
		if err != nil {
			t.Fatal(err)
		}
		a := &Authenticator{Roots: []*x509.Certificate{root.Cert}, MaxCerts: 4, Allow: []string{"*"}, X2: tt.list, Deny: deny}
		p, err := a.Authenticate(context.Background(), Request{
			ID:   &message.ID{Initiator: true, IDType: message.IDFQDN, Data: []byte("henb-1.vendor.test")},
			Auth: sig, Octets: []byte("octets"), Certs: []*message.Cert{{Encoding: message.CertX509Signature, Data: henb.Cert.Raw}},
		})
		if err != nil || p.X2 != tt.want {
			t.Errorf("list %v: got %+v, %v, want X2 = %v", tt.list, p, err, tt.want)
		}
	}
}

func TestDenyList(t *testing.T) {
	file := filepath.Join(t.TempDir(), "deny.txt")
	d, err := LoadDenyList(file) // doesn't exist yet
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(d.Set("B.test", true), d.Set("a.test", true), d.Set("b.test", true)); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(file); string(b) != "a.test\nb.test\n" {
		t.Errorf("file = %q", b)
	}
	os.WriteFile(file, []byte("# comment\n\n C.test \n"), 0o600)
	if err := d.Reload(); err != nil || !d.Has("c.TEST") || d.Has("a.test") || len(d.List()) != 1 {
		t.Errorf("after reload: %v, %v", d.List(), err)
	}
	if err := d.Set("c.test", false); err != nil || d.Has("c.test") {
		t.Error("not removed")
	}
	if err := AllowlistFile(file).Authorize(context.Background(), "x.test", nil); err == nil {
		t.Error("an empty allow list accepted someone")
	}
	os.WriteFile(file, []byte("x.test\n"), 0o600)
	if err := AllowlistFile(file).Authorize(context.Background(), "x.test", nil); err != nil {
		t.Error(err)
	}
}
