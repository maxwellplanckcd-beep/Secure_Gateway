package revoke

import (
	"context"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/testpki"
)

type env struct {
	root, inter, leaf, bad *testpki.ID
	srv                    *testpki.Server
}

func setup(t *testing.T) env {
	root := testpki.Issue(t, "root", nil, true, nil)
	inter := testpki.Issue(t, "inter", root, true, nil)
	return env{root, inter, testpki.Issue(t, "good.test", inter, false, nil),
		testpki.Issue(t, "bad.test", inter, false, nil), testpki.NewServer(t, inter)}
}

func (e env) chain(leaf *testpki.ID) []*x509.Certificate {
	return []*x509.Certificate{leaf.Cert, e.inter.Cert, e.root.Cert}
}

func (e env) options(m Mode) Options {
	return Options{Mode: m, Strict: true, Timeout: time.Second, Refresh: time.Hour,
		CRLURLs: []string{e.srv.URL + "/crl"}, OCSPURL: e.srv.URL + "/ocsp"}
}

func expect(t *testing.T, what string, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Errorf("%s: %v, want %v", what, err, want)
	}
}

func TestCRL(t *testing.T) {
	e, ctx := setup(t), context.Background()
	soon := time.Now().Add(time.Hour)
	e.srv.SetCRL(testpki.CRL(t, e.inter, soon, e.bad))
	c := New(e.options(CRL))
	expect(t, "good", c.Check(ctx, e.chain(e.leaf)), nil)
	expect(t, "revoked", c.Check(ctx, e.chain(e.bad)), ErrRevoked)
	if e.srv.Requests() != 1 {
		t.Errorf("%d downloads, want 1", e.srv.Requests())
	}

	// The server goes away: the cached CRL stays good until its NextUpdate.
	e.srv.SetCRL(nil)
	now := time.Now().Add(30 * time.Minute)
	c.now = func() time.Time { return now }
	c.opt.Refresh = time.Minute
	expect(t, "server down, cached", c.Check(ctx, e.chain(e.leaf)), nil)
	now = now.Add(time.Hour)
	expect(t, "server down, cache expired", c.Check(ctx, e.chain(e.leaf)), ErrUnknown)

	// Now the good one is revoked too, and the refresh notices.
	c = New(e.options(CRL))
	e.srv.SetCRL(testpki.CRL(t, e.inter, soon))
	expect(t, "before", c.Check(ctx, e.chain(e.leaf)), nil)
	e.srv.SetCRL(testpki.CRL(t, e.inter, soon, e.leaf))
	c.opt.Refresh = 0
	expect(t, "after the refresh", c.Check(ctx, e.chain(e.leaf)), ErrRevoked)
}

func TestCRLNotTrusted(t *testing.T) {
	e, ctx := setup(t), context.Background()
	soon := time.Now().Add(time.Hour)
	fake := testpki.Issue(t, "inter", nil, true, nil) // same name, another key
	for name, crl := range map[string][]byte{
		"signed by someone else": testpki.CRL(t, fake, soon),
		"another issuer":         testpki.CRL(t, e.root, soon),
		"expired":                testpki.CRL(t, e.inter, time.Now().Add(-time.Second)),
		"garbage":                []byte("not a CRL"),
		"missing":                nil,
	} {
		e.srv.SetCRL(crl)
		expect(t, name, New(e.options(CRL)).Check(ctx, e.chain(e.leaf)), ErrUnknown)
		soft := e.options(CRL)
		soft.Strict = false
		warned := 0
		soft.Warn = func(string, error) { warned++ }
		expect(t, name+", soft", New(soft).Check(ctx, e.chain(e.leaf)), nil)
		if warned == 0 {
			t.Errorf("%s: soft mode accepted silently", name)
		}
	}
}

func TestOCSP(t *testing.T) {
	e, ctx := setup(t), context.Background()
	e.srv.SetOCSP(e.leaf, ocsp.Response{Status: ocsp.Good})
	e.srv.SetOCSP(e.bad, ocsp.Response{Status: ocsp.Revoked, RevokedAt: time.Now()})
	c := New(e.options(OCSP))
	expect(t, "good", c.Check(ctx, e.chain(e.leaf)), nil)
	expect(t, "good, cached", c.Check(ctx, e.chain(e.leaf)), nil)
	if e.srv.Requests() != 1 {
		t.Errorf("%d requests, want 1", e.srv.Requests())
	}
	expect(t, "revoked", c.Check(ctx, e.chain(e.bad)), ErrRevoked)
	expect(t, "unknown to the responder", c.Check(ctx, e.chain(testpki.Issue(t, "new.test", e.inter, false, nil))), ErrUnknown)

	e.srv.SetOCSP(e.leaf, ocsp.Response{Status: ocsp.Good, ThisUpdate: time.Now().Add(-2 * time.Hour), NextUpdate: time.Now().Add(-time.Hour)})
	expect(t, "stale answer", New(e.options(OCSP)).Check(ctx, e.chain(e.leaf)), ErrUnknown)

	e.srv.SetOCSP(e.leaf, ocsp.Response{Status: ocsp.Good})
	e.srv.SetSigner(testpki.Issue(t, "inter", nil, true, nil))
	expect(t, "forged answer", New(e.options(OCSP)).Check(ctx, e.chain(e.leaf)), ErrUnknown)
}

func TestBoth(t *testing.T) {
	e, ctx := setup(t), context.Background()
	soon := time.Now().Add(time.Hour)
	e.srv.SetOCSP(e.leaf, ocsp.Response{Status: ocsp.Good})
	// The leaf is fine, but the CRL that might revoke the intermediate can't be read. Strict
	// mode must fail closed: else blocking the CRL server would hide a revoked CA.
	expect(t, "OCSP good, no CRL, intermediate unknown", New(e.options(Both)).Check(ctx, e.chain(e.leaf)), ErrUnknown)
	// Without an intermediate one good answer is enough.
	direct := testpki.Issue(t, "direct.test", e.root, false, nil)
	rootSrv := testpki.NewServer(t, e.root)
	rootSrv.SetOCSP(direct, ocsp.Response{Status: ocsp.Good})
	opt := e.options(Both)
	opt.OCSPURL = rootSrv.URL + "/ocsp"
	expect(t, "OCSP good, no CRL", New(opt).Check(ctx, []*x509.Certificate{direct.Cert, e.root.Cert}), nil)
	e.srv.SetCRL(testpki.CRL(t, e.inter, soon))
	expect(t, "both good", New(e.options(Both)).Check(ctx, e.chain(e.leaf)), nil)
	e.srv.SetCRL(testpki.CRL(t, e.inter, soon, e.leaf))
	expect(t, "OCSP good, CRL revoked", New(e.options(Both)).Check(ctx, e.chain(e.leaf)), ErrRevoked)
	expect(t, "mode none", New(e.options(None)).Check(ctx, e.chain(e.leaf)), nil)
}

func TestCertURLs(t *testing.T) {
	e, ctx := setup(t), context.Background()
	leaf := testpki.Issue(t, "urls.test", e.inter, false, func(c *x509.Certificate) {
		c.CRLDistributionPoints = []string{"ldap://ignored", e.srv.URL + "/crl"}
		c.OCSPServer = []string{e.srv.URL + "/ocsp"}
	})
	e.srv.SetCRL(testpki.CRL(t, e.inter, time.Now().Add(time.Hour), leaf))
	opt := Options{Mode: CRL, Strict: true, Timeout: time.Second, Refresh: time.Hour}
	expect(t, "URLs off", New(opt).Check(ctx, e.chain(leaf)), ErrUnknown)
	opt.UseCertURLs = true
	expect(t, "URLs on", New(opt).Check(ctx, e.chain(leaf)), ErrRevoked)

	// A revoked intermediate takes its leaves with it.
	rootSrv := testpki.NewServer(t, e.root)
	inter := testpki.Issue(t, "inter2", e.root, true, func(c *x509.Certificate) {
		c.CRLDistributionPoints = []string{rootSrv.URL + "/crl"}
	})
	child := testpki.Issue(t, "child.test", inter, false, func(c *x509.Certificate) {
		c.CRLDistributionPoints = []string{e.srv.URL + "/crl"}
	})
	e.srv.SetCRL(testpki.CRL(t, inter, time.Now().Add(time.Hour)))
	rootSrv.SetCRL(testpki.CRL(t, e.root, time.Now().Add(time.Hour), inter))
	expect(t, "revoked intermediate", New(opt).Check(ctx, []*x509.Certificate{child.Cert, inter.Cert, e.root.Cert}), ErrRevoked)
}
