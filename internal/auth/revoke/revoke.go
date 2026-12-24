// Package revoke checks certificates against CRLs and OCSP responders (TS 33.320 §7.2.2).
//
// The transport may be plain HTTP: every CRL and OCSP response is signed, and nothing in it
// is used before the signature and the validity times have been checked.
package revoke

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ocsp"
)

var (
	// ErrRevoked means a certificate in the chain is revoked.
	ErrRevoked = errors.New("certificate is revoked")
	// ErrUnknown means the status could not be determined, and strict mode is on.
	ErrUnknown = errors.New("revocation status unknown")
)

// Mode selects the methods.
type Mode string

const (
	None Mode = "none"
	CRL  Mode = "crl"
	OCSP Mode = "ocsp"
	Both Mode = "both" // ask both; one good answer is enough, one "revoked" is final
)

// Options configures a Checker.
type Options struct {
	Mode        Mode
	Strict      bool     // reject when no answer can be obtained
	UseCertURLs bool     // also use the URLs inside the certificates
	CRLURLs     []string // operator CRLs, for any issuer
	OCSPURL     string   // operator responder
	Timeout     time.Duration
	Refresh     time.Duration // fetch CRLs again after this time, even if still valid
	// Observe is called with the method and result of every check; may be nil.
	Observe func(method, result string)
	// Warn is called when a check fails without a decision; may be nil.
	Warn func(msg string, err error)
}

const (
	maxCRL  = 32 << 20
	maxOCSP = 64 << 10
	skew    = 5 * time.Minute // tolerated clock difference to the CRL or OCSP server
)

type crlEntry struct {
	mu      sync.Mutex // held while fetching, so concurrent checks wait for one download
	crl     *x509.RevocationList
	revoked map[string]bool // serial numbers
	fetched time.Time
	failed  time.Time // last failure, to avoid hammering a dead server
}

type ocspEntry struct {
	good  bool
	until time.Time
}

// Checker is safe for concurrent use.
type Checker struct {
	opt    Options
	client *http.Client
	now    func() time.Time

	mu   sync.Mutex
	crls map[string]*crlEntry
	ocsp map[string]ocspEntry
}

// New creates a Checker.
func New(opt Options) *Checker {
	if opt.Observe == nil {
		opt.Observe = func(string, string) {}
	}
	if opt.Warn == nil {
		opt.Warn = func(string, error) {}
	}
	return &Checker{
		opt: opt, now: time.Now, crls: map[string]*crlEntry{}, ocsp: map[string]ocspEntry{},
		client: &http.Client{
			Timeout: opt.Timeout,
			// Never use the proxy settings of the shell that started us.
			Transport: &http.Transport{Proxy: nil, MaxIdleConns: 4, IdleConnTimeout: time.Minute},
		},
	}
}

// Check looks at every certificate of a verified chain except the root (the last one). The
// leaf needs an answer in strict mode. An intermediate needs one only if there is a place to
// ask: many vendor PKIs publish nothing for their CAs. An operator CRL that can't be fetched
// counts as such a place, because it might have been the one that revokes the CA.
func (c *Checker) Check(ctx context.Context, chain []*x509.Certificate) error {
	if c.opt.Mode == None {
		return nil
	}
	for i := range len(chain) - 1 {
		cert, issuer := chain[i], chain[i+1]
		known, asked, err := c.status(ctx, cert, issuer, i == 0)
		if errors.Is(err, ErrRevoked) {
			return fmt.Errorf("%w: %s (serial %x)", ErrRevoked, cert.Subject, cert.SerialNumber)
		}
		if known || (i > 0 && !asked) {
			continue
		}
		if err == nil {
			err = errors.New("no CRL or OCSP source")
		}
		if c.opt.Strict {
			return fmt.Errorf("%w for %s: %w", ErrUnknown, cert.Subject, err)
		}
		c.opt.Warn("revocation status unknown, accepted because strict is off", fmt.Errorf("%s: %w", cert.Subject, err))
	}
	return nil
}

// status asks the configured methods. asked says whether there was any source for cert.
func (c *Checker) status(ctx context.Context, cert, issuer *x509.Certificate, leaf bool) (known, asked bool, err error) {
	var errs []error
	note := func(method string, err error) {
		switch {
		case err == nil:
			known = true
			c.opt.Observe(method, "good")
		case errors.Is(err, ErrRevoked):
			c.opt.Observe(method, "revoked")
		default:
			c.opt.Observe(method, "unknown")
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", method, err))
		}
	}
	if c.opt.Mode == OCSP || c.opt.Mode == Both {
		var urls []string
		// The operator's responder is expected to know the HeNBs, not the vendor's CAs.
		if leaf && c.opt.OCSPURL != "" {
			urls = append(urls, c.opt.OCSPURL)
		}
		if c.opt.UseCertURLs {
			urls = append(urls, cert.OCSPServer...)
		}
		if urls = httpOnly(urls); len(urls) > 0 {
			asked = true
			note("ocsp", c.checkOCSP(ctx, urls, cert, issuer))
		}
	}
	if c.opt.Mode == CRL || c.opt.Mode == Both {
		urls := c.opt.CRLURLs
		if c.opt.UseCertURLs {
			urls = append(urls[:len(urls):len(urls)], cert.CRLDistributionPoints...)
		}
		if urls = httpOnly(urls); len(urls) > 0 {
			err := c.checkCRL(ctx, urls, cert, issuer)
			// The operator's CRL list may simply have nothing from this issuer.
			if leaf || !errors.Is(err, errOtherIssuer) {
				asked = true
				note("crl", err)
			}
		}
	}
	err = errors.Join(errs...)
	if errors.Is(err, ErrRevoked) {
		known = false
	}
	return known, asked, err
}

func httpOnly(urls []string) []string {
	var out []string
	for _, u := range urls {
		if strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") {
			out = append(out, u)
		}
	}
	return out
}

func (c *Checker) fetch(req *http.Request, limit int64) ([]byte, error) {
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", req.URL, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = fmt.Errorf("%s: answer larger than %d bytes", req.URL, limit)
	}
	return b, err
}

// ---------------------------------------------------------------------------------------------
// CRL

var errOtherIssuer = errors.New("no CRL from this issuer")

func (c *Checker) checkCRL(ctx context.Context, urls []string, cert, issuer *x509.Certificate) error {
	var errs []error
	for _, u := range urls {
		e, err := c.getCRL(ctx, u)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !bytes.Equal(e.crl.RawIssuer, cert.RawIssuer) {
			continue
		}
		if err := e.crl.CheckSignatureFrom(issuer); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", u, err))
			continue
		}
		if e.revoked[cert.SerialNumber.String()] {
			return ErrRevoked
		}
		return nil
	}
	if len(errs) == 0 {
		return errOtherIssuer
	}
	return errors.Join(errs...)
}

// getCRL returns a CRL that is valid now, from the cache if possible. The signature is not
// checked here, because the issuer's key is only known per certificate.
func (c *Checker) getCRL(ctx context.Context, url string) (*crlEntry, error) {
	c.mu.Lock()
	e := c.crls[url]
	if e == nil {
		e = &crlEntry{}
		c.crls[url] = e
	}
	c.mu.Unlock()

	e.mu.Lock()
	defer e.mu.Unlock()
	now := c.now()
	valid := e.crl != nil && now.Before(e.crl.NextUpdate)
	if valid && now.Before(e.fetched.Add(c.opt.Refresh)) {
		return e.snapshot(), nil
	}
	if now.Before(e.failed.Add(5 * time.Second)) {
		if valid {
			return e.snapshot(), nil
		}
		return nil, fmt.Errorf("%s: failed a moment ago", url)
	}
	crl, revoked, err := c.download(ctx, url, now)
	if err != nil {
		e.failed = now
		if valid { // still good until its NextUpdate
			c.opt.Warn("cannot refresh a CRL, using the cached one", err)
			return e.snapshot(), nil
		}
		return nil, err
	}
	e.crl, e.revoked, e.fetched = crl, revoked, now
	return e.snapshot(), nil
}

// snapshot can be read without the lock; the maps are never changed after download.
func (e *crlEntry) snapshot() *crlEntry { return &crlEntry{crl: e.crl, revoked: e.revoked} }

var (
	oidAuthorityKeyID = asn1.ObjectIdentifier{2, 5, 29, 35}
	oidCRLNumber      = asn1.ObjectIdentifier{2, 5, 29, 20}
)

func (c *Checker) download(ctx context.Context, url string, now time.Time) (*x509.RevocationList, map[string]bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, nil, err
	}
	der, err := c.fetch(req, maxCRL)
	if err != nil {
		return nil, nil, err
	}
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", url, err)
	}
	if now.Add(skew).Before(crl.ThisUpdate) || !now.Before(crl.NextUpdate) {
		return nil, nil, fmt.Errorf("%s: CRL valid from %v to %v", url, crl.ThisUpdate, crl.NextUpdate)
	}
	// Delta CRLs and CRLs for part of the certificates are marked with critical extensions.
	// They can't prove that a certificate is good (RFC 5280 §5.2).
	for _, x := range crl.Extensions {
		if x.Critical && !x.Id.Equal(oidAuthorityKeyID) && !x.Id.Equal(oidCRLNumber) {
			return nil, nil, fmt.Errorf("%s: unsupported critical extension %v", url, x.Id)
		}
	}
	revoked := make(map[string]bool, len(crl.RevokedCertificateEntries))
	for _, r := range crl.RevokedCertificateEntries {
		revoked[r.SerialNumber.String()] = true
	}
	return crl, revoked, nil
}

// ---------------------------------------------------------------------------------------------
// OCSP

func (c *Checker) checkOCSP(ctx context.Context, urls []string, cert, issuer *x509.Certificate) error {
	id := string(issuer.RawSubjectPublicKeyInfo) + cert.SerialNumber.String()
	c.mu.Lock()
	hit, ok := c.ocsp[id]
	c.mu.Unlock()
	if ok && c.now().Before(hit.until) {
		if hit.good {
			return nil
		}
		return ErrRevoked
	}

	body, err := ocsp.CreateRequest(cert, issuer, nil)
	if err != nil {
		return err
	}
	var errs []error
	for _, u := range urls {
		resp, err := c.askOCSP(ctx, u, body, cert, issuer)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", u, err))
			continue
		}
		now := c.now()
		until := now.Add(c.opt.Refresh)
		if !resp.NextUpdate.IsZero() && resp.NextUpdate.Before(until) {
			until = resp.NextUpdate
		}
		c.mu.Lock()
		for k, v := range c.ocsp {
			if now.After(v.until) {
				delete(c.ocsp, k)
			}
		}
		c.ocsp[id] = ocspEntry{good: resp.Status == ocsp.Good, until: until}
		c.mu.Unlock()
		if resp.Status == ocsp.Revoked {
			return ErrRevoked
		}
		return nil
	}
	return errors.Join(errs...)
}

func (c *Checker) askOCSP(ctx context.Context, url string, body []byte, cert, issuer *x509.Certificate) (*ocsp.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/ocsp-request")
	der, err := c.fetch(req, maxOCSP)
	if err != nil {
		return nil, err
	}
	// Checks the signature: by the issuer, or by a responder the issuer has delegated to.
	resp, err := ocsp.ParseResponseForCert(der, cert, issuer)
	if err != nil {
		return nil, err
	}
	now := c.now()
	if now.Add(skew).Before(resp.ThisUpdate) || (!resp.NextUpdate.IsZero() && now.After(resp.NextUpdate)) {
		return nil, fmt.Errorf("response valid from %v to %v", resp.ThisUpdate, resp.NextUpdate)
	}
	if resp.Status != ocsp.Good && resp.Status != ocsp.Revoked {
		return nil, errors.New("the responder doesn't know this certificate")
	}
	return resp, nil
}
