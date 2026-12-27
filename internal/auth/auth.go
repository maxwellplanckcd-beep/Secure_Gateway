// Package auth decides whether a HeNB is who it says it is and whether it may connect
// (ARCHITECTURE.md §6.7, TS 33.320 §7.2). It knows nothing about IKE state: the caller hands
// it the contents of the IKE_AUTH request and the octets the peer had to sign.
package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/auth/revoke"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/crypto"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/message"
)

// Reason says why an authentication failed. The peer is never told; it goes into the log and
// the segw_ike_auth_total metric.
type Reason string

const (
	BadID             Reason = "bad_id"
	NotAllowed        Reason = "not_allowed"
	Denied            Reason = "denied"
	PSKRejected       Reason = "psk_rejected"
	NoCertificate     Reason = "no_certificate"
	BadCertificate    Reason = "bad_certificate"
	TooManyCerts      Reason = "too_many_certs"
	UnknownCA         Reason = "unknown_ca"
	Expired           Reason = "expired"
	IDMismatch        Reason = "id_mismatch"
	BadSignature      Reason = "bad_signature"
	Revoked           Reason = "revoked"
	RevocationUnknown Reason = "revocation_unknown"
	NotAuthorized     Reason = "not_authorized"
)

// Failure is the error Authenticate returns.
type Failure struct {
	Reason Reason
	Err    error
}

func (f *Failure) Error() string {
	return fmt.Sprintf("authentication failed (%s): %v", f.Reason, f.Err)
}
func (f *Failure) Unwrap() error { return f.Err }

func fail(r Reason, format string, args ...any) error {
	return &Failure{Reason: r, Err: fmt.Errorf(format, args...)}
}

// Authorizer decides whether an authenticated identity may connect (TS 33.320 §7.5).
type Authorizer interface {
	Authorize(ctx context.Context, identity string, leaf *x509.Certificate) error
}

// Revocation checks a verified chain, leaf first and root last.
type Revocation interface {
	Check(ctx context.Context, chain []*x509.Certificate) error
}

// Authenticator holds the policy. Its fields must not change after first use.
type Authenticator struct {
	Roots      []*x509.Certificate // the HeNB vendors' CAs; the only trust anchors
	MaxCerts   int                 // certificates in a path, without the root
	Allow      []string            // identity patterns, for example "*.vendor.test"
	X2         []string            // patterns of those that may exchange X2 traffic with each other
	Deny       *DenyList
	AllowSHA1  bool       // accept auth method 1 (RSA with SHA-1)
	Revocation Revocation // nil: no check
	Authorizer Authorizer // nil: everyone who is authenticated
	Now        func() time.Time
}

// Request is what the HeNB sent.
type Request struct {
	ID     *message.ID
	Certs  []*message.Cert
	Auth   *message.Auth
	Octets []byte // what Auth must sign (crypto.SignedOctets)
}

// Peer is an authenticated HeNB.
type Peer struct {
	Identity string
	Chain    []*x509.Certificate // leaf first, root last
	X2       bool                // may exchange X2 traffic with other HeNBs
}

// Identity checks an IDi payload and returns the name in its canonical form.
func Identity(id *message.ID) (string, error) {
	if id == nil || id.IDType != message.IDFQDN {
		return "", fail(BadID, "the identity is not an FQDN")
	}
	name := strings.ToLower(strings.TrimSuffix(string(id.Data), "."))
	if name == "" || len(name) > 253 {
		return "", fail(BadID, "identity of %d characters", len(name))
	}
	for _, c := range name { // it ends up in logs, metrics and URLs
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '.' && c != '_' {
			return "", fail(BadID, "identity %q has a character that no FQDN has", name)
		}
	}
	return name, nil
}

// CheckDenied returns an error if name is on the deny list. Call it once more after the session
// is in the registry: Authenticate can take seconds, and a HeNB denied meanwhile was not in the
// registry yet, so nobody could terminate its session.
func (a *Authenticator) CheckDenied(name string) error {
	if a.Deny != nil && a.Deny.Has(name) {
		return fail(Denied, "%s is on the deny list", name)
	}
	return nil
}

// Authenticate runs all checks, the cheap ones first and the network lookups last.
func (a *Authenticator) Authenticate(ctx context.Context, r Request) (*Peer, error) {
	name, err := Identity(r.ID)
	if err != nil {
		return nil, err
	}
	if err := a.CheckDenied(name); err != nil {
		return nil, err
	}
	if !matchAny(a.Allow, name) {
		return nil, fail(NotAllowed, "%s matches no allow pattern", name)
	}
	if r.Auth.Method == message.AuthSharedKeyMIC {
		return nil, fail(PSKRejected, "pre-shared keys are not allowed (TS 33.320 §7.2.5.1)")
	}

	chain, err := a.verifyChain(r.Certs)
	if err != nil {
		return nil, err
	}
	leaf := chain[0]
	if !hasDNSName(leaf, name) {
		return nil, fail(IDMismatch, "IDi %s is not in the certificate (names %q)", name, leaf.DNSNames)
	}
	if err := crypto.VerifyAuth(leaf.PublicKey, r.Auth, r.Octets, a.AllowSHA1); err != nil {
		return nil, fail(BadSignature, "%w", err)
	}

	if a.Revocation != nil {
		if err := a.Revocation.Check(ctx, chain); errors.Is(err, revoke.ErrRevoked) {
			return nil, fail(Revoked, "%w", err)
		} else if err != nil {
			return nil, fail(RevocationUnknown, "%w", err)
		}
	}
	if a.Authorizer != nil {
		if err := a.Authorizer.Authorize(ctx, name, leaf); err != nil {
			return nil, fail(NotAuthorized, "%w", err)
		}
	}
	return &Peer{Identity: name, Chain: chain, X2: matchAny(a.X2, name)}, nil
}

func (a *Authenticator) verifyChain(certs []*message.Cert) ([]*x509.Certificate, error) {
	if len(certs) == 0 {
		return nil, fail(NoCertificate, "no CERT payload")
	}
	if len(certs) > a.MaxCerts {
		return nil, fail(TooManyCerts, "%d certificates, at most %d are allowed", len(certs), a.MaxCerts)
	}
	var parsed []*x509.Certificate
	intermediates := x509.NewCertPool()
	for i, c := range certs {
		if c.Encoding != message.CertX509Signature {
			return nil, fail(BadCertificate, "certificate %d has encoding %d", i+1, c.Encoding)
		}
		x, err := x509.ParseCertificate(c.Data)
		if err != nil {
			return nil, fail(BadCertificate, "certificate %d: %w", i+1, err)
		}
		parsed = append(parsed, x)
		if i > 0 {
			intermediates.AddCert(x)
		}
	}
	leaf := parsed[0]
	if err := checkKey(leaf); err != nil {
		return nil, fail(BadCertificate, "%w", err)
	}

	// Roots must never be nil: Go would then trust the public web PKI.
	roots := x509.NewCertPool()
	for _, r := range a.Roots {
		roots.AddCert(r)
	}
	now := time.Now
	if a.Now != nil {
		now = a.Now
	}
	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates, CurrentTime: now(),
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		var invalid x509.CertificateInvalidError
		var unknown x509.UnknownAuthorityError
		switch {
		case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
			return nil, fail(Expired, "%w", err)
		case errors.As(err, &unknown):
			return nil, fail(UnknownCA, "%w", err)
		}
		return nil, fail(BadCertificate, "%w", err)
	}
	for _, c := range chains {
		if len(c)-1 <= a.MaxCerts {
			return c, nil
		}
	}
	return nil, fail(TooManyCerts, "path of %d certificates", len(chains[0])-1)
}

func checkKey(c *x509.Certificate) error {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 {
			return fmt.Errorf("RSA key of %d bits, at least 2048 are required", k.N.BitLen())
		}
	case *ecdsa.PublicKey:
		if k.Params().BitSize < 256 {
			return fmt.Errorf("ECDSA curve %s is too small", k.Params().Name)
		}
	default:
		return fmt.Errorf("unsupported key type %T", k)
	}
	if c.KeyUsage != 0 && c.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return errors.New("the certificate may not be used for signatures")
	}
	return nil
}

func hasDNSName(c *x509.Certificate, name string) bool {
	for _, n := range c.DNSNames {
		if strings.EqualFold(n, name) {
			return true
		}
	}
	return false
}

func matchAny(patterns []string, name string) bool {
	for _, p := range patterns {
		if ok, err := path.Match(strings.ToLower(p), name); ok && err == nil {
			return true
		}
	}
	return false
}
