// Package testpki makes throw-away certificates, CRLs and OCSP answers for tests. The lab
// uses cmd/mkpki instead, which writes files.
package testpki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
)

// ID is a certificate with its private key.
type ID struct {
	Cert  *x509.Certificate
	Key   crypto.Signer
	Chain []*x509.Certificate // the issuing CAs, nearest first, without the root
}

var serial struct {
	sync.Mutex
	n int64
}

// Issue makes a certificate. A nil parent makes it self-signed. edit may change the template.
func Issue(t testing.TB, name string, parent *ID, isCA bool, edit func(*x509.Certificate)) *ID {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return IssueKey(t, name, key, parent, isCA, edit)
}

// IssueRSA is Issue with an RSA key.
func IssueRSA(t testing.TB, name string, bits int, parent *ID) *ID {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return IssueKey(t, name, key, parent, false, nil)
}

// IssueKey is Issue with a given key.
func IssueKey(t testing.TB, name string, key crypto.Signer, parent *ID, isCA bool, edit func(*x509.Certificate)) *ID {
	t.Helper()
	serial.Lock()
	serial.n++
	n := serial.n
	serial.Unlock()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(n), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true, IsCA: isCA, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	if isCA {
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	} else {
		tmpl.DNSNames = []string{name}
	}
	if edit != nil {
		edit(tmpl)
	}
	issuer, signer := tmpl, key
	id := &ID{Key: key}
	if parent != nil {
		issuer, signer = parent.Cert, parent.Key
		if parent.Cert.CheckSignatureFrom(parent.Cert) != nil { // not a root
			id.Chain = append([]*x509.Certificate{parent.Cert}, parent.Chain...)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	if id.Cert, err = x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
	return id
}

// WriteFiles writes dir/name.crt and dir/name.key as PEM and returns their paths.
func (id *ID) WriteFiles(t testing.TB, dir, name string) (crt, key string) {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(id.Key)
	if err != nil {
		t.Fatal(err)
	}
	crt, key = filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
	for file, b := range map[string]*pem.Block{
		crt: {Type: "CERTIFICATE", Bytes: id.Cert.Raw},
		key: {Type: "PRIVATE KEY", Bytes: der},
	} {
		if err := os.WriteFile(file, pem.EncodeToMemory(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return crt, key
}

// CRL makes a revocation list signed by ca.
func CRL(t testing.TB, ca *ID, nextUpdate time.Time, revoked ...*ID) []byte {
	t.Helper()
	tmpl := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: time.Now().Add(-time.Hour), NextUpdate: nextUpdate}
	for _, r := range revoked {
		tmpl.RevokedCertificateEntries = append(tmpl.RevokedCertificateEntries,
			x509.RevocationListEntry{SerialNumber: r.Cert.SerialNumber, RevocationTime: time.Now()})
	}
	der, err := x509.CreateRevocationList(rand.Reader, tmpl, ca.Cert, ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// Server is an HTTP server for CRLs (GET /crl) and OCSP (POST /ocsp).
type Server struct {
	*httptest.Server
	mu       sync.Mutex
	crl      []byte
	ocsp     map[string]ocsp.Response // by serial number
	signer   *ID                      // signs OCSP answers
	issuer   *ID
	requests int
}

// NewServer starts a server that answers for ca.
func NewServer(t testing.TB, ca *ID) *Server {
	s := &Server{ocsp: map[string]ocsp.Response{}, signer: ca, issuer: ca}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /crl", func(w http.ResponseWriter, _ *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.requests++
		if s.crl == nil {
			http.Error(w, "no CRL", http.StatusServiceUnavailable)
			return
		}
		w.Write(s.crl)
	})
	mux.HandleFunc("POST /ocsp", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.requests++
		body, _ := io.ReadAll(r.Body)
		req, err := ocsp.ParseRequest(body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		tmpl, ok := s.ocsp[req.SerialNumber.String()]
		if !ok {
			tmpl.Status = ocsp.Unknown
		}
		tmpl.SerialNumber = req.SerialNumber
		if tmpl.ThisUpdate.IsZero() {
			tmpl.ThisUpdate = time.Now().Add(-time.Minute)
		}
		if tmpl.NextUpdate.IsZero() {
			tmpl.NextUpdate = time.Now().Add(time.Hour)
		}
		der, err := ocsp.CreateResponse(s.issuer.Cert, s.signer.Cert, tmpl, s.signer.Key)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Write(der)
	})
	s.Server = httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return s
}

// SetCRL replaces the CRL; nil makes the server answer with an error.
func (s *Server) SetCRL(der []byte) { s.mu.Lock(); defer s.mu.Unlock(); s.crl = der }

// SetOCSP sets the answer for one certificate.
func (s *Server) SetOCSP(id *ID, r ocsp.Response) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ocsp[id.Cert.SerialNumber.String()] = r
}

// SetSigner makes another identity sign the OCSP answers.
func (s *Server) SetSigner(id *ID) { s.mu.Lock(); defer s.mu.Unlock(); s.signer = id }

// Requests returns how many requests there were.
func (s *Server) Requests() int { s.mu.Lock(); defer s.mu.Unlock(); return s.requests }
