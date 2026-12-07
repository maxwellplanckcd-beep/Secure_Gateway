// Command mkpki generates the test PKI for the SeGW lab (PLAN.md Phase A1).
//
// Usage:
//
//	go run ./cmd/mkpki -out lab/pki
//
// It writes NAME.crt and NAME.key (PEM) for every certificate created in buildAll.
//
// Background reading, in this order:
//  1. /usr/lib/golang/src/crypto/tls/generate_cert.go: Go's own small program that makes one
//     self-signed certificate. It does most of what this file needs; read all of it first.
//  2. go doc crypto/x509.Certificate      (the template fields)
//     go doc crypto/x509.CreateCertificate
//     go doc crypto/x509.Certificate.Verify and go doc crypto/x509.VerifyOptions (for the test)
//  3. RFC 5280 (third_party/specs/rfc/rfc5280.txt), skim only: §4.1 basic fields,
//     §4.2.1.3 key usage, §4.2.1.6 subject alternative name, §4.2.1.9 basic constraints.
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

// keyType selects the kind of key pair to generate.
type keyType int

const (
	rsaKey   keyType = iota // RSA, 2048 bits
	ecdsaKey                // ECDSA on curve P-256
)

// spec describes one certificate to issue.
type spec struct {
	name      string    // file name without extension, also used as the CommonName
	dnsName   string    // the FQDN for the subjectAltName; empty for CAs
	isCA      bool      // true for root and intermediate CAs
	notBefore time.Time // start of validity
	notAfter  time.Time // end of validity
	keyType   keyType
}

// identity is an issued certificate together with its private key.
type identity struct {
	cert *x509.Certificate
	key  crypto.Signer // *rsa.PrivateKey and *ecdsa.PrivateKey both implement crypto.Signer
}

// newKey generates a private key of the given type.
//
// Read: go doc crypto/rsa.GenerateKey, go doc crypto/ecdsa.GenerateKey, go doc crypto/elliptic.P256
func newKey(kt keyType) (crypto.Signer, error) {

	switch kt {
	case rsaKey:
		return rsa.GenerateKey(rand.Reader, 2048)
	case ecdsaKey:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	default:
		return nil, fmt.Errorf("unknown key type %d", kt)
	}
}

// newSerial returns a random positive 128-bit certificate serial number.
//
// Read: go doc crypto/rand.Int, go doc math/big.Int.Lsh
func newSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
}

// issue generates a key pair and a certificate for s, signed by parent.
// A nil parent makes a self-signed certificate, i.e. a root CA.
func issue(s spec, parent *identity) (*identity, error) {
	key, err := newKey(s.keyType)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", s.name, err)
	}
	serial, err := newSerial()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", s.name, err)
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: s.name},
		NotBefore:             s.notBefore,
		NotAfter:              s.notAfter,
		BasicConstraintsValid: true,
		IsCA:                  s.isCA,
	}
	if s.isCA {
		template.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	} else {
		template.KeyUsage = x509.KeyUsageDigitalSignature
	}
	if s.dnsName != "" {
		template.DNSNames = []string{s.dnsName}
	}
	if parent == nil {
		parent = &identity{cert: template, key: key}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent.cert, key.Public(), parent.key)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", s.name, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", s.name, err)
	}
	return &identity{cert: cert, key: key}, nil
}

// writeFiles writes id as dir/name.crt and dir/name.key in PEM format.
//
// Read: go doc encoding/pem.EncodeToMemory, go doc crypto/x509.MarshalPKCS8PrivateKey,
// go doc os.WriteFile, go doc path/filepath.Join
func writeFiles(dir, name string, id *identity) error {
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: id.cert.Raw})
	if err := os.WriteFile(filepath.Join(dir, name+".crt"), certPEM, 0o644); err != nil {
		return fmt.Errorf("writing %s.crt: %w", name, err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(id.key)
	if err != nil {
		return fmt.Errorf("marshaling %s.key: %w", name, err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := os.Remove(filepath.Join(dir, name+".key")); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("removing old %s.key: %w", name, err)
	}
	if err := os.WriteFile(filepath.Join(dir, name+".key"), keyPEM, 0o600); err != nil {
		return fmt.Errorf("writing %s.key: %w", name, err)
	}
	return nil
}

// buildAll issues every certificate of the lab PKI and returns them keyed by file name.
// now is a parameter (not time.Now() inside) so tests can control time.
//
// The names it must return (the test and the lab rely on them):
//
//	operator-root, segw
//	vendor-root, vendor-int, henb-0001 (RSA), henb-0002 (ECDSA)
//	henb-expired, henb-notyet, henb-wrongsan
//	rogue-root, henb-unknownca
//	long-int-1 … long-int-4, henb-longchain
//	not-a-ca, henb-badca
func buildAll(now time.Time) (map[string]*identity, error) {
	ids := make(map[string]*identity)
	from, until := now.Add(-time.Hour), now.Add(10*365*24*time.Hour) // 1 h back: tolerate clock skew
	// add issues one certificate, stores it under s.name, and returns it.
	add := func(s spec, parent *identity) (*identity, error) {
		id, err := issue(s, parent)
		if err != nil {
			return nil, err
		}
		ids[s.name] = id
		return id, nil
	}
	// Worked example: the operator side. Follow this pattern for the rest.
	operatorRoot, err := add(spec{name: "operator-root", isCA: true, notBefore: from, notAfter: until}, nil)
	if err != nil {
		return nil, err
	}
	if _, err := add(spec{name: "segw", dnsName: "segw.operator.test", notBefore: from, notAfter: until}, operatorRoot); err != nil {
		return nil, err
	}
	vendorRoot, err := add(spec{name: "vendor-root", isCA: true, notBefore: from, notAfter: until}, nil)
	if err != nil {
		return nil, err
	}
	vendorInt, err := add(spec{name: "vendor-int", isCA: true, notBefore: from, notAfter: until}, vendorRoot)
	if err != nil {
		return nil, err
	}
	if _, err := add(spec{name: "henb-0001", dnsName: "henb-0001.vendor.test", notBefore: from, notAfter: until, keyType: rsaKey}, vendorInt); err != nil {
		return nil, err
	}
	if _, err := add(spec{name: "henb-0002", dnsName: "henb-0002.vendor.test", notBefore: from, notAfter: until, keyType: ecdsaKey}, vendorInt); err != nil {
		return nil, err
	}
	if _, err := add(spec{name: "henb-expired", dnsName: "henb-expired.vendor.test", notBefore: now.Add(-48 * time.Hour), notAfter: now.Add(-24 * time.Hour)}, vendorInt); err != nil {
		return nil, err
	}
	if _, err := add(spec{name: "henb-notyet", dnsName: "henb-notyet.vendor.test", notBefore: now.Add(24 * time.Hour), notAfter: now.Add(48 * time.Hour)}, vendorInt); err != nil {
		return nil, err
	}
	if _, err := add(spec{name: "henb-wrongsan", dnsName: "someone-else.vendor.test", notBefore: from, notAfter: until}, vendorInt); err != nil {
		return nil, err
	}
	rogueRoot, err := add(spec{name: "rogue-root", isCA: true, notBefore: from, notAfter: until}, nil)
	if err != nil {
		return nil, err
	}
	if _, err := add(spec{name: "henb-unknownca", dnsName: "henb-unknownca.vendor.test", notBefore: from, notAfter: until}, rogueRoot); err != nil {
		return nil, err
	}
	longInt := vendorRoot
	for i := 1; i <= 4; i++ {
		name := fmt.Sprintf("long-int-%d", i)
		longInt, err = add(spec{name: name, isCA: true, notBefore: from, notAfter: until}, longInt)
		if err != nil {
			return nil, err
		}
	}
	if _, err := add(spec{name: "henb-longchain", dnsName: "henb-longchain.vendor.test", notBefore: from, notAfter: until}, longInt); err != nil {
		return nil, err
	}
	notACa, err := add(spec{name: "not-a-ca", dnsName: "not-a-ca.vendor.test", isCA: false, notBefore: from, notAfter: until}, vendorInt)
	if err != nil {
		return nil, err
	}
	if _, err := add(spec{name: "henb-badca", dnsName: "henb-badca.vendor.test", notBefore: from, notAfter: until}, notACa); err != nil {
		return nil, err
	}
	return ids, nil
}

func main() {
	out := flag.String("out", "lab/pki", "directory to write the certificates and keys into")
	flag.Parse()
	err := os.MkdirAll(*out, 0o700)
	if err != nil {
		log.Fatal(err)
	}
	ids, err := buildAll(time.Now())
	if err != nil {
		log.Fatal(err)
	}
	for name, id := range ids {
		if err := writeFiles(*out, name, id); err != nil {
			log.Fatal(err)
		}
	}
	log.Printf("Wrote %d certificates and keys into %s", len(ids), *out)
}
