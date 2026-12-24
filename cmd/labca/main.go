// Command labca publishes the revocation status of the lab certificates: a CRL for every CA
// (GET /NAME.crl) and an OCSP responder (POST /ocsp). FOR THE LAB ONLY: it signs with CA keys
// that lie next to it in a folder.
//
//	go run ./cmd/labca -pki lab/pki -listen 172.16.0.2:8080 -revoked lab/pki/revoked.txt
//
// The revoked file has one certificate name per line, for example "henb-0001". It is read for
// every request, so an edit takes effect at once.
package main

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ocsp"
)

type labCA struct {
	dir, revoked string
	validity     time.Duration
}

func readPEM(file string) ([]byte, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	p, _ := pem.Decode(b)
	if p == nil {
		return nil, fmt.Errorf("%s: not a PEM file", file)
	}
	return p.Bytes, nil
}

func (l labCA) cert(name string) (*x509.Certificate, error) {
	der, err := readPEM(filepath.Join(l.dir, name+".crt"))
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func (l labCA) ca(name string) (*x509.Certificate, crypto.Signer, error) {
	c, err := l.cert(name)
	if err != nil {
		return nil, nil, err
	}
	der, err := readPEM(filepath.Join(l.dir, name+".key"))
	if err != nil {
		return nil, nil, err
	}
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, nil, err
	}
	s, ok := k.(crypto.Signer)
	if !ok || !c.IsCA {
		return nil, nil, fmt.Errorf("%s is not a CA", name)
	}
	return c, s, nil
}

// revokedCerts returns the certificates named in the revoked file.
func (l labCA) revokedCerts() ([]*x509.Certificate, error) {
	b, err := os.ReadFile(l.revoked)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []*x509.Certificate
	for _, name := range strings.Fields(string(b)) {
		c, err := l.cert(filepath.Base(name))
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

func (l labCA) crl(name string) ([]byte, error) {
	ca, key, err := l.ca(name)
	if err != nil {
		return nil, err
	}
	revoked, err := l.revokedCerts()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	t := &x509.RevocationList{Number: big.NewInt(now.UnixMilli()), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(l.validity)}
	for _, c := range revoked {
		if c.CheckSignatureFrom(ca) == nil {
			t.RevokedCertificateEntries = append(t.RevokedCertificateEntries, x509.RevocationListEntry{SerialNumber: c.SerialNumber, RevocationTime: now})
		}
	}
	return x509.CreateRevocationList(rand.Reader, t, ca, key)
}

// issuerOf finds the CA that an OCSP request asks about.
func (l labCA) issuerOf(r *ocsp.Request) (*x509.Certificate, crypto.Signer, error) {
	files, err := filepath.Glob(filepath.Join(l.dir, "*.crt"))
	if err != nil {
		return nil, nil, err
	}
	for _, f := range files {
		ca, key, err := l.ca(strings.TrimSuffix(filepath.Base(f), ".crt"))
		if err != nil {
			continue // not a CA
		}
		var spki struct {
			Algorithm pkix.AlgorithmIdentifier
			Key       asn1.BitString
		}
		if _, err := asn1.Unmarshal(ca.RawSubjectPublicKeyInfo, &spki); err != nil {
			continue
		}
		h := r.HashAlgorithm.New()
		h.Write(spki.Key.RightAlign())
		if string(h.Sum(nil)) == string(r.IssuerKeyHash) {
			return ca, key, nil
		}
	}
	return nil, nil, errors.New("unknown issuer")
}

func (l labCA) ocsp(body []byte) ([]byte, error) {
	r, err := ocsp.ParseRequest(body)
	if err != nil {
		return nil, err
	}
	ca, key, err := l.issuerOf(r)
	if err != nil {
		return nil, err
	}
	revoked, err := l.revokedCerts()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	t := ocsp.Response{Status: ocsp.Good, SerialNumber: r.SerialNumber, ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(l.validity)}
	for _, c := range revoked {
		if c.SerialNumber.Cmp(r.SerialNumber) == 0 {
			t.Status, t.RevokedAt = ocsp.Revoked, now
		}
	}
	return ocsp.CreateResponse(ca, ca, t, key)
}

func main() {
	var l labCA
	flag.StringVar(&l.dir, "pki", "lab/pki", "folder made by cmd/mkpki")
	flag.StringVar(&l.revoked, "revoked", "lab/pki/revoked.txt", "names of the revoked certificates")
	flag.DurationVar(&l.validity, "validity", time.Hour, "time until NextUpdate")
	listen := flag.String("listen", "127.0.0.1:8080", "address")
	flag.Parse()

	answer := func(w http.ResponseWriter, what string, b []byte, err error) {
		if err != nil {
			log.Printf("%s: %v", what, err)
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		log.Printf("%s: %d bytes", what, len(b))
		w.Write(b)
	}
	http.HandleFunc("GET /{file}", func(w http.ResponseWriter, r *http.Request) {
		name, ok := strings.CutSuffix(filepath.Base(r.PathValue("file")), ".crl")
		if !ok {
			http.NotFound(w, r)
			return
		}
		b, err := l.crl(name)
		answer(w, name+".crl", b, err)
	})
	http.HandleFunc("POST /ocsp", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		if err == nil {
			body, err = l.ocsp(body)
		}
		answer(w, "ocsp", body, err)
	})
	log.Printf("labca on %s", *listen)
	log.Fatal(http.ListenAndServe(*listen, nil))
}
