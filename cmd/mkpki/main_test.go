package main

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// get returns ids[name]. If buildAll did not create that certificate, it stops the test with
// a clear message instead of crashing on a nil pointer. Use it for every lookup.
func get(t *testing.T, ids map[string]*identity, name string) *identity {
	t.Helper()
	id, ok := ids[name]
	if !ok {
		t.Fatalf("buildAll did not create %q", name)
	}
	return id
}

// pool returns a certificate pool holding the named certificates.
func pool(t *testing.T, ids map[string]*identity, names ...string) *x509.CertPool {
	t.Helper()
	p := x509.NewCertPool()
	for _, name := range names {
		p.AddCert(get(t, ids, name).cert)
	}
	return p
}

// verify runs X.509 path validation the way the SeGW will (ARCHITECTURE.md §6.7 step 4):
// only the given roots are trusted, and any extended key usage is accepted.
func verify(cert *x509.Certificate, roots, intermediates *x509.CertPool, now time.Time) ([][]*x509.Certificate, error) {
	return cert.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
}

// TestBuildAll checks that every certificate behaves as PLAN.md Phase A1 requires.
func TestBuildAll(t *testing.T) {
	now := time.Now()
	ids, err := buildAll(now)
	if err != nil {
		t.Fatalf("buildAll: %v", err)
	}

	cas := []string{"operator-root", "vendor-root", "vendor-int", "rogue-root",
		"long-int-1", "long-int-2", "long-int-3", "long-int-4"}
	leaves := []string{"segw", "henb-0001", "henb-0002", "henb-expired", "henb-notyet",
		"henb-wrongsan", "henb-unknownca", "henb-longchain", "not-a-ca", "henb-badca"}

	t.Run("all certificates exist with the right CA flag", func(t *testing.T) {
		if got, want := len(ids), len(cas)+len(leaves); got != want {
			t.Errorf("buildAll created %d certificates, want %d", got, want)
		}
		for _, name := range cas {
			if !get(t, ids, name).cert.IsCA {
				t.Errorf("%s: IsCA = false, want true", name)
			}
		}
		for _, name := range leaves {
			if get(t, ids, name).cert.IsCA {
				t.Errorf("%s: IsCA = true, want false", name)
			}
		}
	})

	t.Run("key types", func(t *testing.T) {
		if alg := get(t, ids, "henb-0001").cert.PublicKeyAlgorithm; alg != x509.RSA {
			t.Errorf("henb-0001: key algorithm %v, want RSA", alg)
		}
		if alg := get(t, ids, "henb-0002").cert.PublicKeyAlgorithm; alg != x509.ECDSA {
			t.Errorf("henb-0002: key algorithm %v, want ECDSA", alg)
		}
	})

	// The HeNB certificates, checked against the vendor chain. not-a-ca is in the
	// intermediates pool on purpose: without it henb-badca would fail for the wrong reason
	// ("unknown authority" instead of "parent certificate cannot sign ...").
	vendorRoots := pool(t, ids, "vendor-root")
	vendorInts := pool(t, ids, "vendor-int", "not-a-ca")

	tests := []struct {
		name    string
		wantErr string // "" means the chain must verify; otherwise text the error must contain
	}{
		{"henb-0001", ""},
		{"henb-0002", ""},
		{"henb-expired", "expired or is not yet valid"},
		{"henb-notyet", "expired or is not yet valid"},
		{"henb-unknownca", "signed by unknown authority"},
		{"henb-badca", "parent certificate cannot sign this kind of certificate"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cert := get(t, ids, tc.name).cert
			_, err := verify(cert, vendorRoots, vendorInts, now)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("should verify, got: %v", err)
			case tc.wantErr != "" && err == nil:
				t.Fatalf("should fail with %q, but verified", tc.wantErr)
			case tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr):
				t.Fatalf("failed for the wrong reason:\n got: %v\nwant: ...%s...", err, tc.wantErr)
			}
			// A good certificate must also carry its own FQDN (TS 33.320 §7.2.5.2.1).
			if tc.wantErr == "" {
				if err := cert.VerifyHostname(tc.name + ".vendor.test"); err != nil {
					t.Errorf("identity check: %v", err)
				}
			}
		})
	}

	t.Run("segw", func(t *testing.T) {
		cert := get(t, ids, "segw").cert
		if _, err := verify(cert, pool(t, ids, "operator-root"), nil, now); err != nil {
			t.Errorf("should verify against operator-root: %v", err)
		}
		if err := cert.VerifyHostname("segw.operator.test"); err != nil {
			t.Errorf("identity check: %v", err)
		}
		// The SeGW and the HeNBs are vouched for by different CAs (TS 33.320 §8.5.2 NOTE 0):
		// the vendor roots must not vouch for the SeGW.
		if _, err := verify(cert, vendorRoots, vendorInts, now); err == nil {
			t.Error("verified against the vendor roots; it must only verify against operator-root")
		}
	})

	// The next two are valid X.509 chains. The SeGW rejects them later, for reasons X.509
	// path validation does not check (ARCHITECTURE.md §6.7 steps 5 and 6).

	t.Run("henb-wrongsan", func(t *testing.T) {
		cert := get(t, ids, "henb-wrongsan").cert
		if _, err := verify(cert, vendorRoots, vendorInts, now); err != nil {
			t.Fatalf("chain should verify: %v", err)
		}
		if err := cert.VerifyHostname("henb-wrongsan.vendor.test"); err == nil {
			t.Error("identity check passed; the SAN must not match its own name")
		}
	})

	t.Run("henb-longchain", func(t *testing.T) {
		cert := get(t, ids, "henb-longchain").cert
		longInts := pool(t, ids, "long-int-1", "long-int-2", "long-int-3", "long-int-4")
		chains, err := verify(cert, vendorRoots, longInts, now)
		if err != nil {
			t.Fatalf("chain should verify: %v", err)
		}
		// leaf + 4 intermediates + root = 6; the HeNB would send 5, more than the 4 that
		// TS 33.320 §7.2.4 allows.
		if got := len(chains[0]); got != 6 {
			t.Errorf("chain length %d, want 6", got)
		}
	})
}

// TestWriteFiles checks that both files read back correctly and that the key is private.
func TestWriteFiles(t *testing.T) {
	now := time.Now()
	for _, kt := range []keyType{rsaKey, ecdsaKey} {
		id, err := issue(spec{name: "x", isCA: true, notBefore: now, notAfter: now.Add(time.Hour), keyType: kt}, nil)
		if err != nil {
			t.Fatalf("issue: %v", err)
		}
		dir := t.TempDir()
		if err := writeFiles(dir, "x", id); err != nil {
			t.Fatalf("writeFiles: %v", err)
		}

		// The certificate must come back byte for byte.
		block := readPEM(t, filepath.Join(dir, "x.crt"), "CERTIFICATE")
		if !bytes.Equal(block.Bytes, id.cert.Raw) {
			t.Errorf("keyType %d: x.crt does not contain the original certificate", kt)
		}

		// The key must parse and be the private half of the certificate's public key.
		block = readPEM(t, filepath.Join(dir, "x.key"), "PRIVATE KEY")
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			t.Fatalf("keyType %d: parsing x.key: %v", kt, err)
		}
		pub := parsed.(crypto.Signer).Public()
		if !id.cert.PublicKey.(interface{ Equal(crypto.PublicKey) bool }).Equal(pub) {
			t.Errorf("keyType %d: x.key does not match the certificate's public key", kt)
		}

		wantMode(t, filepath.Join(dir, "x.key"), 0o600)
	}
}

// TestWriteFilesTightensExistingKey covers re-running mkpki over an existing folder:
// os.WriteFile keeps the permissions of a file that already exists, so a key file left
// with loose permissions would silently stay readable by everyone.
func TestWriteFilesTightensExistingKey(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "x.key")
	if err := os.WriteFile(keyPath, []byte("old key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyPath, 0o644); err != nil { // exact mode, independent of umask
		t.Fatal(err)
	}

	now := time.Now()
	id, err := issue(spec{name: "x", isCA: true, notBefore: now, notAfter: now.Add(time.Hour)}, nil)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if err := writeFiles(dir, "x", id); err != nil {
		t.Fatalf("writeFiles: %v", err)
	}
	wantMode(t, keyPath, 0o600)
}

// readPEM reads path and returns its single PEM block, which must be of type wantType.
func readPEM(t *testing.T, path, wantType string) *pem.Block {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	block, rest := pem.Decode(data)
	if block == nil {
		t.Fatalf("%s: no PEM block", path)
	}
	if block.Type != wantType {
		t.Fatalf("%s: PEM type %q, want %q", path, block.Type, wantType)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		t.Fatalf("%s: unexpected data after the PEM block", path)
	}
	return block
}

// wantMode fails the test unless path has exactly the given permission bits.
func wantMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Errorf("%s: mode %v, want %v", filepath.Base(path), got, want)
	}
}
