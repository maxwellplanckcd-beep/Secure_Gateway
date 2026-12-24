//go:build keylog

// Package keylog writes session keys for Wireshark. FOR THE LAB ONLY: whoever has the file
// can read all traffic.
package keylog

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/dataplane"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/crypto"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/message"
)

// Enabled says whether this build can log keys.
const Enabled = true

// Logger appends to the two tables Wireshark reads from its profile folder. A nil Logger
// does nothing.
type Logger struct {
	mu  sync.Mutex
	dir string
}

// Open uses dir for the files ikev2_decryption_table and esp_sa.
func Open(dir string) (*Logger, error) {
	return &Logger{dir: dir}, os.MkdirAll(dir, 0o700)
}

func (l *Logger) add(file, line string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	f, err := os.OpenFile(filepath.Join(l.dir, file), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintln(f, line)
}

// IKE logs the keys of an IKE SA.
func (l *Logger) IKE(s crypto.Suite, k crypto.Keys, spii, spir [8]byte) {
	if l == nil {
		return
	}
	encr, integ := fmt.Sprintf("AES-CBC-%d [RFC3602]", s.KeyBits), "HMAC_SHA2_256_128 [RFC4868]"
	if s.Encr == message.EncrAESGCM16 {
		encr, integ = fmt.Sprintf("AES-GCM-%d with 16 octet ICV [RFC5282]", s.KeyBits), "NONE [RFC4306]"
	}
	l.add("ikev2_decryption_table", fmt.Sprintf(`%x,%x,%x,%x,"%s",%x,%x,"%s"`, spii, spir, k.Ei, k.Er, encr, k.Ai, k.Ar, integ))
}

// ESP logs the key of one ESP SA.
func (l *Logger) ESP(sa dataplane.SA) {
	if l == nil {
		return
	}
	src, dst := sa.Remote.Addr(), sa.Local.Addr()
	if sa.Dir == dataplane.Out {
		src, dst = dst, src
	}
	n := sa.KeyBits / 8
	encr, key, integ, ikey := "AES-GCM with 16 octet ICV [RFC4106]", sa.Keymat, "NULL", ""
	if sa.Alg == dataplane.AESCBCSHA256 {
		encr, key, integ, ikey = "AES-CBC [RFC3602]", sa.Keymat[:n], "HMAC-SHA-256-128 [RFC4868]", fmt.Sprintf("0x%x", sa.Keymat[n:])
	}
	l.add("esp_sa", fmt.Sprintf(`"IPv4","%v","%v","0x%08x","%s","0x%x","%s","%s"`, src, dst, sa.SPI, encr, key, integ, ikey))
}
