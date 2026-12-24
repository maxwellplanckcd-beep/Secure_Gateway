package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"net/netip"
	"sync"
	"time"
)

// cookieJar makes and checks cookies without storing anything per HeNB (RFC 7296 §2.6):
//
//	cookie = version of the secret ‖ HMAC-SHA256(secret, Ni ‖ address ‖ SPIi)
//
// The secret changes every minute. The previous one stays valid for another minute.
type cookieJar struct {
	mu      sync.Mutex
	secrets [2][32]byte // indexed by version&1
	version byte
	changed time.Time
	now     func() time.Time
}

const cookieLifetime = time.Minute

func newCookieJar() *cookieJar {
	j := &cookieJar{now: time.Now}
	rand.Read(j.secrets[0][:])
	rand.Read(j.secrets[1][:])
	j.changed = j.now()
	return j
}

func (j *cookieJar) rotate() {
	now := j.now()
	for steps := 0; now.Sub(j.changed) >= cookieLifetime; steps++ {
		if steps == 2 { // a long quiet time: both secrets are new already
			j.changed = now
			break
		}
		j.version++
		rand.Read(j.secrets[j.version&1][:])
		j.changed = j.changed.Add(cookieLifetime)
	}
}

func (j *cookieJar) mac(version byte, ni []byte, ip netip.Addr, spii [8]byte) []byte {
	m := hmac.New(sha256.New, j.secrets[version&1][:])
	m.Write(ni)
	m.Write(ip.AsSlice())
	m.Write(spii[:])
	return append([]byte{version}, m.Sum(nil)...)
}

func (j *cookieJar) make(ni []byte, ip netip.Addr, spii [8]byte) []byte {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.rotate()
	return j.mac(j.version, ni, ip, spii)
}

func (j *cookieJar) valid(cookie, ni []byte, ip netip.Addr, spii [8]byte) bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.rotate()
	if len(cookie) == 0 || (cookie[0] != j.version && cookie[0] != j.version-1) {
		return false
	}
	return hmac.Equal(cookie, j.mac(cookie[0], ni, ip, spii))
}
