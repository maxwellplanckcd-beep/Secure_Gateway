//go:build !keylog

// Package keylog writes session keys for Wireshark. It does so only in builds with
// "-tags keylog"; a normal build can't be made to write a key, whatever its config says.
package keylog

import (
	"errors"

	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/dataplane"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/crypto"
)

// Enabled says whether this build can log keys.
const Enabled = false

// Logger does nothing in this build.
type Logger struct{}

// Open fails, so that a config that asks for key logging is noticed.
func Open(string) (*Logger, error) {
	return nil, errors.New("keylog: this build has no key logging (build with -tags keylog)")
}

func (*Logger) IKE(crypto.Suite, crypto.Keys, [8]byte, [8]byte) {}
func (*Logger) ESP(dataplane.SA)                                {}
