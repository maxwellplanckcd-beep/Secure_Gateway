package sa

import (
	"errors"
	"slices"
	"time"

	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/crypto"
	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/ike/message"
)

// Limits for reassembling a fragmented request (RFC 7383, ARCHITECTURE.md §6.10).
const (
	maxFragments    = 16
	maxReassembled  = 32 << 10
	fragmentTimeout = 10 * time.Second
)

var errNotEncrypted = errors.New("ike: message without an encrypted payload")

// ikeSA is one IKE SA: its keys and its message ID state. A session has one, and a second
// for a short time after a rekey.
type ikeSA struct {
	spii, spir [8]byte
	suite      crypto.Suite
	keys       crypto.Keys
	in, out    *crypto.Protector

	// Requests from the HeNB.
	expect   uint32   // the message ID of its next request
	lastResp [][]byte // our answer to request expect-1, kept for retransmissions
	frags    fragments

	// Requests from us. The window size is 1: one at a time.
	nextID  uint32
	pending *request
	queue   []*request

	hard   time.Time // must have been rekeyed or deleted by then
	remove time.Time // set after a rekey: forget this SA then
}

// request is a request of ours that waits for its answer.
type request struct {
	payloads []message.Payload
	id       uint32
	msgs     [][]byte
	tries    int
	wait     time.Duration
	next     time.Time // next retransmission, or giving up
	done     func()    // called when the answer arrives
}

func newIKESA(suite crypto.Suite, skeyseed, ni, nr []byte, spii, spir [8]byte, hard time.Time) (*ikeSA, error) {
	i := &ikeSA{spii: spii, spir: spir, suite: suite, hard: hard,
		keys: crypto.DeriveKeys(suite, skeyseed, ni, nr, spii, spir)}
	var err error
	if i.in, err = crypto.NewProtector(suite, i.keys.Ei, i.keys.Ai); err != nil {
		return nil, err
	}
	i.out, err = crypto.NewProtector(suite, i.keys.Er, i.keys.Ar)
	return i, err
}

func (i *ikeSA) header(x message.ExchangeType, id uint32, response bool) message.Header {
	h := message.Header{SPIi: i.spii, SPIr: i.spir, Version: 0x20, Exchange: x, MessageID: id}
	if response {
		h.Flags = message.FlagResponse
	}
	return h
}

// fragments collects the pieces of one request.
type fragments struct {
	id      uint32
	parts   [][]byte // nil until received
	first   message.PayloadType
	missing int
	size    int
	started time.Time
}

// open checks and decrypts a message. complete is false while fragments are missing. After
// ErrAuthFailed or errNotEncrypted the message must be ignored; other errors mean that the
// real peer sent something malformed.
func (i *ikeSA) open(raw []byte, m *message.Message, now time.Time) (ps []message.Payload, complete bool, err error) {
	if len(m.Payloads) == 0 {
		return nil, false, errNotEncrypted
	}
	switch q := m.Payloads[len(m.Payloads)-1].(type) {
	case *message.Encrypted:
		ps, err = i.in.Open(raw, q)
		return ps, true, err
	case *message.EncryptedFragment:
		part, err := i.in.OpenFragment(raw, q)
		if err != nil {
			return nil, false, err
		}
		whole, first := i.frags.add(m.Header.MessageID, q, part, now)
		if whole == nil {
			return nil, false, nil
		}
		ps, err = message.DecodePayloads(first, whole)
		return ps, true, err
	}
	return nil, false, errNotEncrypted
}

// add stores one authenticated piece and returns the whole plaintext once it is complete.
func (f *fragments) add(id uint32, q *message.EncryptedFragment, part []byte, now time.Time) ([]byte, message.PayloadType) {
	number, total := int(q.Number), int(q.Total)
	if number == 0 || number > total || total > maxFragments {
		return nil, 0
	}
	// A larger total means that the HeNB started again with smaller pieces (RFC 7383 §2.6.1).
	if f.parts == nil || f.id != id || total > len(f.parts) || now.After(f.started.Add(fragmentTimeout)) {
		*f = fragments{id: id, parts: make([][]byte, total), missing: total, started: now}
	}
	if total != len(f.parts) || f.parts[number-1] != nil || f.size+len(part) > maxReassembled {
		return nil, 0
	}
	if number == 1 {
		f.first = q.FirstInner
	}
	f.parts[number-1] = append([]byte{}, part...) // never nil, even when empty
	f.size += len(part)
	if f.missing--; f.missing > 0 {
		return nil, 0
	}
	whole, first := slices.Concat(f.parts...), f.first
	*f = fragments{}
	if whole == nil {
		whole = []byte{}
	}
	return whole, first
}
