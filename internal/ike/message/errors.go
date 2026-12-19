package message

import (
	"errors"
	"fmt"
)

// Errors returned for malformed input. Decode wraps them with context, so test them with
// errors.Is, never by comparing strings.
var (
	// ErrTruncated: the input ends before a field that must be there.
	ErrTruncated = errors.New("ike: message truncated")
	// ErrBadLength: a length field disagrees with the data around it.
	ErrBadLength = errors.New("ike: inconsistent length")
	// ErrUnsupportedVersion: the major version is not 2. A responder answers with
	// INVALID_MAJOR_VERSION (RFC 7296 §2.5).
	ErrUnsupportedVersion = errors.New("ike: unsupported major version")
)

// UnsupportedCriticalPayloadError reports a payload type this package does not know, sent
// with the critical bit set. A responder answers with UNSUPPORTED_CRITICAL_PAYLOAD and
// the payload type as notification data (RFC 7296 §2.5, §3.10.1).
type UnsupportedCriticalPayloadError struct {
	Type PayloadType
}

func (e *UnsupportedCriticalPayloadError) Error() string {
	return fmt.Sprintf("ike: unsupported critical payload %v", e.Type)
}
