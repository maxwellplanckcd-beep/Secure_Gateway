//go:build linux && (amd64 || arm64)

package xfrm

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

type attr struct {
	typ  uint16
	data []byte
}

// conn is a NETLINK_XFRM request socket. One request is in flight at a time.
type conn struct {
	mu  sync.Mutex
	fd  int
	seq uint32
	buf []byte
}

func dial() (*conn, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_XFRM)
	if err != nil {
		return nil, fmt.Errorf("xfrm: netlink socket: %w", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("xfrm: netlink bind: %w", err)
	}
	// The kernel answers at once; the timeout only keeps a bug from blocking forever.
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 5}); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return &conn{fd: fd, buf: make([]byte, 64<<10)}, nil
}

func (c *conn) close() error { return unix.Close(c.fd) }

func align4(n int) int { return (n + 3) &^ 3 }

func nlmsg(typ, flags uint16, seq uint32, body []byte, attrs []attr) []byte {
	b := make([]byte, unix.NLMSG_HDRLEN)
	b = append(b, body...)
	b = append(b, make([]byte, align4(len(b))-len(b))...)
	for _, a := range attrs {
		b = binary.NativeEndian.AppendUint16(b, uint16(4+len(a.data)))
		b = binary.NativeEndian.AppendUint16(b, a.typ)
		b = append(b, a.data...)
		b = append(b, make([]byte, align4(len(b))-len(b))...)
	}
	binary.NativeEndian.PutUint32(b[0:], uint32(len(b)))
	binary.NativeEndian.PutUint16(b[4:], typ)
	binary.NativeEndian.PutUint16(b[6:], flags)
	binary.NativeEndian.PutUint32(b[8:], seq)
	return b
}

// do sends one request and waits for the kernel's verdict. It returns the body of the reply
// message, if there was one. Errors are the kernel's errno (use errors.Is).
func (c *conn) do(typ uint16, body []byte, attrs ...attr) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seq++
	req := nlmsg(typ, unix.NLM_F_REQUEST|unix.NLM_F_ACK, c.seq, body, attrs)
	defer clear(req) // may contain a key
	if err := unix.Sendto(c.fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("xfrm: netlink send: %w", err)
	}
	var reply []byte
	for {
		n, from, err := unix.Recvfrom(c.fd, c.buf, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("xfrm: netlink receive: %w", err)
		}
		if sa, ok := from.(*unix.SockaddrNetlink); !ok || sa.Pid != 0 {
			continue // not from the kernel
		}
		done, err := false, error(nil)
		forEach(c.buf[:n], func(t uint16, seq uint32, data []byte) {
			switch {
			case seq != c.seq:
			case t == unix.NLMSG_ERROR && len(data) >= 4:
				done = true
				if e := int32(binary.NativeEndian.Uint32(data)); e != 0 {
					err = unix.Errno(-e)
				}
			default:
				reply = append([]byte(nil), data...)
			}
		})
		if done {
			return reply, err
		}
	}
}

// forEach walks the netlink messages in b.
func forEach(b []byte, f func(typ uint16, seq uint32, data []byte)) {
	for len(b) >= unix.NLMSG_HDRLEN {
		n := int(binary.NativeEndian.Uint32(b))
		if n < unix.NLMSG_HDRLEN || n > len(b) {
			return
		}
		f(binary.NativeEndian.Uint16(b[4:]), binary.NativeEndian.Uint32(b[8:]), b[unix.NLMSG_HDRLEN:n])
		b = b[min(align4(n), len(b)):]
	}
}

// findAttr returns the attribute typ in b, which starts after the fixed struct.
func findAttr(b []byte, typ uint16) []byte {
	for len(b) >= 4 {
		n := int(binary.NativeEndian.Uint16(b))
		if n < 4 || n > len(b) {
			return nil
		}
		if binary.NativeEndian.Uint16(b[2:])&0x3fff == typ {
			return b[4:n]
		}
		b = b[min(align4(n), len(b)):]
	}
	return nil
}

// events is a socket subscribed to the kernel's EXPIRE and MAPPING messages.
type events struct {
	f      *os.File
	closed atomic.Bool
}

func subscribe() (*events, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_XFRM)
	if err != nil {
		return nil, fmt.Errorf("xfrm: event socket: %w", err)
	}
	addr := &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: 1<<(groupExpire-1) | 1<<(groupMapping-1)}
	if err := unix.Bind(fd, addr); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("xfrm: subscribing to events: %w", err)
	}
	// os.File puts the socket into Go's poller, so Close interrupts a waiting Read.
	return &events{f: os.NewFile(uintptr(fd), "xfrm-events")}, nil
}

func (e *events) close() {
	e.closed.Store(true)
	e.f.Close()
}

// run calls handle for every message until close.
func (e *events) run(handle func(typ uint16, data []byte)) {
	buf := make([]byte, 64<<10)
	for {
		n, err := e.f.Read(buf)
		if e.closed.Load() {
			return
		}
		if errors.Is(err, unix.ENOBUFS) {
			continue // the kernel dropped events; DPD and the timers cover for them
		}
		if err != nil {
			return
		}
		forEach(buf[:n], func(t uint16, _ uint32, data []byte) { handle(t, data) })
	}
}
