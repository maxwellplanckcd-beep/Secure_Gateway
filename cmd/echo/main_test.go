package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

// startServer listens on a free loopback port (port 0: the kernel picks one, so tests never
// collide with a server you have running), runs serve in the background, and returns the
// server's address plus a stop function. stop cancels the context and returns what serve
// returned. It is safe to call more than once and also runs automatically when the test ends.
func startServer(t *testing.T) (*net.UDPAddr, func() error) {
	t.Helper()

	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, conn) }()

	var (
		once     sync.Once
		serveErr error
	)
	stop := func() error {
		once.Do(func() {
			cancel()
			select {
			case serveErr = <-done:
			case <-time.After(2 * time.Second):
				serveErr = errors.New("serve did not return within 2s after the context was cancelled")
			}
		})
		return serveErr
	}
	t.Cleanup(func() { _ = stop() })

	return conn.LocalAddr().(*net.UDPAddr), stop
}

func TestServeEchoes(t *testing.T) {
	addr, stop := startServer(t)

	client, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer client.Close()

	tests := []struct {
		name string
		msg  []byte
	}{
		{"text", []byte("hello")},
		{"empty datagram", []byte{}},
		{"binary and terminal escapes", []byte("\x00\xff\x1b[31mred")},
		{"larger than 1024 bytes", bytes.Repeat([]byte{0xab}, 4000)},
		{"largest IPv4 UDP payload", bytes.Repeat([]byte{'x'}, 65507)},
	}

	reply := make([]byte, 65536)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := client.Write(tc.msg); err != nil {
				t.Fatalf("write: %v", err)
			}
			// Without a deadline a lost reply would hang the test forever.
			if err := client.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatalf("set deadline: %v", err)
			}
			n, err := client.Read(reply)
			if err != nil {
				t.Fatalf("read reply: %v", err)
			}
			if !bytes.Equal(reply[:n], tc.msg) {
				t.Errorf("echo mismatch: sent %d bytes, got back %d bytes", len(tc.msg), n)
			}
		})
	}

	if err := stop(); err != nil {
		t.Errorf("stopping server: %v (want serve to return nil)", err)
	}
}

func TestServeStopsCleanlyOnCancel(t *testing.T) {
	_, stop := startServer(t)

	if err := stop(); err != nil {
		t.Errorf("stopping server: %v (want serve to return nil)", err)
	}
}
