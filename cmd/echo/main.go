// Command echo is a UDP echo server: it sends every datagram it receives back to the sender,
// unchanged. It is the Phase A0 warm-up of the SeGW project (PLAN.md) and practises the
// patterns the IKE daemon will need: a UDP socket, a read loop, error handling that keeps
// the server alive, and a clean shutdown on Ctrl-C or SIGTERM.
//
// Run it and talk to it:
//
//	go run ./cmd/echo
//	(printf 'hello\n'; sleep 1) | nc -u 127.0.0.1 8080
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os/signal"
	"syscall"
)

// setup configures logging, prepares shutdown on SIGINT/SIGTERM, and opens the UDP socket.
//
// The returned context is cancelled when one of those signals arrives. The caller must call
// the returned stop function when done: it unregisters the signal handling (and also
// cancels the context, so it must not be called before the server has finished).
func setup() (context.Context, context.CancelFunc, *net.UDPConn, error) {
	// Timestamps plus file:line in every log message.
	log.SetFlags(log.LstdFlags | log.Lshortfile)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)

	// Loopback only: the server cannot be reached from other machines.
	serverAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8080}
	ln, err := net.ListenUDP("udp", serverAddr)
	if err != nil {
		return ctx, stop, nil, err
	}
	// LocalAddr, not serverAddr: with port 0 only the socket knows which port it got.
	log.Printf("Server is listening on %s...", ln.LocalAddr().String())

	return ctx, stop, ln, nil
}

// serve echoes every datagram received on ln back to its sender until ctx is cancelled.
//
// It returns nil after a requested shutdown (ctx cancelled), and an error only when the socket
// itself fails. A reply that cannot be delivered is logged and skipped: a problem with one
// client must never stop the server for everyone else.
func serve(ctx context.Context, ln *net.UDPConn) error {
	// 65535 bytes holds the largest possible UDP datagram. A smaller buffer would silently
	// cut off longer messages: ReadFromUDP reports no error when it truncates.
	buffer := make([]byte, 65535)

	// ReadFromUDP blocks until a datagram arrives, and a cancelled context cannot interrupt
	// it. Closing the socket can: the blocked read then returns net.ErrClosed, which the
	// loop below recognises as a shutdown.
	go func() {
		<-ctx.Done()
		log.Println("Context canceled, closing listener...")
		if err := ln.Close(); err != nil {
			log.Printf("Error closing listener: %v", err)
		}
	}()

	for {
		n, clientAddr, err := ln.ReadFromUDP(buffer)
		if errors.Is(err, net.ErrClosed) {
			// Closed by the goroutine above: a requested shutdown, not a failure.
			log.Println("Listener closed")
			return nil
		}
		if err != nil {
			// The socket itself is broken; continuing would only loop on the same error.
			return fmt.Errorf("read: %w", err)
		}
		// %q prints the bytes quoted and escaped, so control characters from the network
		// (for example terminal escape sequences) cannot tamper with the log output.
		log.Printf("Received %d bytes from %s: %q", n, clientAddr, buffer[:n])

		n, err = ln.WriteToUDP(buffer[:n], clientAddr)
		if errors.Is(err, net.ErrClosed) {
			// The shutdown can arrive between the read and the write.
			log.Println("Listener closed")
			return nil
		}
		if err != nil {
			// One undeliverable reply (for example to an unreachable address): skip it.
			log.Printf("Error writing to UDP: %v", err)
			continue
		}
		log.Printf("Wrote %d bytes to %s: %q", n, clientAddr, buffer[:n])
	}
}

func main() {
	ctx, stop, ln, err := setup()
	if err != nil {
		log.Fatal(err)
	}
	defer stop()

	// serve runs until Ctrl-C/SIGTERM (returns nil) or until the socket fails (returns an
	// error, and the process exits with status 1 so a supervisor can see the failure).
	if err := serve(ctx, ln); err != nil {
		log.Fatal(err)
	}
}
