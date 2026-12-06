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

func setup() (context.Context, context.CancelFunc, *net.UDPConn, error) {
	// Set up logging to include the date, time, and file line number
	log.SetFlags(log.LstdFlags | log.Lshortfile)

	// Create a context that is canceled when an interrupt signal is received
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)

	// Listen on port 8080
	serverAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8080}
	ln, err := net.ListenUDP("udp", serverAddr)
	if err != nil {
		return ctx, stop, nil, err
	}
	log.Printf("Server is listening on %s...", ln.LocalAddr().String())

	return ctx, stop, ln, nil
}

func serve(ctx context.Context, ln *net.UDPConn) error {

	buffer := make([]byte, 65535)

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
			log.Println("Listener closed")
			return nil
		}
		if err != nil {
			return fmt.Errorf("read: %w", err)
		}
		log.Printf("Received %d bytes from %s: %q", n, clientAddr, buffer[:n])
		n, err = ln.WriteToUDP(buffer[:n], clientAddr)
		if errors.Is(err, net.ErrClosed) {
			log.Println("Listener closed")
			return nil
		}
		if err != nil {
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

	if err := serve(ctx, ln); err != nil {
		log.Fatal(err)
	}
}
