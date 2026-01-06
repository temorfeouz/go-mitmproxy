package main

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"time"

	"github.com/lqqyt2423/go-mitmproxy/cert"
)

func main() {
	// Create a self-signed CA for the server
	ca, err := cert.NewSelfSignCAMemory()
	if err != nil {
		log.Fatalf("Failed to create CA: %v", err)
	}

	// Generate a certificate for localhost
	serverCert, err := ca.GetCert("localhost")
	if err != nil {
		log.Fatalf("Failed to generate server certificate: %v", err)
	}

	// Start Raw TCP Server (TLS)
	go func() {
		ln, err := tls.Listen("tcp", ":8445", &tls.Config{
			Certificates: []tls.Certificate{*serverCert},
		})
		if err != nil {
			log.Fatalf("Server failed to listen: %v", err)
		}
		log.Println("Starting Raw TCP (TLS) server on :8445")

		for {
			conn, err := ln.Accept()
			if err != nil {
				log.Println("Server accept error:", err)
				continue
			}
			go handleConnection(conn)
		}
	}()

	// Wait for server to start
	time.Sleep(1 * time.Second)

	// Start Client
	go func() {
		// Trust the CA cert
		// In a real scenario with a transparent proxy, the client would need to trust the proxy's CA.
		// We skip verification for simplicity.
		tlsConfig := &tls.Config{
			InsecureSkipVerify: true,
		}

		// Connect directly to the server
		// To use the proxy, you would typically run this with proxychains or similar
		// e.g. proxychains go run cmd/raw/main.go
		conn, err := tls.Dial("tcp", "localhost:8445", tlsConfig)
		if err != nil {
			log.Fatalf("Client failed to connect: %v", err)
		}
		defer conn.Close()

		// Send messages in a loop
		for {
			msg := "HELLO RAW TCP"
			_, err := conn.Write([]byte(msg + "\n"))
			if err != nil {
				log.Println("Client write error:", err)
				return
			}

			// Read response
			reader := bufio.NewReader(conn)
			response, err := reader.ReadString('\n')
			if err != nil {
				log.Println("Client read error:", err)
				return
			}
			fmt.Printf("Client received: %s", response)

			time.Sleep(1 * time.Second)
		}
	}()

	// Keep the main goroutine running
	select {}
}

func handleConnection(conn net.Conn) {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	for {
		msg, err := reader.ReadString('\n')
		if err != nil {
			if err != io.EOF {
				log.Println("Server read error:", err)
			}
			return
		}
		log.Printf("Server received: %s", msg)

		response := "ECHO: " + msg
		_, err = conn.Write([]byte(response))
		if err != nil {
			log.Println("Server write error:", err)
			return
		}
	}
}
