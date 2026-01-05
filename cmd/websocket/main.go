package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"time"

	"github.com/gorilla/websocket"
	"github.com/lqqyt2423/go-mitmproxy/cert"
)

var upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool {
		return true
	},
}

func main() {
	insecure := true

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

	// Start HTTPS server (WSS)
	go func() {
		mux := http.NewServeMux()
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			c, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				log.Print("upgrade:", err)
				return
			}
			defer c.Close()
			for {
				mt, message, err := c.ReadMessage()
				if err != nil {
					if websocket.IsUnexpectedCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway) {
						log.Println("read:", err)
					}
					break
				}
				log.Printf("Server recv: %s", message)

				if string(message) == "HELLO" {
					response := []byte("HOW YOU DOING?")
					err = c.WriteMessage(mt, response)
					if err != nil {
						log.Println("write:", err)
						break
					}
				}
			}
		})

		server := &http.Server{
			Addr:    ":8444",
			Handler: mux,
			TLSConfig: &tls.Config{
				Certificates: []tls.Certificate{*serverCert},
			},
		}

		log.Println("Starting WSS server on :8444")
		if err := server.ListenAndServeTLS("", ""); err != nil {
			log.Fatalf("Server failed: %v", err)
		}
	}()

	// Wait for server to start
	time.Sleep(1 * time.Second)

	// Start Client
	go func() {
		proxyURL, err := url.Parse("http://localhost:8082")
		if err != nil {
			log.Fatalf("Failed to parse proxy URL: %v", err)
		}

		// Trust the CA cert
		caCertPool := x509.NewCertPool()
		caCertPool.AddCert(ca.GetRootCA())

		tlsConfig := &tls.Config{
			RootCAs:            caCertPool,
			InsecureSkipVerify: insecure,
		}

		for {
			_ = proxyURL
			dialer := websocket.Dialer{
				Proxy:           http.ProxyURL(proxyURL),
				TLSClientConfig: tlsConfig,
			}

			// Use 127.0.0.1 to avoid IPv6 issues if any, though InsecureSkipVerify should handle it.
			c, _, err := dialer.Dial("wss://127.0.0.1:8444/", nil)
			if err != nil {
				log.Println("dial:", err)
				time.Sleep(time.Second)
				continue
			}
			defer c.Close()

			err = c.WriteMessage(websocket.TextMessage, []byte("HELLO"))
			if err != nil {
				log.Println("write:", err)
				return
			}

			_, message, err := c.ReadMessage()
			if err != nil {
				log.Println("read:", err)
				return
			}
			fmt.Printf("Client received: %s\n", message)

			// Close connection gracefully
			err = c.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""))
			if err != nil {
				log.Println("write close:", err)
				return
			}

			time.Sleep(time.Second)

		}

	}()

	// Keep the main goroutine running
	select {}
}
