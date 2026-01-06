package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"time"

	"github.com/lqqyt2423/go-mitmproxy/cert"
)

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

	// Start HTTPS server
	go func() {
		mux := http.NewServeMux()
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}

			var reqBody map[string]string
			if err := json.NewDecoder(r.Body).Decode(&reqBody); err != nil {
				http.Error(w, "Bad request", http.StatusBadRequest)
				return
			}

			if reqBody["message"] == "HELLO" {
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(map[string]string{"response": "HOW YOU DOING?"})
			} else {
				http.Error(w, "Invalid message", http.StatusBadRequest)
			}
		})

		server := &http.Server{
			Addr:    ":8443",
			Handler: mux,
			TLSConfig: &tls.Config{
				Certificates: []tls.Certificate{*serverCert},
			},
		}

		log.Println("Starting HTTPS server on :8443")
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

		client := &http.Client{
			Transport: &http.Transport{
				Proxy: http.ProxyURL(proxyURL),
				TLSClientConfig: &tls.Config{
					RootCAs:            caCertPool,
					InsecureSkipVerify: insecure,
				},
			},
		}

		payload := map[string]string{"message": "HELLO"}
		jsonPayload, _ := json.Marshal(payload)

		for {
			client.Get("https://itc.ua")
			log.Println("!!")
			return
			resp, err := client.Post("https://localhost:8443/", "application/json", bytes.NewBuffer(jsonPayload))
			if err != nil {
				log.Fatalf("Client failed to send request: %v", err)
			}
			defer resp.Body.Close()

			body, err := io.ReadAll(resp.Body)
			if err != nil {
				log.Fatalf("Client failed to read response: %v", err)
			}

			fmt.Printf("Client received: %s\n", string(body))

			time.Sleep(time.Second)
		}
	}()

	// Keep the main goroutine running
	select {}
}
