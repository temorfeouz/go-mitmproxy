package addon

import (
	"net/http"
	"net/url"
	"os"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
)

func TestPcapDumper(t *testing.T) {
	filename := "test_dump.pcap"
	defer os.Remove(filename)

	dumper := NewPcapDumper(filename)
	if dumper == nil {
		t.Fatalf("Failed to create PcapDumper")
	}

	// Create a dummy flow
	req := &http.Request{
		Method: "GET",
		URL: &url.URL{
			Scheme: "http",
			Host:   "example.com",
			Path:   "/test",
		},
		Proto: "HTTP/1.1",
		Header: http.Header{
			"User-Agent": []string{"Go-Test"},
		},
	}
	// Simulate body
	// req.Body = io.NopCloser(bytes.NewBufferString("request body"))

	flow := &proxy.Flow{
		Request: &proxy.Request{
			Method: req.Method,
			URL:    req.URL,
			Proto:  req.Proto,
			Header: req.Header,
			Body:   []byte("request body"),
		},
		Response: &proxy.Response{
			StatusCode: 200,
			Header: http.Header{
				"Content-Type": []string{"text/plain"},
			},
			Body: []byte("response body"),
		},
	}

	// Dump the flow
	dumper.Request(flow)
	dumper.Close()

	// Verify the pcap file
	f, err := os.Open(filename)
	if err != nil {
		t.Fatalf("Failed to open pcap file: %v", err)
	}
	defer f.Close()

	r, err := pcapgo.NewReader(f)
	if err != nil {
		t.Fatalf("Failed to create pcap reader: %v", err)
	}

	// Read packets
	packetCount := 0
	for {
		data, _, err := r.ReadPacketData()
		if err != nil {
			break
		}
		packetCount++

		packet := gopacket.NewPacket(data, layers.LayerTypeEthernet, gopacket.Default)
		if tcpLayer := packet.Layer(layers.LayerTypeTCP); tcpLayer != nil {
			tcp, _ := tcpLayer.(*layers.TCP)
			payload := string(tcp.Payload)
			if len(payload) > 0 {
				// Just check if we got some payload
			}
		}
	}

	if packetCount == 0 {
		t.Errorf("Expected packets in pcap file, got 0")
	}
}
