package addon

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
	log "github.com/sirupsen/logrus"
)

// PcapDumper dumps decrypted traffic to a pcap file.
type PcapDumper struct {
	proxy.BaseAddon
	pcapWriter *pcapgo.Writer
	file       *os.File
	mu         sync.Mutex
}

// NewPcapDumper creates a new PcapDumper.
func NewPcapDumper(filename string) *PcapDumper {
	f, err := os.Create(filename)
	if err != nil {
		log.Errorf("failed to create pcap file: %v", err)
		return nil
	}

	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65536, layers.LinkTypeEthernet); err != nil {
		log.Errorf("failed to write pcap header: %v", err)
		f.Close()
		return nil
	}

	log.Infof("Dumping decrypted traffic to %s", filename)
	return &PcapDumper{
		pcapWriter: w,
		file:       f,
	}
}

func (d *PcapDumper) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.file != nil {
		log.Infof("Closing pcap file.")
		d.file.Close()
		d.file = nil
		d.pcapWriter = nil
	}
}

func (d *PcapDumper) Request(f *proxy.Flow) {
	if f.Request != nil {
		// Synthesize HTTP Request Packet
		var buf []byte
		buf = append(buf, fmt.Sprintf("%s %s %s\r\n", f.Request.Method, f.Request.URL.RequestURI(), f.Request.Proto)...)
		buf = append(buf, fmt.Sprintf("Host: %s\r\n", f.Request.URL.Host)...)
		for k, v := range f.Request.Header {
			for _, vv := range v {
				buf = append(buf, fmt.Sprintf("%s: %s\r\n", k, vv)...)
			}
		}
		buf = append(buf, "\r\n"...)

		tmp, err := f.Request.DecodedBody()
		if err != nil {
			log.Errorf("failed to decode request body: %v", err)
		}

		if len(tmp) > 0 {
			buf = append(buf, tmp...)
		}
		d.writePacket(buf, true) // From Client
	}
}

func (d *PcapDumper) Response(f *proxy.Flow) {
	if f.Response != nil {
		// Synthesize HTTP Response Packet
		var buf []byte
		buf = append(buf, fmt.Sprintf("%s %d %s\r\n", f.Request.Proto, f.Response.StatusCode, http.StatusText(f.Response.StatusCode))...)
		for k, v := range f.Response.Header {
			for _, vv := range v {
				buf = append(buf, fmt.Sprintf("%s: %s\r\n", k, vv)...)
			}
		}
		buf = append(buf, "\r\n"...)

		tmp, err := f.Response.DecodedBody()
		if err != nil {
			log.Errorf("failed to decode response body: %v", err)
		}

		if len(tmp) > 0 {
			buf = append(buf, tmp...)
		}
		d.writePacket(buf, false) // From Server
	}
}

func (d *PcapDumper) WebSocketMessage(f *proxy.Flow, msg *proxy.WebSocketMessage) {
	// Dump the raw WebSocket message body
	d.writePacket(msg.Body, msg.FromClient)
}

// writePacket writes data as a TCP packet
func (d *PcapDumper) writePacket(data []byte, fromClient bool) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.pcapWriter == nil {
		return
	}

	// Max packet size for standard Ethernet is 1500 bytes.
	// PCAP max snapshot length is typically 65535 or 262144.
	// We'll split data into chunks of 65000 bytes to be safe and efficient.
	const maxChunkSize = 65535

	for len(data) > 0 {
		chunkSize := len(data)
		if chunkSize > maxChunkSize {
			chunkSize = maxChunkSize
		}
		chunk := data[:chunkSize]
		data = data[chunkSize:]

		// Create fake packet headers
		eth := &layers.Ethernet{
			SrcMAC:       net.HardwareAddr{0x00, 0x00, 0x00, 0x00, 0x00, 0x01},
			DstMAC:       net.HardwareAddr{0x00, 0x00, 0x00, 0x00, 0x00, 0x02},
			EthernetType: layers.EthernetTypeIPv4,
		}
		ip := &layers.IPv4{
			Version:  4,
			IHL:      5,
			TTL:      64,
			Protocol: layers.IPProtocolTCP,
			SrcIP:    net.IP{127, 0, 0, 1},
			DstIP:    net.IP{127, 0, 0, 2},
		}
		tcp := &layers.TCP{
			Seq:    1,
			Ack:    1,
			Window: 65535,
		}

		if fromClient {
			tcp.SrcPort, tcp.DstPort = 12345, 443
		} else {
			ip.SrcIP, ip.DstIP = ip.DstIP, ip.SrcIP
			tcp.SrcPort, tcp.DstPort = 443, 12345
		}
		tcp.SetNetworkLayerForChecksum(ip)

		buf := gopacket.NewSerializeBuffer()
		opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
		if err := gopacket.SerializeLayers(buf, opts, eth, ip, tcp, gopacket.Payload(chunk)); err != nil {
			log.Errorf("failed to serialize packet: %v", err)
			return
		}

		ci := gopacket.CaptureInfo{
			Timestamp:     time.Now(),
			CaptureLength: len(buf.Bytes()),
			Length:        len(buf.Bytes()),
		}
		if err := d.pcapWriter.WritePacket(ci, buf.Bytes()); err != nil {
			log.Errorf("failed to write packet: %v", err)
		}
	}
}
