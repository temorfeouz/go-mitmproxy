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
	// Disable raw dump on client connection as we are handling it as HTTP
	if f.ConnContext.ClientConn != nil && f.ConnContext.ClientConn.Conn != nil {
		if rd, ok := f.ConnContext.ClientConn.Conn.(interface{ DisableRawDump() }); ok {
			rd.DisableRawDump()
		}
	}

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
	// Disable raw dump on server connection
	if f.ConnContext.ServerConn != nil && f.ConnContext.ServerConn.Conn != nil {
		if rd, ok := f.ConnContext.ServerConn.Conn.(interface{ DisableRawDump() }); ok {
			rd.DisableRawDump()
		}
	}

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
	// Disable raw dump if not already disabled
	if f.ConnContext.ClientConn != nil && f.ConnContext.ClientConn.Conn != nil {
		if rd, ok := f.ConnContext.ClientConn.Conn.(interface{ DisableRawDump() }); ok {
			rd.DisableRawDump()
		}
	}
	if f.ConnContext.ServerConn != nil && f.ConnContext.ServerConn.Conn != nil {
		if rd, ok := f.ConnContext.ServerConn.Conn.(interface{ DisableRawDump() }); ok {
			rd.DisableRawDump()
		}
	}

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

	const maxChunkSize = 65535

	for len(data) > 0 {
		chunkSize := len(data)
		if chunkSize > maxChunkSize {
			chunkSize = maxChunkSize
		}
		chunk := data[:chunkSize]
		data = data[chunkSize:]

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

// pcapConn is a wrapper around net.Conn that dumps raw traffic.
type pcapConn struct {
	net.Conn
	dumper       *PcapDumper
	isClientConn bool
	rawDumping   bool
	mu           sync.Mutex
}

func (c *pcapConn) DisableRawDump() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.rawDumping {
		log.Debugf("Disabling raw dump for %v", c.Conn.RemoteAddr())
		c.rawDumping = false
	}
}

func (c *pcapConn) Read(b []byte) (n int, err error) {
	n, err = c.Conn.Read(b)
	c.mu.Lock()
	dump := c.rawDumping
	c.mu.Unlock()
	if dump && n > 0 {
		c.dumper.writePacket(b[:n], c.isClientConn)
	}
	return
}

func (c *pcapConn) Write(b []byte) (n int, err error) {
	n, err = c.Conn.Write(b)
	c.mu.Lock()
	dump := c.rawDumping
	c.mu.Unlock()
	if dump && n > 0 {
		c.dumper.writePacket(b[:n], !c.isClientConn)
	}
	return
}

func (d *PcapDumper) WrapConn(conn net.Conn, isClientConn bool) net.Conn {
	pc := &pcapConn{
		Conn:         conn,
		dumper:       d,
		isClientConn: isClientConn,
		rawDumping:   true,
	}
	return pc
}
