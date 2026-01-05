package addon

import (
	"net"
	"os"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
	log "github.com/sirupsen/logrus"
)

// PcapDumper dumps traffic to a pcap file.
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

	log.Infof("Dumping traffic to %s", filename)
	return &PcapDumper{
		pcapWriter: w,
		file:       f,
	}
}

// WrapConn wraps a net.Conn to dump its traffic.
// This method makes PcapDumper satisfy an interface we can check for in the proxy.
func (d *PcapDumper) WrapConn(conn net.Conn, fromClient bool) net.Conn {
	if d == nil {
		return conn
	}
	return &pcapDumpConn{
		Conn:       conn,
		dumper:     d,
		fromClient: fromClient,
	}
}

// Close closes the underlying pcap file.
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

// dump is the internal method to write data to the pcap file.
func (d *PcapDumper) dump(data []byte, fromClient bool) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.pcapWriter == nil {
		return
	}

	// Create fake packet headers for visualization in Wireshark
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
		SrcIP:    net.IP{127, 0, 0, 1}, // Fake Client IP
		DstIP:    net.IP{127, 0, 0, 2}, // Fake Server IP
	}
	tcp := &layers.TCP{
		Seq:    1,
		Ack:    1,
		Window: 65535,
	}

	if fromClient {
		tcp.SrcPort, tcp.DstPort = 12345, 443 // Client -> Server
	} else {
		ip.SrcIP, ip.DstIP = ip.DstIP, ip.SrcIP // Swap IPs for Server -> Client
		tcp.SrcPort, tcp.DstPort = 443, 12345   // Server -> Client
	}
	tcp.SetNetworkLayerForChecksum(ip)

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip, tcp, gopacket.Payload(data)); err != nil {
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

// pcapDumpConn is a wrapper around net.Conn that dumps traffic.
type pcapDumpConn struct {
	net.Conn
	dumper     *PcapDumper
	fromClient bool // True if this is the client-side of the connection
}

func (c *pcapDumpConn) Read(b []byte) (n int, err error) {
	n, err = c.Conn.Read(b)
	if n > 0 {
		// Data read from the connection is INCOMING traffic.
		// If this is the client conn, it's from the server.
		// If this is the server conn, it's from the client.
		c.dumper.dump(b[:n], !c.fromClient)
	}
	return
}

func (c *pcapDumpConn) Write(b []byte) (n int, err error) {
	n, err = c.Conn.Write(b)
	if n > 0 {
		// Data written to the connection is OUTGOING traffic.
		c.dumper.dump(b[:n], c.fromClient)
	}
	return
}
