package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"

	"github.com/lqqyt2423/go-mitmproxy/internal/helper"
	log "github.com/sirupsen/logrus"
)

// wrap tcpListener for remote client
type wrapListener struct {
	net.Listener
	proxy *Proxy
}

func (l *wrapListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}

		proxy := l.proxy

		// Wrap connection for pcap dumping if applicable
		for _, addon := range proxy.Addons {
			if dumper, ok := addon.(interface {
				WrapConn(net.Conn, bool) net.Conn
			}); ok {
				c = dumper.WrapConn(c, true) // true for client connection
			}
		}

		wc := newWrapClientConn(c, proxy)
		connCtx := newConnContext(wc, proxy)
		wc.connCtx = connCtx

		for _, addon := range proxy.Addons {
			addon.ClientConnected(connCtx.ClientConn)
		}

		// Peek for SOCKS or TLS
		peek, err := wc.Peek(1)
		if err != nil {
			wc.Close()
			continue
		}

		if peek[0] == 0x05 {
			go l.handleSocks(wc)
			continue
		}

		if peek[0] == 0x16 {
			// Transparent TLS
			ca := l.proxy.attacker.ca
			tlsConfig := &tls.Config{
				GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
					cert, err := ca.GetCert(chi.ServerName)
					if err != nil {
						return nil, err
					}
					return &tls.Config{
						Certificates: []tls.Certificate{*cert},
					}, nil
				},
			}
			tlsConn := tls.Server(wc, tlsConfig)
			wc2 := newWrapClientConn(tlsConn, proxy)
			wc2.connCtx = connCtx
			wc2.rawConn = wc // Save raw connection for disabling dump
			connCtx.ClientConn.Conn = wc2
			connCtx.ClientConn.Tls = true

			return wc2, nil
		}

		return wc, nil
	}
}

func (l *wrapListener) handleSocks(clientConn net.Conn) {
	defer clientConn.Close()

	// Handshake
	header := make([]byte, 2)
	if _, err := io.ReadFull(clientConn, header); err != nil {
		log.Error("SOCKS handshake error: ", err)
		return
	}

	nmethods := int(header[1])
	methods := make([]byte, nmethods)
	if _, err := io.ReadFull(clientConn, methods); err != nil {
		log.Error("SOCKS methods error: ", err)
		return
	}

	// Respond No Auth (0x00)
	clientConn.Write([]byte{0x05, 0x00})

	// Request
	reqHeader := make([]byte, 4)
	if _, err := io.ReadFull(clientConn, reqHeader); err != nil {
		log.Error("SOCKS request error: ", err)
		return
	}

	if reqHeader[1] != 0x01 { // CMD must be CONNECT
		log.Error("SOCKS unsupported command: ", reqHeader[1])
		return
	}

	var host string
	switch reqHeader[3] { // ATYP
	case 0x01: // IPv4
		ipv4 := make([]byte, 4)
		if _, err := io.ReadFull(clientConn, ipv4); err != nil {
			return
		}
		host = net.IP(ipv4).String()
	case 0x03: // Domain
		lenByte := make([]byte, 1)
		if _, err := io.ReadFull(clientConn, lenByte); err != nil {
			return
		}
		domain := make([]byte, int(lenByte[0]))
		if _, err := io.ReadFull(clientConn, domain); err != nil {
			return
		}
		host = string(domain)
	case 0x04: // IPv6
		ipv6 := make([]byte, 16)
		if _, err := io.ReadFull(clientConn, ipv6); err != nil {
			return
		}
		host = net.IP(ipv6).String()
	default:
		log.Error("SOCKS unsupported address type: ", reqHeader[3])
		return
	}

	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(clientConn, portBytes); err != nil {
		return
	}
	port := int(portBytes[0])<<8 | int(portBytes[1])

	address := fmt.Sprintf("%s:%d", host, port)
	log.Infof("SOCKS CONNECT to %s", address)

	var serverConn net.Conn
	var err error

	if l.proxy.Opts.Upstream != "" {
		u, _ := url.Parse("http://" + address)
		req := &http.Request{
			Method: "CONNECT",
			URL:    u,
			Host:   address,
		}
		ctx := context.WithValue(context.Background(), proxyReqCtxKey, req)
		req = req.WithContext(ctx)
		serverConn, err = l.proxy.getUpstreamConn(ctx, req)
	} else {
		serverConn, err = net.Dial("tcp", address)
	}

	if err != nil {
		log.Error("SOCKS dial error: ", err)
		clientConn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer serverConn.Close()

	// Wrap server conn for pcap
	for _, addon := range l.proxy.Addons {
		if dumper, ok := addon.(interface {
			WrapConn(net.Conn, bool) net.Conn
		}); ok {
			serverConn = dumper.WrapConn(serverConn, false)
		}
	}

	// Reply success
	clientConn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})

	transfer(log.WithField("in", "SOCKS"), serverConn, clientConn)
}

// wrap tcpConn for remote client
type wrapClientConn struct {
	net.Conn
	r       *bufio.Reader
	proxy   *Proxy
	connCtx *ConnContext
	rawConn net.Conn // Underlying raw connection (e.g. pcapConn) if Conn is a wrapper (e.g. tls.Conn)

	closeMu   sync.Mutex
	closed    bool
	closeErr  error
	closeChan chan struct{}
}

func newWrapClientConn(c net.Conn, proxy *Proxy) *wrapClientConn {
	return &wrapClientConn{
		Conn:      c,
		r:         bufio.NewReader(c),
		proxy:     proxy,
		closeChan: make(chan struct{}),
	}
}

func (c *wrapClientConn) Peek(n int) ([]byte, error) {
	return c.r.Peek(n)
}

func (c *wrapClientConn) Read(data []byte) (int, error) {
	return c.r.Read(data)
}

func (c *wrapClientConn) Close() error {
	c.closeMu.Lock()
	if c.closed {
		c.closeMu.Unlock()
		return c.closeErr
	}
	log.Debugln("in wrapClientConn close", c.connCtx.ClientConn.Conn.RemoteAddr())

	c.closed = true
	c.closeErr = c.Conn.Close()
	c.closeMu.Unlock()
	close(c.closeChan)

	for _, addon := range c.proxy.Addons {
		addon.ClientDisconnected(c.connCtx.ClientConn)
	}

	if c.connCtx.ServerConn != nil && c.connCtx.ServerConn.Conn != nil {
		c.connCtx.ServerConn.Conn.Close()
	}

	return c.closeErr
}

func (c *wrapClientConn) DisableRawDump() {
	if c.rawConn != nil {
		if d, ok := c.rawConn.(interface{ DisableRawDump() }); ok {
			d.DisableRawDump()
			return
		}
	}
	if d, ok := c.Conn.(interface{ DisableRawDump() }); ok {
		d.DisableRawDump()
	}
}

// wrap tcpConn for remote server
type wrapServerConn struct {
	net.Conn
	proxy   *Proxy
	connCtx *ConnContext

	closeMu  sync.Mutex
	closed   bool
	closeErr error
}

func (c *wrapServerConn) Close() error {
	c.closeMu.Lock()
	if c.closed {
		c.closeMu.Unlock()
		return c.closeErr
	}
	log.Debugln("in wrapServerConn close", c.connCtx.ClientConn.Conn.RemoteAddr())

	c.closed = true
	c.closeErr = c.Conn.Close()
	c.closeMu.Unlock()

	for _, addon := range c.proxy.Addons {
		addon.ServerDisconnected(c.connCtx)
	}

	if !c.connCtx.ClientConn.Tls {
		switch cn := c.connCtx.ClientConn.Conn.(*wrapClientConn).Conn.(type) {
		case *net.TCPConn:
			cn.CloseRead()
		default:
			cn.Close()

		}
	} else {
		// if keep-alive connection close
		if !c.connCtx.closeAfterResponse {
			c.connCtx.ClientConn.Conn.Close()
		}
	}

	return c.closeErr
}

type entry struct {
	proxy  *Proxy
	server *http.Server
}

func newEntry(proxy *Proxy) *entry {
	e := &entry{proxy: proxy}
	e.server = &http.Server{
		Addr:    proxy.Opts.Addr,
		Handler: e,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, connContextKey, c.(*wrapClientConn).connCtx)
		},
	}
	return e
}

func (e *entry) start() error {
	addr := e.server.Addr
	if addr == "" {
		addr = ":http"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}

	log.Infof("Proxy start listen at %v\n", e.server.Addr)
	pln := &wrapListener{
		Listener: ln,
		proxy:    e.proxy,
	}
	return e.server.Serve(pln)
}

func (e *entry) close() error {
	return e.server.Close()
}

func (e *entry) shutdown(ctx context.Context) error {
	return e.server.Shutdown(ctx)
}

func (e *entry) ServeHTTP(res http.ResponseWriter, req *http.Request) {
	proxy := e.proxy

	log := log.WithFields(log.Fields{
		"in":   "Proxy.entry.ServeHTTP",
		"host": req.Host,
	})
	// Add entry proxy authentication
	if e.proxy.authProxy != nil {
		b, err := e.proxy.authProxy(res, req)
		if !b {
			log.Errorf("Proxy authentication failed: %s", err.Error())
			httpError(res, "", http.StatusProxyAuthRequired)
			return
		}
	}
	// proxy via connect tunnel
	if req.Method == "CONNECT" {
		e.handleConnect(res, req)
		return
	}

	if !req.URL.IsAbs() || req.URL.Host == "" {
		// Check if it's transparent HTTPS
		connCtx := req.Context().Value(connContextKey).(*ConnContext)
		if connCtx.ClientConn.Tls {
			// It is HTTPS.
			// Use req.Host as target.
			req.URL.Scheme = "https"
			req.URL.Host = req.Host
		} else {
			res = helper.NewResponseCheck(res)
			for _, addon := range proxy.Addons {
				addon.AccessProxyServer(req, res)
			}
			if res, ok := res.(*helper.ResponseCheck); ok {
				if !res.Wrote {
					res.WriteHeader(400)
					io.WriteString(res, "This is a proxy server and cannot directly initiate requests")
				}
			}
			return
		}
	}

	// http proxy
	proxy.attacker.initHttpDialFn(req)
	proxy.attacker.attack(res, req)
}

func (e *entry) handleConnect(res http.ResponseWriter, req *http.Request) {
	proxy := e.proxy

	log := log.WithFields(log.Fields{
		"in":   "Proxy.entry.handleConnect",
		"host": req.Host,
	})

	shouldIntercept := proxy.shouldIntercept == nil || proxy.shouldIntercept(req)
	f := newFlow()
	f.Request = newRequest(req)
	f.ConnContext = req.Context().Value(connContextKey).(*ConnContext)
	f.ConnContext.Intercept = shouldIntercept
	defer f.finish()

	// trigger addon event Requestheaders
	for _, addon := range proxy.Addons {
		addon.Requestheaders(f)
	}

	if !shouldIntercept {
		log.Debugf("begin transpond %v", req.Host)
		e.directTransfer(res, req, f)
		return
	}

	if f.ConnContext.ClientConn.UpstreamCert {
		e.httpsDialFirstAttack(res, req, f)
		return
	}

	log.Debugf("begin intercept %v", req.Host)
	e.httpsDialLazyAttack(res, req, f)
}

func (e *entry) establishConnection(res http.ResponseWriter, f *Flow) (net.Conn, error) {
	cconn, _, err := res.(http.Hijacker).Hijack()
	if err != nil {
		res.WriteHeader(502)
		return nil, err
	}
	_, err = io.WriteString(cconn, "HTTP/1.1 200 Connection Established\r\n\r\n")
	if err != nil {
		cconn.Close()
		return nil, err
	}

	f.Response = &Response{
		StatusCode: 200,
		Header:     make(http.Header),
	}

	// trigger addon event Responseheaders
	for _, addon := range e.proxy.Addons {
		addon.Responseheaders(f)
	}

	return cconn, nil
}

func (e *entry) directTransfer(res http.ResponseWriter, req *http.Request, f *Flow) {
	proxy := e.proxy
	log := log.WithFields(log.Fields{
		"in":   "Proxy.entry.directTransfer",
		"host": req.Host,
	})

	conn, err := proxy.getUpstreamConn(req.Context(), req)
	if err != nil {
		log.Error(err)
		res.WriteHeader(502)
		return
	}
	defer conn.Close()

	// Wrap connection for pcap dumping if applicable
	for _, addon := range proxy.Addons {
		if dumper, ok := addon.(interface {
			WrapConn(net.Conn, bool) net.Conn
		}); ok {
			conn = dumper.WrapConn(conn, false) // false for server connection
		}
	}

	cconn, err := e.establishConnection(res, f)
	if err != nil {
		log.Error(err)
		return
	}
	defer cconn.Close()

	transfer(log, conn, cconn)
}

func (e *entry) httpsDialFirstAttack(res http.ResponseWriter, req *http.Request, f *Flow) {
	proxy := e.proxy
	log := log.WithFields(log.Fields{
		"in":   "Proxy.entry.httpsDialFirstAttack",
		"host": req.Host,
	})

	conn, err := proxy.attacker.httpsDial(req.Context(), req)
	if err != nil {
		log.Error(err)
		res.WriteHeader(502)
		return
	}

	// Wrap connection for pcap dumping if applicable
	for _, addon := range proxy.Addons {
		if dumper, ok := addon.(interface {
			WrapConn(net.Conn, bool) net.Conn
		}); ok {
			conn = dumper.WrapConn(conn, false) // false for server connection
		}
	}

	cconn, err := e.establishConnection(res, f)
	if err != nil {
		conn.Close()
		log.Error(err)
		return
	}

	peek, err := cconn.(*wrapClientConn).Peek(3)
	if err != nil {
		cconn.Close()
		conn.Close()
		log.Error(err)
		return
	}
	if !helper.IsTls(peek) {
		// Not TLS, assume raw TCP/WebSocket and transfer directly
		log.Debugf("Not TLS traffic detected for %v, transferring directly", req.Host)
		transfer(log, conn, cconn)
		cconn.Close()
		conn.Close()
		return
	}

	// is tls
	if rd, ok := conn.(interface{ DisableRawDump() }); ok {
		rd.DisableRawDump()
	}
	if rd, ok := cconn.(interface{ DisableRawDump() }); ok {
		rd.DisableRawDump()
	}

	f.ConnContext.ClientConn.Tls = true
	proxy.attacker.httpsTlsDial(req.Context(), cconn, conn)
}

func (e *entry) httpsDialLazyAttack(res http.ResponseWriter, req *http.Request, f *Flow) {
	proxy := e.proxy
	log := log.WithFields(log.Fields{
		"in":   "Proxy.entry.httpsDialLazyAttack",
		"host": req.Host,
	})

	cconn, err := e.establishConnection(res, f)
	if err != nil {
		log.Error(err)
		return
	}

	peek, err := cconn.(*wrapClientConn).Peek(3)
	if err != nil {
		cconn.Close()
		log.Error(err)
		return
	}

	if !helper.IsTls(peek) {
		// Not TLS, assume raw TCP/WebSocket and transfer directly
		log.Debugf("Not TLS traffic detected for %v, transferring directly", req.Host)
		conn, err := proxy.attacker.httpsDial(req.Context(), req)
		if err != nil {
			cconn.Close()
			log.Error(err)
			return
		}

		// Wrap connection for pcap dumping if applicable
		for _, addon := range proxy.Addons {
			if dumper, ok := addon.(interface {
				WrapConn(net.Conn, bool) net.Conn
			}); ok {
				conn = dumper.WrapConn(conn, false) // false for server connection
			}
		}

		transfer(log, conn, cconn)
		conn.Close()
		cconn.Close()
		return
	}

	// is tls
	if rd, ok := cconn.(interface{ DisableRawDump() }); ok {
		rd.DisableRawDump()
	}

	f.ConnContext.ClientConn.Tls = true
	proxy.attacker.httpsLazyAttack(req.Context(), cconn, req)
}
