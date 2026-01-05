package proxy

import (
	"crypto/tls"
	"net/http"
	"net/http/httputil"
	"strings"

	log "github.com/sirupsen/logrus"
)

// 当前仅做了转发 websocket 流量

type webSocket struct{}

var defaultWebSocket webSocket

// func (s *webSocket) wss(res http.ResponseWriter, req *http.Request) {
// 	log := log.WithField("in", "webSocket.wss").WithField("host", req.Host)

// 	upgradeBuf, err := httputil.DumpRequest(req, false)
// 	if err != nil {
// 		log.Errorf("DumpRequest: %v\n", err)
// 		res.WriteHeader(502)
// 		return
// 	}

// 	cconn, _, err := res.(http.Hijacker).Hijack()
// 	if err != nil {
// 		log.Errorf("Hijack: %v\n", err)
// 		res.WriteHeader(502)
// 		return
// 	}
// 	defer cconn.Close()

// 	host := req.Host
// 	if !strings.Contains(host, ":") {
// 		host = host + ":443"
// 	}
// 	conn, err := tls.Dial("tcp", host, nil)
// 	if err != nil {
// 		log.Errorf("tls.Dial: %v\n", err)
// 		return
// 	}
// 	defer conn.Close()

// 	_, err = conn.Write(upgradeBuf)
// 	if err != nil {
// 		log.Errorf("wss upgrade: %v\n", err)
// 		return
// 	}
// 	transfer(log, conn, cconn)
// }

func (s *webSocket) wss(res http.ResponseWriter, req *http.Request) {
	log := log.WithField("in", "webSocket.wss").WithField("host", req.Host)

	upgradeBuf, err := httputil.DumpRequest(req, true)
	if err != nil {
		log.Errorf("DumpRequest: %v\n", err)
		res.WriteHeader(502)
		return
	}

	cconn, _, err := res.(http.Hijacker).Hijack()
	if err != nil {
		log.Errorf("Hijack: %v\n", err)
		res.WriteHeader(502)
		return
	}
	defer cconn.Close()

	host := req.Host
	if !strings.Contains(host, ":") {
		host = host + ":443"
	}
	conn, err := tls.Dial("tcp", host, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		log.Errorf("tls.Dial: %v\n", err)
		return
	}
	defer conn.Close()

	_, err = conn.Write(upgradeBuf)
	if err != nil {
		log.Errorf("wss upgrade: %v\n", err)
		return
	}

	// Create a flow for the WebSocket handshake
	f := newFlow()
	f.Request = newRequest(req)
	f.ConnContext = req.Context().Value(connContextKey).(*ConnContext)
	f.Response = &Response{
		StatusCode: 101,
		Header:     make(http.Header),
	}
	f.finish()

	// Notify addons about the WebSocket handshake
	for _, addon := range f.ConnContext.proxy.Addons {
		addon.Request(f)
		addon.Response(f)
	}

	transfer(log, conn, cconn)
}
