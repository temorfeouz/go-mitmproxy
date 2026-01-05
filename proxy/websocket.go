package proxy

import (
	"crypto/tls"
	"net/http"
	"net/url"
	"time"

	"github.com/gorilla/websocket"
	uuid "github.com/satori/go.uuid"
	log "github.com/sirupsen/logrus"
)

type webSocket struct{}

var defaultWebSocket webSocket

func (s *webSocket) wss(res http.ResponseWriter, req *http.Request) {
	log := log.WithField("in", "webSocket.wss").WithField("host", req.Host)

	// Create a flow for the WebSocket handshake
	f := newFlow()
	f.Request = newRequest(req)
	f.ConnContext = req.Context().Value(connContextKey).(*ConnContext)

	// Notify addons about the WebSocket handshake request
	for _, addon := range f.ConnContext.proxy.Addons {
		addon.Request(f)
	}

	// Determine upstream scheme
	scheme := "ws"
	if f.ConnContext.ClientConn.Tls {
		scheme = "wss"
	} else if req.URL.Scheme == "https" || req.URL.Scheme == "wss" {
		scheme = "wss"
	}

	// Prepare upstream URL
	u := url.URL{Scheme: scheme, Host: req.Host, Path: req.URL.Path, RawQuery: req.URL.RawQuery}

	// Prepare headers
	requestHeader := http.Header{}
	for k, v := range req.Header {
		if k == "Upgrade" || k == "Connection" || k == "Sec-Websocket-Key" || k == "Sec-Websocket-Version" || k == "Sec-Websocket-Extensions" {
			continue
		}
		requestHeader[k] = v
	}

	// Dial upstream
	dialer := websocket.Dialer{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // TODO: Use proxy options
	}
	targetConn, resp, err := dialer.Dial(u.String(), requestHeader)
	if err != nil {
		log.Errorf("websocket dial upstream error: %v", err)
		if resp != nil {
			// Copy response from upstream if available
			for k, v := range resp.Header {
				for _, vv := range v {
					res.Header().Add(k, vv)
				}
			}
			res.WriteHeader(resp.StatusCode)
		} else {
			res.WriteHeader(502)
		}
		return
	}
	defer targetConn.Close()

	// Upgrade client connection
	upgrader := websocket.Upgrader{
		CheckOrigin: func(r *http.Request) bool { return true },
	}
	clientConn, err := upgrader.Upgrade(res, req, nil)
	if err != nil {
		log.Errorf("websocket upgrade client error: %v", err)
		return
	}
	defer clientConn.Close()

	f.Response = &Response{
		StatusCode: 101,
		Header:     resp.Header,
	}
	f.finish()

	// Notify addons about the WebSocket handshake response
	for _, addon := range f.ConnContext.proxy.Addons {
		addon.Response(f)
	}

	// Start piping messages
	errChan := make(chan error, 2)

	// Client -> Server
	go s.pipe(f, clientConn, targetConn, true, errChan)

	// Server -> Client
	go s.pipe(f, targetConn, clientConn, false, errChan)

	<-errChan
}

func (s *webSocket) pipe(f *Flow, src, dst *websocket.Conn, fromClient bool, errChan chan error) {
	for {
		messageType, p, err := src.ReadMessage()
		if err != nil {
			errChan <- err
			return
		}

		// Create WebSocket message object
		msg := &WebSocketMessage{
			Id:         uuid.NewV4(),
			FlowId:     f.Id,
			Type:       messageType,
			Body:       p,
			FromClient: fromClient,
			Timestamp:  time.Now(),
		}
		f.Messages = append(f.Messages, msg)

		// Notify addons
		for _, addon := range f.ConnContext.proxy.Addons {
			addon.WebSocketMessage(f, msg)
		}

		if err := dst.WriteMessage(messageType, p); err != nil {
			errChan <- err
			return
		}
	}
}
