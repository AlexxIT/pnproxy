package tls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/AlexxIT/pnproxy/internal/sni"
	"github.com/AlexxIT/pnproxy/internal/tunnel"
	"github.com/AlexxIT/pnproxy/pkg/tlshello"
	"github.com/gorilla/websocket"
	"github.com/hashicorp/yamux"
)

func TestTunnelHTTPPassWebSocket(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upgrader := websocket.Upgrader{}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))

		// Send data before receiving anything from the client.
		if err = conn.WriteMessage(websocket.TextMessage, []byte("ready")); err != nil {
			return
		}
		for {
			typ, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			if err = conn.WriteMessage(typ, data); err != nil {
				return
			}
		}
	}))
	defer backend.Close()

	fixture := httptest.NewTLSServer(nil)
	defer fixture.Close()
	previous := serverTLSConfig
	serverTLSConfig = fixture.TLS.Clone()
	defer func() { serverTLSConfig = previous }()

	name := fixture.Certificate().DNSNames[0]
	pool := x509.NewCertPool()
	pool.AddCert(fixture.Certificate())
	host, port, err := net.SplitHostPort(backend.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	handler := handleHTTPPass(url.Values{"host": {host}, "port": {port}})
	if handler == nil {
		t.Fatal("nil http_pass handler")
	}
	sni.Register(name, handler, nil)
	defer sni.Register(name, nil, nil)

	// Establish the reverse tunnel on an in-memory carrier. The outer TLS
	// handshake is covered separately by TestTunnelServerACME.
	const tunnelName = "websocket-test"
	const secret = "secret"
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	_ = a.SetDeadline(time.Now().Add(10 * time.Second))
	_ = b.SetDeadline(time.Now().Add(10 * time.Second))

	tunnelDone := make(chan error, 1)
	go func() { tunnelDone <- tunnel.Serve(b, secret) }()
	session, err := yamux.Client(a, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	control, err := session.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	_ = control.SetDeadline(time.Now().Add(5 * time.Second))
	if err = json.NewEncoder(control).Encode(map[string]string{"name": tunnelName, "secret": secret}); err != nil {
		t.Fatal(err)
	}
	// The server closes the control stream after publishing the registration.
	if _, err = io.Copy(io.Discard, control); err != nil {
		t.Fatal(err)
	}
	_ = control.Close()

	exitDone := make(chan error, 1)
	go func() {
		defer close(exitDone)
		stream, err := session.Accept()
		if err == nil {
			sni.Handle(stream, false, "")
		}
		exitDone <- err
	}()
	defer func() {
		_ = session.Close()
		select {
		case <-exitDone:
		case <-time.After(5 * time.Second):
			t.Error("tunnel exit did not finish")
		}
	}()

	// Separate the ingress action from the exit's SNI rules, as on two pnproxy
	// instances. Forward the real ClientHello via tunnel_raw_pass.
	client, ingress := net.Pipe()
	defer client.Close()
	defer ingress.Close()
	_ = ingress.SetDeadline(time.Now().Add(10 * time.Second))
	pass := handleTunnelRawPass(url.Values{"name": {tunnelName}})
	passDone := make(chan error, 1)
	go func() {
		defer ingress.Close()
		hello, err := tlshello.ReadClientHello(ingress)
		if err == nil {
			err = pass(ingress, name, hello)
		}
		passDone <- err
	}()

	dialer := websocket.Dialer{
		NetDialContext: func(context.Context, string, string) (net.Conn, error) {
			return client, nil
		},
		TLSClientConfig:  &tls.Config{RootCAs: pool, ServerName: name},
		HandshakeTimeout: 5 * time.Second,
	}
	conn, _, err := dialer.Dial("wss://"+name+"/ws", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))

	typ, data, err := conn.ReadMessage()
	if err != nil || typ != websocket.TextMessage || string(data) != "ready" {
		t.Fatalf("greeting = %d %q, err = %v", typ, data, err)
	}

	for _, msg := range []struct {
		typ  int
		data string
	}{
		{websocket.TextMessage, "hello"},
		{websocket.BinaryMessage, "\x00\x01\xff"},
	} {
		if err = conn.WriteMessage(msg.typ, []byte(msg.data)); err != nil {
			t.Fatal(err)
		}
		typ, data, err = conn.ReadMessage()
		if err != nil || typ != msg.typ || string(data) != msg.data {
			t.Fatalf("echo = %d %q, err = %v", typ, data, err)
		}
	}

	_ = conn.Close()
	_ = client.Close()
	_ = session.Close()
	for _, done := range []chan error{passDone, exitDone, tunnelDone} {
		select {
		case err = <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("tunnel handler did not finish")
		}
	}
}
