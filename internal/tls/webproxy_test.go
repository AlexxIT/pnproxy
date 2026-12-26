package tls

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sync"
	"testing"
	"time"

	"github.com/AlexxIT/pnproxy/internal/sni"
	"github.com/gorilla/websocket"
)

func TestWebProxyPassConfig(t *testing.T) {
	previous := serverTLSConfig
	defer func() { serverTLSConfig = previous }()

	const secret = "000102030405060708090a0b0c0d0e0f"
	const action = "webproxy_pass host 127.0.0.1 port 8888 secret "

	serverTLSConfig = nil
	if parseAction(action+secret) != nil {
		t.Fatal("webproxy_pass accepted without TLS configuration")
	}

	serverTLSConfig = &tls.Config{}
	for _, raw := range []string{
		"webproxy_pass port 8888 secret " + secret,
		"webproxy_pass host 127.0.0.1 secret " + secret,
		action,
		action + "invalid",
		action + "ee" + secret,
	} {
		if parseAction(raw) != nil {
			t.Fatalf("accepted invalid action: %s", raw)
		}
	}
	for _, value := range []string{secret, "dd" + secret} {
		if parseAction(action+value) == nil {
			t.Fatalf("rejected valid secret: %s", value)
		}
	}
}

func TestWebProxyPass(t *testing.T) {
	const secret = "000102030405060708090a0b0c0d0e0f"

	// A TCP echo server stands in for the fixed MTProxy backend.
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		conn, err := backend.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		_, _ = io.Copy(conn, conn)
	}()

	fixture := httptest.NewTLSServer(nil)
	defer fixture.Close()
	previous := serverTLSConfig
	serverTLSConfig = fixture.TLS.Clone()
	defer func() { serverTLSConfig = previous }()

	name := fixture.Certificate().DNSNames[0]
	pool := x509.NewCertPool()
	pool.AddCert(fixture.Certificate())
	host, port, err := net.SplitHostPort(backend.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	handler := parseAction("webproxy_pass host " + host + " port " + port + " secret " + secret)
	if handler == nil {
		t.Fatal("nil webproxy_pass handler")
	}
	sni.Register(name, handler, nil)
	defer sni.Register(name, nil, nil)

	// Exercise the real SNI router and TLS/HTTP handler, not a second listener
	// serving the WEB proxy directly.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				Handle(conn)
			}()
		}
	}()
	defer func() {
		_ = ln.Close()
		<-acceptDone
		wg.Wait()
	}()

	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", ln.Addr().String())
	}
	config := &tls.Config{RootCAs: pool, ServerName: name}
	transport := &http.Transport{
		DialContext:       dial,
		TLSClientConfig:   config,
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	base := "https://" + name

	resp, err := client.Get(base + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatal(resp.Status)
	}

	key, err := hex.DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("tdesktop-web-proxy-bridge-v1\n" + name))
	capability := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	resp, err = client.Get(base + "/?bridge=" + capability)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("bridge: %s %v", resp.Status, err)
	}
	match := regexp.MustCompile(`const bootstrap\s*=\s*"([A-Za-z0-9_-]{43})"`).FindSubmatch(body)
	if len(match) != 2 {
		t.Fatal("missing bootstrap token")
	}

	// Bootstrap, session creation and WebSocket upgrade must share state
	// across separate TLS connections. The wire format is defined in pkg/webproxy.
	hello := []byte{0x10, 0, 0, 0, 0, 0, 0, 1, 1}
	req, err := http.NewRequest(http.MethodPost, base+"/api/v1/session", bytes.NewReader(hello))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+string(match[1]))
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err = io.ReadAll(resp.Body)
	resp.Body.Close()
	token := resp.Header.Get("X-Session-Token")
	if err != nil || resp.StatusCode != http.StatusOK || token == "" ||
		!bytes.Equal(body, []byte{0x11, 0, 0, 0, 0, 0, 0, 0}) {
		t.Fatalf("session: %s %x %v", resp.Status, body, err)
	}

	protocol := "tproxy-v1." + token
	dialer := websocket.Dialer{
		NetDialContext:   dial,
		TLSClientConfig:  config,
		HandshakeTimeout: 5 * time.Second,
		Subprotocols:     []string{protocol},
	}
	conn, response, err := dialer.Dial("wss://"+name+"/api/v1/ws", nil)
	if err != nil {
		if response != nil {
			response.Body.Close()
		}
		t.Fatal(err)
	}
	defer conn.Close()
	if conn.Subprotocol() != protocol {
		t.Fatal("unexpected WebSocket subprotocol")
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))

	payload := []byte("hello MTProxy")
	batch := []byte{0x01, 0, 0, 1, 0, 0, 0, 0, 0x02, 0, 0, 1}
	batch = binary.BigEndian.AppendUint32(batch, uint32(len(payload)))
	batch = append(batch, payload...)
	if err = conn.WriteMessage(websocket.BinaryMessage, batch); err != nil {
		t.Fatal(err)
	}

	var echoed []byte
	for len(echoed) < len(payload) {
		typ, msg, err := conn.ReadMessage()
		if err != nil || typ != websocket.BinaryMessage {
			t.Fatalf("carrier: %d %v", typ, err)
		}
		for len(msg) != 0 {
			if len(msg) < 8 {
				t.Fatal("short frame header")
			}
			n := binary.BigEndian.Uint32(msg[4:8])
			if n > uint32(len(msg)-8) || binary.BigEndian.Uint32(msg[:4])&0xffffff != 1 {
				t.Fatal("invalid frame")
			}
			switch msg[0] {
			case 0x02:
				echoed = append(echoed, msg[8:8+int(n)]...)
			case 0x04:
				// Flow-control window update.
			default:
				t.Fatalf("unexpected frame: %x", msg[0])
			}
			msg = msg[8+int(n):]
		}
	}
	if !bytes.Equal(echoed, payload) {
		t.Fatalf("echo: %q, want %q", echoed, payload)
	}
}
