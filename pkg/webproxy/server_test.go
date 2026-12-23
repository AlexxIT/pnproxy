package webproxy

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestServerWebSocket(t *testing.T) {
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
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.Copy(conn, conn)
	}()
	handler, err := NewHandler(backend.Addr().String(), "000102030405060708090a0b0c0d0e0f")
	if err != nil {
		t.Fatal(err)
	}

	s := handler.(*server)
	srv := httptest.NewServer(handler)
	defer srv.Close()

	// Reject an unauthenticated bridge request.
	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatal(resp.Status)
	}

	resp, err = http.Get(srv.URL + "/?bridge=" + bridgeCapability("127.0.0.1", s.secret))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatal(resp.Status)
	}
	// Obtain the issued bootstrap from server state, without parsing HTML.
	var bootstrap string
	s.mu.Lock()
	for token := range s.bootstraps {
		bootstrap = token
	}
	s.mu.Unlock()
	if bootstrap == "" {
		t.Fatal("missing bootstrap")
	}

	hello, err := appendFrame(nil, frame{typ: frameHello, payload: []byte{1}}, true)
	if err != nil {
		t.Fatal(err)
	}

	create := func() string {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/session", bytes.NewReader(hello))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+bootstrap)
		req.Header.Set("Content-Type", "application/octet-stream")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		frames, err := parseFrames(body, false)
		if resp.StatusCode != http.StatusOK || err != nil || len(frames) != 1 || frames[0].typ != frameWelcome {
			t.Fatalf("invalid welcome: %s %x %v", resp.Status, body, err)
		}
		if resp.Header.Get("X-Carrier-Mode") != "websocket" {
			t.Fatal("invalid carrier mode")
		}
		return resp.Header.Get("X-Session-Token")
	}

	token := create()
	if token == "" || create() != token {
		t.Fatal("bootstrap retry is not idempotent")
	}

	protocol := "tproxy-v1." + token
	dialer := websocket.Dialer{HandshakeTimeout: 5 * time.Second, Subprotocols: []string{protocol}}
	conn, _, err := dialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/api/v1/ws", nil)
	if err != nil {
		t.Fatal(err)
	}

	defer conn.Close()
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}

	payload := []byte("hello MTProxy")
	batch, err := appendFrame(nil, frame{typ: frameOpen, streamID: 1}, true)
	if err != nil {
		t.Fatal(err)
	}
	batch, err = appendFrame(batch, frame{typ: frameData, streamID: 1, payload: payload}, true)
	if err != nil {
		t.Fatal(err)
	}

	if err := conn.WriteMessage(websocket.BinaryMessage, batch); err != nil {
		t.Fatal(err)
	}
	var echoed []byte
	for len(echoed) < len(payload) {
		typ, msg, err := conn.ReadMessage()
		if err != nil {
			t.Fatal(err)
		}
		if typ != websocket.BinaryMessage {
			t.Fatal("unexpected message type")
		}
		frames, err := parseFrames(msg, false)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range frames {
			if f.streamID != 1 {
				t.Fatal("unexpected stream")
			}
			switch f.typ {
			case frameData:
				echoed = append(echoed, f.payload...)
			case frameWindow:
			default:
				t.Fatalf("unexpected frame: %x", f.typ)
			}
		}
	}

	if !bytes.Equal(echoed, payload) {
		t.Fatalf("echo: %q", echoed)
	}
}
