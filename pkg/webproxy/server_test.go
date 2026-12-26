package webproxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestServerWebSocket(t *testing.T) {
	t.Run("default", func(t *testing.T) {
		testServerWebSocket(t, NewHandler)
	})

	t.Run("dialer", func(t *testing.T) {
		var dialed atomic.Bool
		dialer := &net.Dialer{
			Timeout: 5 * time.Second,
			Control: func(_, _ string, _ syscall.RawConn) error {
				dialed.Store(true)
				return nil
			},
		}

		testServerWebSocket(t, func(address, secret string) (http.Handler, error) {
			return NewHandlerWithDialer(address, secret, dialer)
		})
		if !dialed.Load() {
			t.Fatal("WEB proxy stream did not use the supplied dialer")
		}
	})
}

func testServerWebSocket(t *testing.T, newHandler func(string, string) (http.Handler, error)) {
	t.Helper()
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
	handler, err := newHandler(backend.Addr().String(), "000102030405060708090a0b0c0d0e0f")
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

	s.mu.Lock()
	entry := s.sessions[token]
	pending := entry != nil && entry.session == nil
	s.mu.Unlock()
	if !pending {
		t.Fatal("allocated relay before WebSocket claim")
	}

	protocol := "tproxy-v1." + token
	dialer := websocket.Dialer{HandshakeTimeout: 5 * time.Second, Subprotocols: []string{protocol}}
	conn, _, err := dialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/api/v1/ws", nil)
	if err != nil {
		t.Fatal(err)
	}

	defer conn.Close()
	if create() != token {
		t.Fatal("active session retry changed token")
	}
	if duplicate, response, err := dialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/api/v1/ws", nil); err == nil {
		duplicate.Close()
		t.Fatal("claimed session accepted a second WebSocket")
	} else {
		if response != nil {
			defer response.Body.Close()
		}
		if response == nil || response.StatusCode != http.StatusNotFound {
			t.Fatalf("unexpected duplicate claim response: %v %v", response, err)
		}
	}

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

func TestServerPrune(t *testing.T) {
	now := time.Now()
	claimed := newSession(nil)
	defer claimed.close()

	s := &server{
		bootstraps: map[string]*bootstrap{
			"expired": {expires: now},
			"pending": {expires: now.Add(time.Minute)},
		},
		sessions: map[string]*relaySession{
			"expired": {expires: now},
			"pending": {expires: now.Add(time.Minute)},
			"active":  {session: claimed, expires: now},
		},
	}

	pending, active := s.prune(now)
	if pending != 1 || active != 1 {
		t.Fatalf("pending=%d active=%d", pending, active)
	}
	if len(s.bootstraps) != 1 || s.bootstraps["pending"] == nil {
		t.Fatal("invalid bootstraps after pruning")
	}
	if len(s.sessions) != 2 || s.sessions["pending"] == nil || s.sessions["active"] == nil {
		t.Fatal("invalid sessions after pruning")
	}
	if claimed.ctx.Err() != nil {
		t.Fatal("active session closed after TTL")
	}
}

func TestServerRemovePending(t *testing.T) {
	s := &server{
		signer:   newTokenSigner(),
		sessions: make(map[string]*relaySession),
	}
	token := s.signer.issue(tokenSession)
	s.sessions[token] = &relaySession{expires: time.Now().Add(time.Minute)}

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/session", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	for range 2 {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		if w.Code != http.StatusNoContent || len(s.sessions) != 0 {
			t.Fatal("pending session removal failed", w.Code)
		}
	}
}

func TestHandlerDialer(t *testing.T) {
	backend, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()

	blocked := errors.New("backend blocked")
	dialer := &net.Dialer{
		Control: func(_, _ string, _ syscall.RawConn) error {
			return blocked
		},
	}

	handler, err := NewHandlerWithDialer(backend.Addr().String(), "000102030405060708090a0b0c0d0e0f", dialer)
	if err != nil {
		t.Fatal(err)
	}

	s := newSession(handler.(*server).dial)
	defer s.close()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := s.dial(ctx)
	if conn != nil {
		conn.Close()
	}
	if !errors.Is(err, blocked) {
		t.Fatalf("dial error = %v, want %v", err, blocked)
	}
}
