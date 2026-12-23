package webproxy

import (
	"net/http"
	"time"

	"github.com/gorilla/websocket"
)

const (
	carrierWriteTimeout = 30 * time.Second
	carrierPingInterval = 30 * time.Second
	carrierReadTimeout  = 60 * time.Second
)

// serveWebSocket serves an already authenticated, exclusively claimed session.
func serveWebSocket(w http.ResponseWriter, r *http.Request, s *session, protocol string) {
	defer s.close()

	upgrader := websocket.Upgrader{
		Subprotocols: []string{protocol},
		// The session bearer authenticates the upgrade, including native WebViews.
		CheckOrigin:      func(*http.Request) bool { return true },
		HandshakeTimeout: carrierWriteTimeout,
	}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	runWebSocket(conn, s)
}

func runWebSocket(conn *websocket.Conn, s *session) {
	conn.SetReadLimit(maxCarrierBatch)
	refresh := func() error { return conn.SetReadDeadline(time.Now().Add(carrierReadTimeout)) }
	if err := refresh(); err != nil {
		return
	}
	conn.SetPongHandler(func(string) error { return refresh() })

	// A single writer serializes outgoing carrier messages.
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer conn.Close()
		defer s.close()
		ticker := time.NewTicker(carrierPingInterval)
		defer ticker.Stop()

		for {
			select {
			case <-s.ctx.Done():
				return
			case <-ticker.C:
				if err := conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(carrierWriteTimeout)); err != nil {
					return
				}
			case f := <-s.output:
				b, err := appendFrame(nil, f, false)
				if err != nil {
					return
				}
				// Drain ready frames without delaying the first frame.
				for n := 1; n < maxBatchFrames && len(b) <= maxCarrierBatch-maxFramePayload-frameHeaderSize; n++ {
					select {
					case next := <-s.output:
						b, err = appendFrame(b, next, false)
						if err != nil {
							return
						}
					default:
						goto send
					}
				}
			send:
				if err = conn.SetWriteDeadline(time.Now().Add(carrierWriteTimeout)); err != nil {
					return
				}
				if err = conn.WriteMessage(websocket.BinaryMessage, b); err != nil {
					return
				}
			}
		}
	}()

	defer func() {
		s.close()
		_ = conn.Close()
		<-done
	}()

	// The HTTP handler owns the carrier reader until the session ends.
	for {
		typ, b, err := conn.ReadMessage()
		if err != nil || typ != websocket.BinaryMessage {
			return
		}
		if err := refresh(); err != nil {
			return
		}
		if err := s.handleBatch(b); err != nil {
			return
		}
	}
}
