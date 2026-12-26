package webproxy

import (
	"bytes"
	"context"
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
	stop := context.AfterFunc(s.ctx, func() { _ = conn.Close() })
	defer stop()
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
		defer s.cancel()
		ticker := time.NewTicker(carrierPingInterval)
		defer ticker.Stop()

		var b []byte
		buffered := 0
		defer func() { s.budget.release(buffered) }()
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-ticker.C:
				if err := conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(carrierWriteTimeout)); err != nil {
					return
				}
			case f := <-s.output:
				b = b[:0]
				// Drain ready frames without delaying the first frame.
			drain:
				for n := 1; ; n++ {
					var err error
					if f.typ == frameData {
						buffered += cap(f.payload)
					}
					b, err = appendFrame(b, f, false)
					if err != nil {
						return
					}
					if n == maxBatchFrames || len(b) > maxCarrierBatch-maxFramePayload-frameHeaderSize {
						break
					}
					select {
					case f = <-s.output:
					default:
						break drain
					}
				}
				if err := conn.SetWriteDeadline(time.Now().Add(carrierWriteTimeout)); err != nil {
					return
				}
				if err := conn.WriteMessage(websocket.BinaryMessage, b); err != nil {
					return
				}
				s.budget.release(buffered)
				buffered = 0

				// Reuse small batches without retaining large buffers.
				if cap(b) > 2*streamChunk {
					b = nil
				}
			}
		}
	}()

	defer func() {
		s.cancel()
		_ = conn.Close()
		<-done
	}()

	// The HTTP handler owns the carrier reader until the session ends.
	var input bytes.Buffer
	for {
		typ, reader, err := conn.NextReader()
		if err != nil || typ != websocket.BinaryMessage {
			return
		}
		if _, err := input.ReadFrom(reader); err != nil {
			return
		}
		if err := refresh(); err != nil {
			return
		}
		if err := s.handleBatch(input.Bytes()); err != nil {
			return
		}

		if input.Cap() > 2*streamChunk {
			input = bytes.Buffer{}
		} else {
			input.Reset()
		}
	}
}
