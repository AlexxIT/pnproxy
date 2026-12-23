package webproxy

import (
	"errors"
	"net/http"
	"time"

	"golang.org/x/net/websocket"
)

const carrierWriteTimeout = 30 * time.Second

var errCarrier = errors.New("webproxy: invalid websocket message")

var binaryCodec = websocket.Codec{
	Marshal: func(v any) ([]byte, byte, error) {
		return v.([]byte), websocket.BinaryFrame, nil
	},
	Unmarshal: func(data []byte, payloadType byte, v any) error {
		if payloadType != websocket.BinaryFrame || len(data) > maxCarrierBatch {
			return errCarrier
		}
		*v.(*[]byte) = data
		return nil
	},
}

// serveWebSocket serves an already authenticated, exclusively claimed session.
// The caller must validate the session token and requested subprotocol first.
func serveWebSocket(w http.ResponseWriter, r *http.Request, s *session, protocol string) {
	defer s.close()

	server := websocket.Server{
		Handshake: func(config *websocket.Config, _ *http.Request) error {
			for _, offered := range config.Protocol {
				if offered == protocol {
					config.Protocol = []string{protocol}
					return nil
				}
			}
			return errCarrier
		},
		Handler: func(conn *websocket.Conn) {
			conn.MaxPayloadBytes = maxCarrierBatch
			runWebSocket(conn, s)
		},
	}
	server.ServeHTTP(w, r)
}

func runWebSocket(conn *websocket.Conn, s *session) {
	// A single writer serializes outgoing carrier messages.
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer conn.Close()
		defer s.close()

		for {
			select {
			case <-s.ctx.Done():
				return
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
				if err = binaryCodec.Send(conn, b); err != nil {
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
		var b []byte
		if err := binaryCodec.Receive(conn, &b); err != nil {
			return
		}
		if err := s.handleBatch(b); err != nil {
			return
		}
	}
}
